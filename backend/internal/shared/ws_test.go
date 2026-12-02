package shared

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// hijackWriter 让 UpgradeWS 在无需真实 HTTP 服务器的情况下完成 Hijack。
type hijackWriter struct {
	header http.Header
	conn   net.Conn
	rw     *bufio.ReadWriter
}

func (w *hijackWriter) Header() http.Header         { return w.header }
func (w *hijackWriter) Write(b []byte) (int, error) { return len(b), nil }
func (w *hijackWriter) WriteHeader(int)             {}
func (w *hijackWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return w.conn, w.rw, nil
}

func wsRequest(key string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/api/v1/rooms/room_1/ws", nil)
	r.Header.Set("Upgrade", "websocket")
	r.Header.Set("Connection", "keep-alive, Upgrade")
	r.Header.Set("Sec-WebSocket-Key", key)
	r.Header.Set("Sec-WebSocket-Version", "13")
	return r
}

// readHandshake 逐字节读取，避免 bufio 预读把后续帧吞掉（net.Pipe 无缓冲）。
func readHandshake(c net.Conn) (string, error) {
	var b []byte
	one := make([]byte, 1)
	for {
		if _, err := io.ReadFull(c, one); err != nil {
			return "", err
		}
		b = append(b, one[0])
		if strings.HasSuffix(string(b), "\r\n\r\n") {
			return string(b), nil
		}
		if len(b) > 4096 {
			return "", io.ErrUnexpectedEOF
		}
	}
}

func readServerFrame(c net.Conn) (byte, []byte, error) {
	h := make([]byte, 2)
	if _, err := io.ReadFull(c, h); err != nil {
		return 0, nil, err
	}
	if h[1]&0x80 != 0 {
		return 0, nil, io.ErrUnexpectedEOF // 服务端帧不得掩码
	}
	n := int(h[1] & 0x7f)
	switch n {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(c, ext[:]); err != nil {
			return 0, nil, err
		}
		n = int(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(c, ext[:]); err != nil {
			return 0, nil, err
		}
		n = int(binary.BigEndian.Uint64(ext[:]))
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(c, payload); err != nil {
		return 0, nil, err
	}
	return h[0] & 0x0f, payload, nil
}

func sendClientFrame(c net.Conn, opcode byte, payload []byte, masked bool) error {
	head := []byte{0x80 | opcode}
	maskBit := byte(0)
	if masked {
		maskBit = 0x80
	}
	n := len(payload)
	switch {
	case n < 126:
		head = append(head, maskBit|byte(n))
	case n <= 0xFFFF:
		head = append(head, maskBit|126, byte(n>>8), byte(n))
	default:
		return io.ErrShortWrite
	}
	out := append([]byte{}, head...)
	if masked {
		mask := []byte{0x11, 0x22, 0x33, 0x44}
		out = append(out, mask...)
		enc := make([]byte, n)
		for i := range payload {
			enc[i] = payload[i] ^ mask[i%4]
		}
		out = append(out, enc...)
	} else {
		out = append(out, payload...)
	}
	_, err := c.Write(out)
	return err
}

func TestIsWSUpgrade(t *testing.T) {
	if !IsWSUpgrade(wsRequest("abc")) {
		t.Fatal("valid websocket upgrade rejected")
	}
	r := wsRequest("abc")
	r.Header.Set("Upgrade", "h2c")
	if IsWSUpgrade(r) {
		t.Fatal("non-websocket upgrade accepted")
	}
	r2 := wsRequest("abc")
	r2.Method = http.MethodPost
	if IsWSUpgrade(r2) {
		t.Fatal("POST must not be treated as websocket upgrade")
	}
}

func TestUpgradeWSFramingAndIdentity(t *testing.T) {
	srv, cli := net.Pipe()
	defer srv.Close()
	defer cli.Close()
	_ = cli.SetDeadline(time.Now().Add(5 * time.Second))
	writer := &hijackWriter{
		header: http.Header{},
		conn:   srv,
		rw:     bufio.NewReadWriter(bufio.NewReader(srv), bufio.NewWriter(srv)),
	}
	const key = "dGhlIHNhbXBsZSBub25jZQ=="
	handshakeCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		h, err := readHandshake(cli)
		handshakeCh <- h
		errCh <- err
	}()
	conn, err := UpgradeWS(writer, wsRequest(key))
	if err != nil {
		t.Fatalf("UpgradeWS failed: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("handshake read failed: %v", err)
	}
	handshake := <-handshakeCh
	sum := sha1.Sum([]byte(key + wsMagic))
	accept := base64.StdEncoding.EncodeToString(sum[:])
	if !strings.Contains(handshake, "101 Switching Protocols") || !strings.Contains(handshake, accept) {
		t.Fatalf("bad handshake: %q", handshake)
	}

	// 服务端下发 hello：帧不掩码且为 JSON 文本。
	frameCh := make(chan struct {
		op  byte
		buf []byte
		err error
	}, 2)
	readOne := func() {
		go func() {
			op, buf, e := readServerFrame(cli)
			frameCh <- struct {
				op  byte
				buf []byte
				err error
			}{op, buf, e}
		}()
	}
	readOne()
	if err := conn.SendJSON(map[string]any{"type": "hello", "room_id": "room_1"}); err != nil {
		t.Fatalf("SendJSON: %v", err)
	}
	f := <-frameCh
	if f.err != nil || f.op != wsOpText {
		t.Fatalf("bad server frame: op=%d err=%v", f.op, f.err)
	}
	var hello map[string]any
	if err := json.Unmarshal(f.buf, &hello); err != nil || hello["type"] != "hello" {
		t.Fatalf("bad hello payload: %s %v", string(f.buf), err)
	}

	// net.Pipe 无缓冲：必须先让服务端进入读循环，客户端写入才不会阻塞。
	type msgResult struct {
		raw []byte
		err error
	}
	msgCh := make(chan msgResult, 4)
	readMsg := func() {
		go func() {
			raw, e := conn.ReadMessage()
			msgCh <- msgResult{raw, e}
		}()
	}

	// 客户端掩码帧可被正确解出。
	readMsg()
	if err := sendClientFrame(cli, wsOpText, []byte(`{"type":"signal","kind":"offer"}`), true); err != nil {
		t.Fatalf("send masked frame: %v", err)
	}
	m := <-msgCh
	if m.err != nil || !strings.Contains(string(m.raw), `"kind":"offer"`) {
		t.Fatalf("ReadMessage: %q %v", string(m.raw), m.err)
	}

	// ping 自动应答 pong，且不会打断后续文本消息。
	readOne()
	readMsg()
	if err := sendClientFrame(cli, wsOpPing, []byte("hb"), true); err != nil {
		t.Fatalf("send ping: %v", err)
	}
	pong := <-frameCh
	if pong.err != nil || pong.op != wsOpPong || string(pong.buf) != "hb" {
		t.Fatalf("bad pong: op=%d buf=%q err=%v", pong.op, string(pong.buf), pong.err)
	}
	if err := sendClientFrame(cli, wsOpText, []byte(`{"type":"presence"}`), true); err != nil {
		t.Fatalf("send text: %v", err)
	}
	m = <-msgCh
	if m.err != nil || !strings.Contains(string(m.raw), "presence") {
		t.Fatalf("text after ping: %q %v", string(m.raw), m.err)
	}

	// 未掩码的客户端帧必须被拒绝（RFC6455 强制要求）。空载荷避免 net.Pipe 写阻塞。
	readMsg()
	if err := sendClientFrame(cli, wsOpText, nil, false); err != nil {
		t.Fatalf("send unmasked: %v", err)
	}
	m = <-msgCh
	if m.err == nil || !strings.Contains(m.err.Error(), "masked") {
		t.Fatalf("unmasked frame should be rejected, got %v", m.err)
	}

	// close 帧返回 io.EOF；服务端回写的 close 帧由读协程消费，避免 net.Pipe 写入阻塞。
	readOne()
	readMsg()
	if err := sendClientFrame(cli, wsOpClose, nil, true); err != nil {
		t.Fatalf("send close: %v", err)
	}
	m = <-msgCh
	if m.err != io.EOF {
		t.Fatalf("close should return io.EOF, got %v", m.err)
	}
	<-frameCh
}
