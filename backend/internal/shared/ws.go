package shared

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// 最小 RFC6455 WebSocket 服务端实现（零第三方依赖）。
// 只处理文本帧、分片、ping/pong 与 close；二进制帧按协议拒绝。
// 客户端帧必须带掩码，服务端帧不带掩码 —— 这是浏览器与服务端的基本约束。
// ---------------------------------------------------------------------------

const wsMagic = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

const (
	wsOpContinuation = 0x0
	wsOpText         = 0x1
	wsOpBinary       = 0x2
	wsOpClose        = 0x8
	wsOpPing         = 0x9
	wsOpPong         = 0xA
)

const (
	wsMaxMessage = 1 << 20 // 单条消息上限 1 MiB，避免恶意超大帧
	wsReadTTL    = 90 * time.Second
)

var ErrWSClosed = errors.New("websocket closed")

// WSConn 是一条已升级的连接。写操作由 mu 串行化，允许多个广播协程并发发送。
type WSConn struct {
	conn   net.Conn
	rw     *bufio.ReadWriter
	mu     sync.Mutex
	closed bool
}

// IsWSUpgrade 判断请求是否为标准 WebSocket 握手。
func IsWSUpgrade(r *http.Request) bool {
	return r.Method == http.MethodGet &&
		strings.EqualFold(r.Header.Get("Upgrade"), "websocket") &&
		headerHasToken(r.Header.Get("Connection"), "upgrade")
}

// UpgradeWS 完成握手并接管 TCP 连接。调用方此后只能用 WSConn 读写，
// 不能再使用 ResponseWriter（net/http 在 Hijack 后不再管理这条连接）。
func UpgradeWS(w http.ResponseWriter, r *http.Request) (*WSConn, error) {
	if !IsWSUpgrade(r) {
		return nil, fmt.Errorf("not a websocket upgrade request")
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" || r.Header.Get("Sec-WebSocket-Version") != "13" {
		return nil, fmt.Errorf("invalid websocket handshake")
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, fmt.Errorf("response writer does not support hijacking")
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	// 清除 http.Server 的 Read/Write timeout，长连心跳由本层自行管理。
	_ = conn.SetDeadline(time.Time{})
	sum := sha1.Sum([]byte(key + wsMagic))
	accept := base64.StdEncoding.EncodeToString(sum[:])
	_, err = io.WriteString(rw.Writer,
		"HTTP/1.1 101 Switching Protocols\r\n"+
			"Upgrade: websocket\r\n"+
			"Connection: Upgrade\r\n"+
			"Sec-WebSocket-Accept: "+accept+"\r\n"+
			"\r\n")
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err = rw.Writer.Flush(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &WSConn{conn: conn, rw: rw}, nil
}

func headerHasToken(v, want string) bool {
	for _, part := range strings.Split(v, ",") {
		if strings.EqualFold(strings.TrimSpace(part), want) {
			return true
		}
	}
	return false
}

func (c *WSConn) RemoteAddr() string { return c.conn.RemoteAddr().String() }

func (c *WSConn) SetReadDeadline(t time.Time) error { return c.conn.SetReadDeadline(t) }

// SendJSON 发送一条 JSON 文本消息。
func (c *WSConn) SendJSON(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.writeFrame(wsOpText, b)
}

// SendPing 服务端主动心跳；浏览器会自动回 pong，从而刷新读超时。
func (c *WSConn) SendPing() error { return c.writeFrame(wsOpPing, nil) }

func (c *WSConn) writeFrame(opcode byte, payload []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrWSClosed
	}
	w := c.rw.Writer
	n := len(payload)
	head := make([]byte, 0, 10)
	head = append(head, 0x80|opcode) // FIN=1，服务端帧不掩码
	switch {
	case n < 126:
		head = append(head, byte(n))
	case n <= 0xFFFF:
		head = append(head, 126, byte(n>>8), byte(n))
	default:
		head = append(head, 127, 0, 0, 0, 0,
			byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	if _, err := w.Write(head); err != nil {
		return err
	}
	if n > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return w.Flush()
}

func (c *WSConn) readFrame() (opcode byte, payload []byte, fin bool, err error) {
	b0, err := c.rw.ReadByte()
	if err != nil {
		return 0, nil, false, err
	}
	b1, err := c.rw.ReadByte()
	if err != nil {
		return 0, nil, false, err
	}
	fin = b0&0x80 != 0
	opcode = b0 & 0x0f
	if b0&0x70 != 0 { // RSV 位必须为 0（无扩展协商）
		return 0, nil, false, fmt.Errorf("unsupported websocket extension")
	}
	masked := b1&0x80 != 0
	n := int(b1 & 0x7f)
	switch n {
	case 126:
		var ext [2]byte
		if _, err = io.ReadFull(c.rw, ext[:]); err != nil {
			return 0, nil, false, err
		}
		n = int(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err = io.ReadFull(c.rw, ext[:]); err != nil {
			return 0, nil, false, err
		}
		u := binary.BigEndian.Uint64(ext[:])
		if u > wsMaxMessage {
			return 0, nil, false, fmt.Errorf("websocket frame too large")
		}
		n = int(u)
	}
	if n > wsMaxMessage {
		return 0, nil, false, fmt.Errorf("websocket frame too large")
	}
	if !masked {
		return 0, nil, false, fmt.Errorf("client frame must be masked")
	}
	var mask [4]byte
	if _, err = io.ReadFull(c.rw, mask[:]); err != nil {
		return 0, nil, false, err
	}
	payload = make([]byte, n)
	if _, err = io.ReadFull(c.rw, payload); err != nil {
		return 0, nil, false, err
	}
	for i := range payload {
		payload[i] ^= mask[i%4]
	}
	return opcode, payload, fin, nil
}

// ReadMessage 返回下一条完整文本消息，期间自动应答 ping、忽略 pong、
// 遇到 close 帧返回 io.EOF。分片消息会被拼接。
func (c *WSConn) ReadMessage() ([]byte, error) {
	var acc []byte
	started := false
	for {
		_ = c.conn.SetReadDeadline(time.Now().Add(wsReadTTL))
		op, payload, fin, err := c.readFrame()
		if err != nil {
			return nil, err
		}
		switch op {
		case wsOpPing:
			_ = c.writeFrame(wsOpPong, payload)
			continue
		case wsOpPong:
			continue
		case wsOpClose:
			_ = c.writeFrame(wsOpClose, payload)
			return nil, io.EOF
		case wsOpBinary:
			return nil, fmt.Errorf("binary frames are not supported")
		case wsOpText:
			if started {
				return nil, fmt.Errorf("unexpected new text frame inside fragmented message")
			}
			started, acc = true, append(acc, payload...)
		case wsOpContinuation:
			if !started {
				return nil, fmt.Errorf("unexpected continuation frame")
			}
			acc = append(acc, payload...)
			if len(acc) > wsMaxMessage {
				return nil, fmt.Errorf("websocket message too large")
			}
		default:
			return nil, fmt.Errorf("unknown websocket opcode %d", op)
		}
		if fin {
			return acc, nil
		}
	}
}

// Close 发送 close 帧并关闭底层连接，可重复调用。
func (c *WSConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	_ = c.writeFrameLocked(wsOpClose, nil)
	return c.conn.Close()
}

// writeFrameLocked 供已持锁的 Close 使用，避免自死锁。
func (c *WSConn) writeFrameLocked(opcode byte, payload []byte) error {
	w := c.rw.Writer
	n := len(payload)
	head := []byte{0x80 | opcode}
	switch {
	case n < 126:
		head = append(head, byte(n))
	case n <= 0xFFFF:
		head = append(head, 126, byte(n>>8), byte(n))
	default:
		head = append(head, 127, 0, 0, 0, 0, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	if _, err := w.Write(head); err != nil {
		return err
	}
	if n > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return w.Flush()
}
