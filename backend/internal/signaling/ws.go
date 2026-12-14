package signaling

import (
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// WebSocket 信令通道（v1.4 / P0）
//
// 浏览器无法在 WebSocket 握手里带自定义头，所以 JWT 与房间令牌由网关从
// query 取出、校验后转成可信的 X-User-ID / X-Room-Token 头再转发。
// 服务端一律以可信身份覆盖 from，客户端无法冒充对端。
// 每条信令仍落一份到 signals 表：HTTP 轮询端点继续可用作降级与回溯。
// ---------------------------------------------------------------------------

type wsClient struct {
	conn   *shared.WSConn
	roomID string
	userID string
	svc    *Service
	done   chan struct{}
	once   sync.Once
}

func (c *wsClient) finish() { c.once.Do(func() { close(c.done) }) }

type hub struct {
	mu    sync.Mutex
	rooms map[string]map[*wsClient]struct{}
}

func newHub() *hub { return &hub{rooms: map[string]map[*wsClient]struct{}{}} }

func (h *hub) add(c *wsClient) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.rooms[c.roomID] == nil {
		h.rooms[c.roomID] = map[*wsClient]struct{}{}
	}
	h.rooms[c.roomID][c] = struct{}{}
}

func (h *hub) remove(c *wsClient) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.rooms[c.roomID], c)
	if len(h.rooms[c.roomID]) == 0 {
		delete(h.rooms, c.roomID)
	}
}

func (h *hub) peers(roomID string) []*wsClient {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]*wsClient, 0, len(h.rooms[roomID]))
	for c := range h.rooms[roomID] {
		out = append(out, c)
	}
	return out
}

func (h *hub) broadcast(roomID string, exclude *wsClient, v any) {
	for _, c := range h.peers(roomID) {
		if c == exclude {
			continue
		}
		_ = c.conn.SendJSON(v)
	}
}

func (h *hub) count(roomID string) int { return len(h.peers(roomID)) }

// closeAll 在服务停机时关掉全部长连（v3.19）。
//
// http.Server.Shutdown 只等它自己管理的连接，而 WebSocket 是 hijack 出去的，
// Shutdown 不会碰它们——不主动关，进程就只能等被 SIGKILL，客户端要等到 TCP
// 超时才知道断线。这里发一个 close 帧再关 socket，前端 onclose 立刻触发指数
// 退避重连（peerLink 已有该逻辑），重连窗口内由 HTTP 轮询兜底。
func (h *hub) closeAll() int {
	h.mu.Lock()
	clients := make([]*wsClient, 0, len(h.rooms))
	for _, set := range h.rooms {
		for c := range set {
			clients = append(clients, c)
		}
	}
	h.rooms = map[string]map[*wsClient]struct{}{}
	h.mu.Unlock()
	for _, c := range clients {
		_ = c.conn.Close()
		c.finish()
	}
	return len(clients)
}

var allowedSignalKinds = map[string]bool{
	"offer": true, "answer": true, "ice": true,
	"selfcheck-offer": true, "selfcheck-answer": true,
	"renegotiate": true,
}

// serveWS 完成房间令牌与成员校验后升级为长连，随后进入读循环。
func (s *Service) serveWS(w http.ResponseWriter, r *http.Request) {
	roomID := r.PathValue("id")
	room, ok := s.rooms.Get(roomID)
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "房间不存在")
		return
	}
	if room.Closed {
		shared.Fail(w, r, http.StatusGone, "房间已关闭")
		return
	}
	token := r.Header.Get("X-Room-Token")
	if token == "" {
		token = r.URL.Query().Get("room_token")
	}
	if token == "" || token != room.Token {
		shared.Fail(w, r, http.StatusForbidden, "房间令牌无效或已过期")
		return
	}
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	if !contains(room.Members, uid) {
		shared.Fail(w, r, http.StatusForbidden, "非本房间成员")
		return
	}
	if !shared.IsWSUpgrade(r) {
		shared.Fail(w, r, http.StatusBadRequest, "该端点需要 WebSocket 升级请求")
		return
	}
	conn, err := shared.UpgradeWS(w, r)
	if err != nil {
		// 握手阶段若已 Hijack，则不能再向 ResponseWriter 写 HTTP 响应。
		return
	}
	client := &wsClient{conn: conn, roomID: roomID, userID: uid, svc: s, done: make(chan struct{})}
	s.hub.add(client)
	defer func() {
		s.hub.remove(client)
		client.finish()
		_ = conn.Close()
		s.hub.broadcast(roomID, client, map[string]any{
			"type": "peer_leave", "user_id": uid, "at": shared.Now(),
		})
	}()

	_ = conn.SendJSON(map[string]any{
		"type": "hello", "transport": "websocket", "room_id": roomID,
		"self_id": uid, "ice_servers": shared.ICEServers(), "at": shared.Now(),
	})
	history := s.signals.Find(func(v shared.Signal) bool { return v.RoomID == roomID })
	_ = conn.SendJSON(map[string]any{"type": "history", "items": history, "total": len(history)})
	s.hub.broadcast(roomID, client, map[string]any{
		"type": "peer_join", "user_id": uid, "at": shared.Now(),
	})

	go func() {
		t := time.NewTicker(25 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-client.done:
				return
			case <-t.C:
				if err := conn.SendPing(); err != nil {
					return
				}
			}
		}
	}()

	for {
		raw, err := conn.ReadMessage()
		if err != nil {
			if err != io.EOF && !isNetClose(err) {
				// 读失败即断开，由对端感知 peer_leave
			}
			return
		}
		var in struct {
			Type    string `json:"type"`
			Kind    string `json:"kind"`
			Payload string `json:"payload"`
		}
		if json.Unmarshal(raw, &in) != nil {
			_ = conn.SendJSON(map[string]any{"type": "error", "message": "消息格式非法"})
			continue
		}
		if in.Type == "signal" {
			if !allowedSignalKinds[in.Kind] || len(in.Payload) > 65536 {
				_ = conn.SendJSON(map[string]any{"type": "error", "message": "信令类型或长度不合法"})
				continue
			}
			if cur, ok := s.rooms.Get(roomID); !ok || cur.Closed {
				_ = conn.SendJSON(map[string]any{"type": "room_closed", "room_id": roomID})
				return
			}
			sig := shared.Signal{
				ID: shared.NewID("sig"), RoomID: roomID, From: uid,
				Type: in.Kind, Payload: in.Payload, CreatedAt: shared.Now(),
			}
			s.signals.Put(sig)
			_ = conn.SendJSON(map[string]any{"type": "ack", "id": sig.ID, "kind": in.Kind})
			s.hub.broadcast(roomID, client, map[string]any{"type": "signal", "signal": sig})
			continue
		}
		if in.Type == "presence" {
			sig := shared.Signal{
				ID: shared.NewID("sig"), RoomID: roomID, From: uid,
				Type: "presence", Payload: "{}", CreatedAt: shared.Now(),
			}
			s.signals.Put(sig)
			s.hub.broadcast(roomID, client, map[string]any{
				"type": "presence", "user_id": uid, "at": sig.CreatedAt,
			})
			continue
		}
		_ = conn.SendJSON(map[string]any{"type": "error", "message": "未知消息类型"})
	}
}

func isNetClose(err error) bool {
	msg := err.Error()
	return msg == "EOF" || msg == "use of closed network connection" ||
		msg == "read tcp: connection reset by peer" || msg == "websocket closed"
}

// wsStats 供健康检查与冒烟断言：观察当前房间的长连数量与成员。
// 连接用户 id 属于房间内信息，读取同样须持房间令牌或为房间成员。
func (s *Service) wsStats(w http.ResponseWriter, r *http.Request) {
	roomID := r.PathValue("id")
	room, ok := s.rooms.Get(roomID)
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "房间不存在")
		return
	}
	if !requireRoomAccess(w, r, room) {
		return
	}
	ids := []string{}
	for _, c := range s.hub.peers(roomID) {
		ids = append(ids, c.userID)
	}
	shared.OK(w, r, map[string]any{
		"room_id": roomID, "transport": "websocket", "connections": s.hub.count(roomID), "user_ids": ids,
	})
}
