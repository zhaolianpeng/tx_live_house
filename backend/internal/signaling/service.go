package signaling

import (
	"crypto/subtle"
	"log"
	"net/http"
	"time"

	"liveplatform/internal/shared"
)

// 本服务负责房间、短期令牌与 SDP/ICE 信令中转。
// v1.4 起优先走 WebSocket 长连（/rooms/{id}/ws），HTTP 轮询保留为降级与回溯通道。
// 生产环境媒体面仍应替换为 SRS / LiveKit + TURN，并启用 DTLS-SRTP。
type Service struct {
	rooms   shared.Storer[shared.Room]
	signals shared.Storer[shared.Signal]
	hub     *hub
}

func New() *Service {
	s := &Service{
		rooms:   shared.NewTable[shared.Room]("rooms"),
		signals: shared.NewTable[shared.Signal]("signals"),
		hub:     newHub(),
	}
	// v3.19：停机时主动关长连。WebSocket 是 hijack 出去的连接，
	// http.Server.Shutdown 不跟踪它们——不注册这个钩子，客户端只能等 TCP 超时。
	shared.OnShutdown(func() {
		if n := s.hub.closeAll(); n > 0 {
			log.Printf("[signaling] 停机：已关闭 %d 条长连（客户端将退避重连）", n)
		}
	})
	return s
}

func (s *Service) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /internal/rooms", s.createRoom)
	mux.HandleFunc("POST /internal/rooms/{id}/close", s.closeRoom)
	mux.HandleFunc("GET /internal/dashboard", s.dashboard)
	mux.HandleFunc("POST /api/v1/rooms/{id}/token", s.issueToken)
	mux.HandleFunc("GET /api/v1/rooms/{id}/ws", s.serveWS)
	mux.HandleFunc("GET /api/v1/rooms/{id}/ws-stats", s.wsStats)
	mux.HandleFunc("POST /api/v1/rooms/{id}/signal", s.pushSignal)
	mux.HandleFunc("GET /api/v1/rooms/{id}/signals", s.pullSignals)
	mux.HandleFunc("GET /api/v1/rooms/{id}/peers", s.peers)
	mux.HandleFunc("POST /api/v1/rooms/{id}/presence", s.presence)
	mux.HandleFunc("GET /api/v1/rooms/{id}", s.getRoom)
}

func (s *Service) createRoom(w http.ResponseWriter, r *http.Request) {
	var in struct {
		SessionID string   `json:"session_id"`
		Members   []string `json:"members"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	room := shared.Room{
		ID: shared.NewID("room"), SessionID: in.SessionID, Members: in.Members,
		Token: shared.RandomHex(16), ExpiresAt: time.Now().Add(5 * time.Minute).Format(time.RFC3339),
		Closed: false, CreatedAt: shared.Now(),
	}
	s.rooms.Put(room)
	shared.Created(w, r, room)
}

func (s *Service) issueToken(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		// v3.71：房间令牌是两端共享的私密凭证，只签给登录用户中的房间成员。
		// 此前「无身份」会跳过成员校验直接发令牌（网关在外层挡着，旁路即泄露）。
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	room, ok := s.rooms.Get(r.PathValue("id"))
	if !ok || room.Closed {
		shared.Fail(w, r, http.StatusNotFound, "房间不存在或已关闭")
		return
	}
	if !contains(room.Members, uid) {
		shared.Fail(w, r, http.StatusForbidden, "非本房间成员")
		return
	}
	// 同一房间的两端共享一枚短期令牌。未过期时复用，避免一端刷新令牌把另一端踢下线。
	token := room.Token
	expiresAt := room.ExpiresAt
	if t, err := time.Parse(time.RFC3339, room.ExpiresAt); err != nil || time.Now().After(t.Add(-30*time.Second)) || token == "" {
		token = shared.RandomHex(16)
		expiresAt = time.Now().Add(5 * time.Minute).Format(time.RFC3339)
		updated, _, _ := s.rooms.Mutate(room.ID, func(v *shared.Room) error {
			v.Token, v.ExpiresAt = token, expiresAt
			return nil
		})
		expiresAt = updated.ExpiresAt
	}
	shared.OK(w, r, map[string]any{
		"room_id": room.ID, "token": token, "expires_at": expiresAt,
		"ice_servers": shared.ICEServers(),
		"moderation":  map[string]string{"provider": shared.ModerationProvider(), "fail_mode": shared.ModerationFailMode()},
		"transport":   "websocket",
		"ws_path":     "/api/v1/rooms/" + room.ID + "/ws",
		"note":        "优先使用 WebSocket 长连信令；HTTP 信令端点保留为降级通道",
	})
}

func (s *Service) pushSignal(w http.ResponseWriter, r *http.Request) {
	room, ok := s.rooms.Get(r.PathValue("id"))
	if !ok || room.Closed {
		shared.Fail(w, r, http.StatusGone, "房间已关闭，无法继续交换信令")
		return
	}
	if r.Header.Get("X-Room-Token") != room.Token {
		shared.Fail(w, r, http.StatusForbidden, "房间令牌无效或已过期")
		return
	}
	var in struct {
		From    string `json:"from"`
		Type    string `json:"type"`
		Payload string `json:"payload"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	// 信令的发送者以网关注入的可信身份为准，禁止客户端伪造 from 冒充对端。
	uid, _, _ := shared.Identity(r)
	from := in.From
	if uid != "" {
		from = uid
	}
	sig := shared.Signal{
		ID: shared.NewID("sig"), RoomID: room.ID, From: from, Type: in.Type,
		Payload: in.Payload, CreatedAt: shared.Now(),
	}
	s.signals.Put(sig)
	shared.Created(w, r, sig)
}

// requireRoomAccess 是房间读口的统一闸门（v3.71）。
//
// 房间里有两端私密的协商内容（SDP / ICE）与成员身份。此前只有 issueToken 与
// presence 校验成员身份，pullSignals 的令牌是「带了才校验」——不带令牌的登录
// 用户可以读任意房间的信令；peers / getRoom / ws-stats 则完全不验身份。
// 规则只有两条：持有当前房间令牌，或是房间成员（以可信身份为准）。令牌只
// 签发给成员，所以「持令牌」等价于「经成员端授权」。
func requireRoomAccess(w http.ResponseWriter, r *http.Request, room shared.Room) bool {
	uid, _, _ := shared.Identity(r)
	if tok := r.Header.Get("X-Room-Token"); tok != "" {
		if subtle.ConstantTimeCompare([]byte(tok), []byte(room.Token)) != 1 {
			shared.Fail(w, r, http.StatusForbidden, "房间令牌无效或已过期")
			return false
		}
		return true
	}
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return false
	}
	if !contains(room.Members, uid) {
		shared.Fail(w, r, http.StatusForbidden, "非本房间成员")
		return false
	}
	return true
}

// pullSignals 供两端轮询拉取对端信令。跨端协商场景下可用 exclude_from 过滤自身消息；
// 读取须持房间令牌或为房间成员（见 requireRoomAccess）。
func (s *Service) pullSignals(w http.ResponseWriter, r *http.Request) {
	roomID := r.PathValue("id")
	room, ok := s.rooms.Get(roomID)
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "房间不存在")
		return
	}
	if !requireRoomAccess(w, r, room) {
		return
	}
	after := r.URL.Query().Get("after")
	exclude := r.URL.Query().Get("exclude_from")
	kind := r.URL.Query().Get("type")
	items := s.signals.Find(func(v shared.Signal) bool {
		if v.RoomID != roomID || v.ID <= after {
			return false
		}
		if exclude != "" && v.From == exclude {
			return false
		}
		if kind != "" && v.Type != kind {
			return false
		}
		return true
	})
	shared.OK(w, r, map[string]any{"items": items, "total": len(items), "room_closed": room.Closed})
}

// peers 返回房间成员与在线状态，供两端展示「对端是否已进入连线」。
func (s *Service) peers(w http.ResponseWriter, r *http.Request) {
	room, ok := s.rooms.Get(r.PathValue("id"))
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "房间不存在")
		return
	}
	if !requireRoomAccess(w, r, room) {
		return
	}
	last := map[string]string{}
	for _, sig := range s.signals.List() {
		if sig.RoomID == room.ID && sig.Type == "presence" {
			if sig.CreatedAt > last[sig.From] {
				last[sig.From] = sig.CreatedAt
			}
		}
	}
	cutoff := time.Now().Add(-30 * time.Second).Format(time.RFC3339)
	peers := make([]map[string]any, 0, len(room.Members))
	for _, uid := range room.Members {
		peers = append(peers, map[string]any{
			"user_id": uid, "online": last[uid] != "" && last[uid] >= cutoff, "last_seen": last[uid],
		})
	}
	shared.OK(w, r, map[string]any{"items": peers, "total": len(peers), "closed": room.Closed})
}

// presence 是轻量在线心跳，复用 signals 存储，不引入新的状态表。
func (s *Service) presence(w http.ResponseWriter, r *http.Request) {
	room, ok := s.rooms.Get(r.PathValue("id"))
	if !ok || room.Closed {
		shared.Fail(w, r, http.StatusGone, "房间已关闭")
		return
	}
	uid, _, _ := shared.Identity(r)
	if uid == "" || !contains(room.Members, uid) {
		shared.Fail(w, r, http.StatusForbidden, "非本房间成员")
		return
	}
	sig := shared.Signal{
		ID: shared.NewID("sig"), RoomID: room.ID, From: uid, Type: "presence",
		Payload: "{}", CreatedAt: shared.Now(),
	}
	s.signals.Put(sig)
	shared.OK(w, r, map[string]any{"user_id": uid, "at": sig.CreatedAt})
}

func (s *Service) getRoom(w http.ResponseWriter, r *http.Request) {
	room, ok := s.rooms.Get(r.PathValue("id"))
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "房间不存在")
		return
	}
	if !requireRoomAccess(w, r, room) {
		return
	}
	shared.OK(w, r, map[string]any{
		"id": room.ID, "session_id": room.SessionID, "members": room.Members,
		"closed": room.Closed, "expires_at": room.ExpiresAt, "created_at": room.CreatedAt,
	})
}

func (s *Service) closeRoom(w http.ResponseWriter, r *http.Request) {
	room, ok, _ := s.rooms.Mutate(r.PathValue("id"), func(v *shared.Room) error {
		v.Closed = true
		return nil
	})
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "房间不存在")
		return
	}
	shared.OK(w, r, map[string]any{"room_id": room.ID, "closed": true})
}

func (s *Service) dashboard(w http.ResponseWriter, r *http.Request) {
	open := 0
	for _, room := range s.rooms.List() {
		if !room.Closed {
			open++
		}
	}
	shared.OK(w, r, map[string]any{"room_total": s.rooms.Count(), "room_open": open, "signal_total": s.signals.Count()})
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
