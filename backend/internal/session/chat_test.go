package session

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"liveplatform/internal/shared"
)

func activeSession(id string) shared.Session {
	return shared.Session{
		ID: id, UserID: "usr_u", ProviderUserID: "usr_p", ProviderID: "prv_001",
		RoomID: "room_" + id, State: "active", UserCameraOptIn: "off", CreatedAt: shared.Now(),
	}
}

// httptest.NewRequest 不会填充 PathValue（由 ServeMux 路由时设置），直接调 handler 需手动注入。
func withID(r *http.Request, id string) *http.Request {
	r.SetPathValue("id", id)
	return r
}

// 只有本会话的两名参与者能在「进行中」状态发消息。
func TestPostMessageAccessControl(t *testing.T) {
	s := New()
	s.sessions.Put(activeSession("ses_a"))

	cases := []struct {
		name string
		uid  string
		role string
		want int
	}{
		{"stranger is rejected", "usr_stranger", "user", http.StatusForbidden},
		{"participant user", "usr_u", "user", http.StatusCreated},
		{"participant provider", "usr_p", "provider", http.StatusCreated},
		// 管理员拥有全域只读权，canAccess 对其放行，便于巡查取证。
		{"admin patrol access", "usr_admin", "admin", http.StatusCreated},
	}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		s.postMessage(rec, withID(asRole(http.MethodPost, "/api/v1/sessions/ses_a/messages", c.uid, c.role,
			`{"content":"你好"}`), "ses_a"))
		if rec.Code != c.want {
			t.Fatalf("%s: want %d got %d: %s", c.name, c.want, rec.Code, rec.Body.String())
		}
	}
}

func TestPostMessageRequiresActiveSession(t *testing.T) {
	s := New()
	sess := activeSession("ses_b")
	sess.State = "created"
	s.sessions.Put(sess)
	rec := httptest.NewRecorder()
	s.postMessage(rec, withID(asRole(http.MethodPost, "/api/v1/sessions/ses_b/messages", "usr_u", "user",
		`{"content":"提前打个招呼"}`), "ses_b"))
	if rec.Code != http.StatusConflict {
		t.Fatalf("created session must reject message with 409, got %d", rec.Code)
	}
	if s.messages.Count() != 0 {
		t.Fatalf("rejected message must not be stored")
	}
}

func TestPostMessageBlocksHighRiskText(t *testing.T) {
	s := New()
	s.sessions.Put(activeSession("ses_c"))
	rec := httptest.NewRecorder()
	s.postMessage(rec, withID(asRole(http.MethodPost, "/api/v1/sessions/ses_c/messages", "usr_u", "user",
		`{"content":"我们加微信私下转账吧"}`), "ses_c"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("blocked message should still return 201 with blocked flag, got %d: %s", rec.Code, rec.Body.String())
	}
	var env struct {
		Data struct {
			Blocked bool           `json:"blocked"`
			Message shared.Message `json:"message"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("bad response: %v", err)
	}
	if !env.Data.Blocked || env.Data.Message.State != "blocked" || env.Data.Message.ModerationReason == "" {
		t.Fatalf("message must be marked blocked with a reason: %+v", env.Data)
	}
	stored, ok := s.messages.Get(env.Data.Message.ID)
	if !ok || stored.State != "blocked" {
		t.Fatalf("blocked message must be persisted for audit, got %+v", stored)
	}
}

// 被拦截消息的原文不能泄露给对端，只对发送者本人展示原因。
func TestBlockedMessageContentHiddenFromPeer(t *testing.T) {
	s := New()
	s.sessions.Put(activeSession("ses_d"))
	s.messages.Put(shared.Message{
		ID: "msg_x", SessionID: "ses_d", FromUserID: "usr_u", FromRole: "user",
		Content: "加微信私下转账", State: "blocked", ModerationReason: "命中高风险内容规则", CreatedAt: shared.Now(),
	})

	peer := httptest.NewRecorder()
	s.listMessages(peer, withID(asRole(http.MethodGet, "/api/v1/sessions/ses_d/messages", "usr_p", "provider", ""), "ses_d"))
	var out struct {
		Data struct {
			Items []shared.Message `json:"items"`
		} `json:"data"`
	}
	if err := json.Unmarshal(peer.Body.Bytes(), &out); err != nil {
		t.Fatalf("bad response: %v", err)
	}
	if len(out.Data.Items) != 1 || out.Data.Items[0].Content != "[消息已被内容安全策略拦截]" {
		t.Fatalf("blocked content leaked to peer: %+v", out.Data.Items)
	}

	owner := httptest.NewRecorder()
	s.listMessages(owner, withID(asRole(http.MethodGet, "/api/v1/sessions/ses_d/messages", "usr_u", "user", ""), "ses_d"))
	var own struct {
		Data struct {
			Items []shared.Message `json:"items"`
		} `json:"data"`
	}
	_ = json.Unmarshal(owner.Body.Bytes(), &own)
	if len(own.Data.Items) != 1 || own.Data.Items[0].Content != "加微信私下转账" {
		t.Fatalf("sender should see own blocked content for transparency: %+v", own.Data.Items)
	}
}

func TestLiveDashboardAggregatesInvitations(t *testing.T) {
	s := New()
	s.broadcasts.Put(shared.Broadcast{ID: "brd_1", State: "live", UserID: "usr_p", CreatedAt: shared.Now()})
	s.invitations.Put(shared.Invitation{ID: "inv_1", BroadcastID: "brd_1", State: "pending"})
	s.invitations.Put(shared.Invitation{ID: "inv_2", BroadcastID: "brd_1", State: "rejected"})
	s.sessions.Put(activeSession("ses_e"))

	rec := httptest.NewRecorder()
	s.liveDashboard(rec, asRole(http.MethodGet, "/internal/live", "usr_admin", "admin", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("live dashboard failed: %s", rec.Body.String())
	}
	var out struct {
		Data struct {
			Broadcasts []struct {
				Broadcast         shared.Broadcast `json:"broadcast"`
				InvitationTotal   int              `json:"invitation_total"`
				InvitationPending int              `json:"invitation_pending"`
			} `json:"broadcasts"`
			InvitationTotal int `json:"invitation_total"`
			SessionActive   int `json:"session_active"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("bad response: %v", err)
	}
	if len(out.Data.Broadcasts) != 1 || out.Data.Broadcasts[0].InvitationTotal != 2 ||
		out.Data.Broadcasts[0].InvitationPending != 1 || out.Data.InvitationTotal != 2 || out.Data.SessionActive != 1 {
		t.Fatalf("wrong aggregation: %+v", out.Data)
	}
}

// 强制关播必须清掉房间 / 会话绑定，正在连线的场次同步断流。
func TestForceCloseBroadcastReleasesMediaBinding(t *testing.T) {
	s := New()
	s.broadcasts.Put(shared.Broadcast{
		ID: "brd_2", State: "busy", UserID: "usr_p", RoomID: "room_x", SessionID: "ses_f",
		CreatedAt: shared.Now(),
	})
	s.sessions.Put(activeSession("ses_f"))

	rec := httptest.NewRecorder()
	s.forceCloseBroadcast(rec, withID(asRole(http.MethodPost, "/internal/broadcasts/brd_2/force-close",
		"usr_admin", "admin", `{"reason":"巡查发现违规引流"}`), "brd_2"))
	if rec.Code != http.StatusOK {
		t.Fatalf("force close failed: %s", rec.Body.String())
	}
	b, _ := s.broadcasts.Get("brd_2")
	if b.State != "closed" || b.RoomID != "" || b.SessionID != "" || b.ClosedAt == "" {
		t.Fatalf("broadcast must be closed and release media binding: %+v", b)
	}
}

// v2 情感垂类：危机表达必须投递（approved + crisis 标记），不得拦截或断流。
func TestPostMessageCrisisDeliveredNotBlocked(t *testing.T) {
	s := New()
	s.sessions.Put(activeSession("ses_crisis"))
	rec := httptest.NewRecorder()
	s.postMessage(rec, withID(asRole(http.MethodPost, "/api/v1/sessions/ses_crisis/messages", "usr_u", "user",
		`{"content":"我最近总想轻生，感觉活不下去了"}`), "ses_crisis"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("crisis message must be accepted, got %d: %s", rec.Code, rec.Body.String())
	}
	var env struct {
		Data struct {
			Blocked bool           `json:"blocked"`
			Crisis  bool           `json:"crisis"`
			Message shared.Message `json:"message"`
			Hint    string         `json:"hint"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("bad response: %v", err)
	}
	if env.Data.Blocked {
		t.Fatalf("crisis text must NOT be blocked, otherwise help-seeking is silenced")
	}
	if !env.Data.Crisis || !env.Data.Message.Crisis || env.Data.Message.CrisisReason == "" {
		t.Fatalf("crisis flag must be set with reason: %+v", env.Data)
	}
	if env.Data.Message.State != "approved" {
		t.Fatalf("crisis message must be delivered, state=%s", env.Data.Message.State)
	}
	stored, _ := s.messages.Get(env.Data.Message.ID)
	if !stored.Crisis {
		t.Fatalf("crisis flag must be persisted")
	}
	// 会话绝不能因危机词被终止 —— 危机中的用户需要的是连线支持。
	if sess, _ := s.sessions.Get("ses_crisis"); sess.State != "active" {
		t.Fatalf("session must stay active after crisis message, state=%s", sess.State)
	}
}

// 危机标记消息在对端视角可见（区别于被拦截消息的占位替换）。
func TestCrisisMessageVisibleToPeer(t *testing.T) {
	s := New()
	s.sessions.Put(activeSession("ses_crisis2"))
	s.messages.Put(shared.Message{
		ID: "msg_cr", SessionID: "ses_crisis2", FromUserID: "usr_u", FromRole: "user",
		Content: "我不想活了", State: "approved", Crisis: true, CrisisReason: "自伤自杀风险",
		CreatedAt: shared.Now(),
	})
	rec := httptest.NewRecorder()
	s.listMessages(rec, withID(asRole(http.MethodGet, "/api/v1/sessions/ses_crisis2/messages", "usr_p", "provider", ""), "ses_crisis2"))
	var out struct {
		Data struct {
			Items []shared.Message `json:"items"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("bad response: %v", err)
	}
	if len(out.Data.Items) != 1 || out.Data.Items[0].Content != "我不想活了" || !out.Data.Items[0].Crisis {
		t.Fatalf("crisis message must be visible to peer with flag: %+v", out.Data.Items)
	}
}
