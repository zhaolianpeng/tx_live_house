package session

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.56 会话消息入导出副本（内网按用户拉取）。
//
// 钉住三件事：
//  1. **双边聚合**——用户端与主播端视角都是会话参与者，两边的消息都能带走；
//  2. **可见性口径与 listMessages 同源**——blocked 消息对发送者保留原文
//     （透明），对参与的对端（含导出副本）只见拦截提示——导出不成为
//     绕过内容安全口径的旁门；
//  3. **他人隔离**——别人的会话消息一条都不出现。
// ---------------------------------------------------------------------------

func TestInternalMessagesByUser(t *testing.T) {
	s := New()
	s.sessions.Put(shared.Session{ID: "ses_a", UserID: "usr_u", ProviderUserID: "usr_p", ProviderID: "prv_a",
		State: "ended", CreatedAt: shared.Now()})
	s.sessions.Put(shared.Session{ID: "ses_b", UserID: "usr_u2", ProviderUserID: "usr_u", ProviderID: "prv_b",
		State: "ended", CreatedAt: shared.Now()})
	s.sessions.Put(shared.Session{ID: "ses_x", UserID: "usr_other", ProviderUserID: "usr_p", ProviderID: "prv_a",
		State: "ended", CreatedAt: shared.Now()})
	now := shared.Now()
	s.messages.Put(shared.Message{ID: "msg_1", SessionID: "ses_a", FromUserID: "usr_u",
		FromRole: "user", Content: "你好，我们开始吧", State: "approved", CreatedAt: now})
	s.messages.Put(shared.Message{ID: "msg_2", SessionID: "ses_a", FromUserID: "usr_p",
		FromRole: "provider", Content: "好的，先说说你的困扰", State: "approved", CreatedAt: now})
	s.messages.Put(shared.Message{ID: "msg_3", SessionID: "ses_b", FromUserID: "usr_u",
		FromRole: "user", Content: "加微信私下转账", State: "blocked", CreatedAt: now})
	s.messages.Put(shared.Message{ID: "msg_4", SessionID: "ses_x", FromUserID: "usr_other",
		FromRole: "user", Content: "别人的私聊", State: "approved", CreatedAt: now})

	// 用户端视角：本人两个会话 3 条消息；本人发的 blocked 原文可见（透明）。
	rec := httptest.NewRecorder()
	s.internalMessagesByUser(rec, withQuery(asRole(http.MethodGet, "/internal/messages", "usr_u", "user", ""), "uid=usr_u"))
	if rec.Code != http.StatusOK {
		t.Fatalf("内网拉取应 200，实际 %d", rec.Code)
	}
	var out struct {
		Data struct {
			Items []shared.Message `json:"items"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("bad response: %v", err)
	}
	if len(out.Data.Items) != 3 {
		t.Fatalf("usr_u 应见本人两场会话的 3 条消息，实际 %d：%v", len(out.Data.Items), out.Data.Items)
	}
	byID := map[string]shared.Message{}
	for _, m := range out.Data.Items {
		byID[m.ID] = m
		if m.SessionID == "ses_x" {
			t.Fatalf("他人会话消息不应出现：%+v", m)
		}
	}
	if byID["msg_3"].Content != "加微信私下转账" {
		t.Fatalf("本人发送的 blocked 消息应保留原文（透明口径），实际 %q", byID["msg_3"].Content)
	}

	// 主播端视角：参与 ses_a，usr_u 发的 blocked 消息只见拦截提示。
	rec = httptest.NewRecorder()
	s.internalMessagesByUser(rec, withQuery(asRole(http.MethodGet, "/internal/messages", "usr_p", "provider", ""), "uid=usr_p"))
	if rec.Code != http.StatusOK {
		t.Fatalf("内网拉取应 200，实际 %d", rec.Code)
	}
	out.Data.Items = nil
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("bad response: %v", err)
	}
	// usr_p 是 ses_a 的主播、也是 ses_x 的服务者（见种子数据），共 3 条。
	if len(out.Data.Items) != 3 {
		t.Fatalf("usr_p 应见本人参与会话的 3 条消息，实际 %d", len(out.Data.Items))
	}
	for _, m := range out.Data.Items {
		if m.State == "blocked" && m.Content != "[消息已被内容安全策略拦截]" {
			t.Fatalf("对端视角 blocked 原文应脱敏：%+v", m)
		}
	}

	// 缺 uid 拒绝。
	rec = httptest.NewRecorder()
	s.internalMessagesByUser(rec, httptest.NewRequest(http.MethodGet, "/internal/messages", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("缺 uid 应 400，实际 %d", rec.Code)
	}
	_ = time.Now
}

func withQuery(r *http.Request, q string) *http.Request {
	r.URL.RawQuery = q
	return r
}
