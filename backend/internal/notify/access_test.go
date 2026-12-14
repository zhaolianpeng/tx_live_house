package notify

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"liveplatform/internal/shared"
)

// v3.71：站内信的读与「标已读」都要校验身份与归属。
// 此前 markRead 按 ID 直接改，任何人都能把别人的通知标成已读；listMine 对无身份
// 的调用返回全量通知。

func asNotifyUser(method, path, uid, role, body string) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if uid != "" {
		r.Header.Set("X-Gateway", "1")
		r.Header.Set("X-User-ID", uid)
		r.Header.Set("X-User-Role", role)
	}
	return r
}

func decodeNotify(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var env struct {
		Data map[string]any `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &env)
	return env.Data
}

func isRead(t *testing.T, s *Service, id string) bool {
	t.Helper()
	n, ok := s.items.Get(id)
	if !ok {
		t.Fatalf("通知 %s 不存在", id)
	}
	return n.Read
}

func TestMarkReadOnlyTouchesOwnNotifications(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	for _, n := range []shared.Notification{
		{ID: "ntf_mine", UserID: "usr_b", Title: "自己的", Channel: "inbox", CreatedAt: shared.Now()},
		{ID: "ntf_theirs", UserID: "usr_a", Title: "他人的安全告警", Channel: "inbox", CreatedAt: shared.Now()},
	} {
		s.items.Put(n)
	}

	// 匿名：401，不改任何通知。
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, asNotifyUser(http.MethodPost, "/api/v1/notifications/read", "", "", `{"ids":["ntf_mine"]}`))
	if rec.Code != http.StatusUnauthorized || isRead(t, s, "ntf_mine") {
		t.Fatalf("匿名标已读应 401 且不生效：%d", rec.Code)
	}

	// 他人通知：混在自己的 ID 里一起提交，也只能改到自己的那一条。
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, asNotifyUser(http.MethodPost, "/api/v1/notifications/read", "usr_b", "user",
		`{"ids":["ntf_theirs","ntf_mine","ntf_missing"]}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("本人标已读应 200，实际 %d %s", rec.Code, rec.Body.String())
	}
	if data := decodeNotify(t, rec); data["updated"] != float64(1) {
		t.Fatalf("只应更新本人的一条，实际 updated=%v", data["updated"])
	}
	if !isRead(t, s, "ntf_mine") || isRead(t, s, "ntf_theirs") {
		t.Fatal("他人的通知不得被标记为已读，本人的应已读")
	}
}

func TestListMineRequiresLoginAndHidesOthers(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	s.items.Put(shared.Notification{ID: "ntf_a", UserID: "usr_a", Title: "a 的通知", Channel: "inbox", CreatedAt: shared.Now()})
	s.items.Put(shared.Notification{ID: "ntf_b", UserID: "usr_b", Title: "b 的通知", Channel: "inbox", CreatedAt: shared.Now()})

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, asNotifyUser(http.MethodGet, "/api/v1/notifications", "", "", ""))
	if rec.Code != http.StatusUnauthorized || strings.Contains(rec.Body.String(), "的通知") {
		t.Fatalf("匿名读取站内信应 401 且不返回内容：%d %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, asNotifyUser(http.MethodGet, "/api/v1/notifications", "usr_b", "user", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("登录用户应 200，实际 %d", rec.Code)
	}
	if data := decodeNotify(t, rec); data["total"] != float64(1) || strings.Contains(rec.Body.String(), "a 的通知") {
		t.Fatalf("只应看到本人的通知：%s", rec.Body.String())
	}
}
