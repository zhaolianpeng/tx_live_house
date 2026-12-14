package safety

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"liveplatform/internal/shared"
)

func asSafety(method, path, uid, role string, internal bool) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader("{}"))
	r.Header.Set("Content-Type", "application/json")
	if uid != "" {
		r.Header.Set("X-Gateway", "1")
		r.Header.Set("X-User-ID", uid)
		r.Header.Set("X-User-Role", role)
	}
	if internal {
		r.Header.Set("X-Internal-Token", shared.InternalToken())
	}
	return r
}

// v3.71：抽检任务列表是运营数据（会话 ↔ 用户 ↔ 服务者的对应关系）。
// 此前 GET /api/v1/safety/tasks 没有任何身份判断，任意登录用户都能拉到全量。
// 真实读方只有管理端看板（admin-svc 带内部令牌聚合）。
func TestInspectionTasksAdminOnly(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	s.tasks.Put(InspectionTask{
		ID: "tsk_1", SessionID: "ses_private", UserID: "usr_private", ProviderID: "prv_1",
		Mode: "full_scan", CreatedAt: shared.Now(),
	})

	for name, r := range map[string]*http.Request{
		"匿名":   asSafety(http.MethodGet, "/api/v1/safety/tasks", "", "", false),
		"普通用户": asSafety(http.MethodGet, "/api/v1/safety/tasks", "usr_u", "user", false),
		"服务者":  asSafety(http.MethodGet, "/api/v1/safety/tasks", "usr_p", "provider", false),
		"伪造内部令牌": func() *http.Request {
			req := asSafety(http.MethodGet, "/api/v1/safety/tasks", "usr_u", "user", false)
			req.Header.Set("X-Internal-Token", "wrong")
			return req
		}(),
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s应 403，实际 %d %s", name, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "usr_private") {
			t.Fatalf("%s的响应泄露了抽检任务：%s", name, rec.Body.String())
		}
	}

	for name, r := range map[string]*http.Request{
		"管理员":   asSafety(http.MethodGet, "/api/v1/safety/tasks", "usr_admin", "admin", false),
		"服务间调用": asSafety(http.MethodGet, "/api/v1/safety/tasks", "", "", true),
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "usr_private") {
			t.Fatalf("%s应 200 并读到任务，实际 %d %s", name, rec.Code, rec.Body.String())
		}
	}
}
