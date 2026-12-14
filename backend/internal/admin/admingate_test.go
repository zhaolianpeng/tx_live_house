package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"liveplatform/internal/shared"
)

// v3.71：admin-svc 的处理函数自身不写身份判断，整段 /api/v1/admin/* 由
// shared.AdminOnly 在 Register 里整体包住。此前安全边界只有网关那一层——
// 服务端口被旁路暴露、或网关路由回归时，全部管理动作对任何人都敞开。
func TestAdminRoutesGuardedInsideService(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)

	adminRoutes := [][2]string{
		{http.MethodGet, "/api/v1/admin/dashboard"},
		{http.MethodGet, "/api/v1/admin/audit"},
		{http.MethodGet, "/api/v1/admin/login-guard"},
		{http.MethodPost, "/api/v1/admin/ban"},
		{http.MethodPost, "/api/v1/admin/terminate"},
		{http.MethodPost, "/api/v1/admin/blacklist"},
		{http.MethodPost, "/api/v1/admin/users/usr_x/mfa-disable"},
		{http.MethodPost, "/api/v1/admin/password-reseal"},
	}
	do := func(method, path, uid, role, internal string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader("{}"))
		r.Header.Set("Content-Type", "application/json")
		if uid != "" {
			r.Header.Set("X-Gateway", "1")
			r.Header.Set("X-User-ID", uid)
			r.Header.Set("X-User-Role", role)
		}
		if internal != "" {
			r.Header.Set("X-Internal-Token", internal)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		return rec
	}
	for _, rt := range adminRoutes {
		for name, rec := range map[string]*httptest.ResponseRecorder{
			"匿名":     do(rt[0], rt[1], "", "", ""),
			"普通用户":   do(rt[0], rt[1], "usr_u", "user", ""),
			"伪造内部令牌": do(rt[0], rt[1], "usr_u", "user", "wrong-token"),
		} {
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s %s %s 应 403，实际 %d %s", rt[1], name, "", rec.Code, rec.Body.String())
			}
		}
		// 管理员与服务间调用都通过闸门（不因身份被拒）。
		for _, rec := range []*httptest.ResponseRecorder{
			do(rt[0], rt[1], "usr_admin", "admin", ""),
			do(rt[0], rt[1], "", "", shared.InternalToken()),
		} {
			if rec.Code == http.StatusForbidden {
				t.Fatalf("%s 管理员 / 服务间调用不应被拒：%s", rt[1], rec.Body.String())
			}
		}
	}
}

// 只读合规说明对所有角色开放，不经过管理端闸门。
func TestComplianceStaysOpenToAllRoles(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	for _, role := range []string{"user", "provider", "admin"} {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/compliance", nil)
		r.Header.Set("X-Gateway", "1")
		r.Header.Set("X-User-ID", "usr_x")
		r.Header.Set("X-User-Role", role)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		if rec.Code != http.StatusOK {
			t.Fatalf("角色 %s 读取合规说明应 200，实际 %d %s", role, rec.Code, rec.Body.String())
		}
	}
}
