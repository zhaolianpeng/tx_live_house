package shared

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// v3.71：管理端闸门与登录闸门只有一份实现。此前十几个服务各写一份
// 「role != admin && !IsInternal」，写漏一处就是一条越权。

func gateRequest(uid, role, internal string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/api/v1/x", nil)
	r.Header.Set("X-Gateway", "1")
	r.Header.Set("X-User-ID", uid)
	r.Header.Set("X-User-Role", role)
	if internal != "" {
		r.Header.Set("X-Internal-Token", internal)
	}
	return r
}

func TestRequireAdminAcceptsAdminAndInternalOnly(t *testing.T) {
	for _, tc := range []struct {
		name, uid, role, internal string
		pass                      bool
	}{
		{name: "匿名"},
		{name: "普通用户", uid: "usr_u", role: "user"},
		{name: "服务者", uid: "usr_p", role: "provider"},
		{name: "错误内部令牌", uid: "usr_u", role: "user", internal: "not-the-token"},
		{name: "管理员", uid: "usr_admin", role: "admin", pass: true},
		{name: "服务间调用", internal: InternalToken(), pass: true},
	} {
		rec := httptest.NewRecorder()
		if got := RequireAdmin(rec, gateRequest(tc.uid, tc.role, tc.internal)); got != tc.pass {
			t.Fatalf("%s：RequireAdmin 返回 %v", tc.name, got)
		}
		// 放行时不写响应（交给后续处理函数）；拒绝时写 403。
		want := http.StatusForbidden
		if tc.pass {
			want = http.StatusOK
		}
		if rec.Code != want {
			t.Fatalf("%s：状态码应为 %d，实际 %d", tc.name, want, rec.Code)
		}
	}
}

func TestAdminOnlyMiddleware(t *testing.T) {
	hit := false
	gated := AdminOnly(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		w.WriteHeader(http.StatusNoContent)
	}))
	rec := httptest.NewRecorder()
	gated.ServeHTTP(rec, gateRequest("usr_u", "user", ""))
	if hit || rec.Code != http.StatusForbidden {
		t.Fatalf("普通用户不应触达被保护的处理函数：hit=%v code=%d", hit, rec.Code)
	}
	rec = httptest.NewRecorder()
	gated.ServeHTTP(rec, gateRequest("usr_admin", "admin", ""))
	if !hit || rec.Code != http.StatusNoContent {
		t.Fatalf("管理员应通过：hit=%v code=%d", hit, rec.Code)
	}
}

func TestRequireLogin(t *testing.T) {
	rec := httptest.NewRecorder()
	if _, _, ok := RequireLogin(rec, gateRequest("", "", "")); ok || rec.Code != http.StatusUnauthorized {
		t.Fatalf("匿名应 401：ok=%v code=%d", ok, rec.Code)
	}
	rec = httptest.NewRecorder()
	uid, role, ok := RequireLogin(rec, gateRequest("usr_u", "user", ""))
	if !ok || uid != "usr_u" || role != "user" {
		t.Fatalf("登录用户应通过：%q %q %v", uid, role, ok)
	}
	rec = httptest.NewRecorder()
	if _, _, ok := RequireLogin(rec, gateRequest("", "", InternalToken())); !ok {
		t.Fatal("服务间调用应通过")
	}
}

// 业务服务不信任客户端自带的 X-User-*：没有网关标记时只认 Bearer Token。
func TestIdentityIgnoresForgedHeadersWithoutGatewayMark(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/api/v1/x", nil)
	r.Header.Set("X-User-ID", "usr_admin")
	r.Header.Set("X-User-Role", "admin")
	if uid, role, _ := Identity(r); uid != "" || role != "" {
		t.Fatalf("伪造的身份头不应生效：%q %q", uid, role)
	}
	if IsAdmin(r) {
		t.Fatal("伪造管理员头不应通过管理端闸门")
	}
}
