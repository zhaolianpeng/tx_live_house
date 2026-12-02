package gateway

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

// v3.12：网关侧的两步验证闸门。
//
// 这里只钉三件事，不重复测 TOTP 算法本身（那在 shared 与 user 包）：
//  1. 被强制两步验证的角色，拿到「未通过第二因子」的 token 时，业务接口必须 403；
//  2. 绑定所需的最小端点集合必须放行，否则用户永远走不到绑定页（死锁）；
//  3. 通过第二因子后签发的 token（claims.MFA）必须放行。
//
// 断言的是**判定逻辑**而不是代理结果：桩端口指向一个关着的端口，
// 因此「放行」表现为 502（上游不可用），而不是 200。

func gatewayForMFA(t *testing.T) *Service {
	t.Helper()
	// 指向一个几乎必然关闭的端口：用例只关心「放行/拦截」，
	// 一旦真的代理成功，说明本机有服务在跑，测试结果就不可复现了。
	for _, name := range []string{"admin", "user", "session", "provider", "safety", "billing", "risk", "notify", "signaling"} {
		t.Setenv("SERVICE_"+strings.ToUpper(name)+"_URL", "http://127.0.0.1:1")
	}
	return New()
}

func callGateway(t *testing.T, s *Service, method, path, token string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	s.serveAPI(rec, req)
	return rec.Code, rec.Body.String()
}

func TestMFARequiredRoleBlockedWithoutSecondFactor(t *testing.T) {
	t.Setenv("MFA_REQUIRED_ROLES", "admin")
	s := gatewayForMFA(t)
	// 版本校验必须命中缓存，否则回源失败会先回 503（那是 v3.10 的语义，不是本版）。
	s.vers.push("usr_admin", 0, "")

	plain := shared.Sign(shared.Claims{Sub: "usr_admin", Role: "admin"}, time.Hour)
	code, body := callGateway(t, s, http.MethodGet, "/api/v1/admin/dashboard", plain)
	if code != http.StatusForbidden {
		t.Fatalf("未通过第二因子的管理员应被 403，实际 %d（%s）", code, body)
	}
	if !strings.Contains(body, "两步验证") {
		t.Fatalf("拦截文案应指明原因（否则用户只会以为权限不够）：%s", body)
	}

	// 通过第二因子后签发的 token 必须放行（后端不可达 → 502，说明已经过了闸门）。
	withMFA := shared.Sign(shared.Claims{Sub: "usr_admin", Role: "admin", MFA: true}, time.Hour)
	code, body = callGateway(t, s, http.MethodGet, "/api/v1/admin/dashboard", withMFA)
	if code == http.StatusForbidden || strings.Contains(body, "两步验证") {
		t.Fatalf("已通过第二因子的管理员不应被闸门拦截，实际 %d（%s）", code, body)
	}
}

func TestMFAEnrollPathsStayReachable(t *testing.T) {
	t.Setenv("MFA_REQUIRED_ROLES", "admin")
	s := gatewayForMFA(t)
	s.vers.push("usr_admin", 0, "")
	plain := shared.Sign(shared.Claims{Sub: "usr_admin", Role: "admin"}, time.Hour)

	// 这份白名单必须刚好够完成绑定，否则「要求绑定」与「允许绑定」互相死锁。
	for _, p := range []string{
		"/api/v1/auth/mfa/setup", "/api/v1/auth/mfa/enable",
		"/api/v1/auth/mfa/disable", "/api/v1/auth/mfa",
		"/api/v1/users/me", "/api/v1/auth/logout-all",
	} {
		code, body := callGateway(t, s, http.MethodPost, p, plain)
		if code == http.StatusForbidden && strings.Contains(body, "两步验证") {
			t.Fatalf("绑定所需端点 %s 不应被闸门拦截（否则无法完成绑定）", p)
		}
	}

	// 业务接口必须仍然被拦（这是闸门存在的意义）。
	for _, p := range []string{"/api/v1/sessions", "/api/v1/orders"} {
		code, body := callGateway(t, s, http.MethodPost, p, plain)
		if code != http.StatusForbidden || !strings.Contains(body, "两步验证") {
			t.Fatalf("业务接口 %s 应被闸门拦截，实际 %d（%s）", p, code, body)
		}
	}
}

func TestMFANotRequiredByDefault(t *testing.T) {
	t.Setenv("MFA_REQUIRED_ROLES", "")
	s := gatewayForMFA(t)
	s.vers.push("usr_admin", 0, "")
	plain := shared.Sign(shared.Claims{Sub: "usr_admin", Role: "admin"}, time.Hour)

	// 默认不强制：本地演示与冒烟需要能直接用口令登录，否则整套链路无法自举。
	code, body := callGateway(t, s, http.MethodGet, "/api/v1/admin/dashboard", plain)
	if code == http.StatusForbidden && strings.Contains(body, "两步验证") {
		t.Fatalf("未配置强制角色时不应拦截，实际 %d（%s）", code, body)
	}
}

func TestMFAVerifyEndpointIsPublic(t *testing.T) {
	// 第二因子校验发生在拿到 token 之前，必须匿名可达。
	r, _ := http.NewRequest(http.MethodPost, "/api/v1/auth/mfa/verify", nil)
	if !publicPath(r) {
		t.Fatal("/api/v1/auth/mfa/verify 必须匿名可达（用户此时只有 ticket，没有 token）")
	}
	// 其余 MFA 端点仍需身份：绑定是「已登录用户给自己加因子」。
	for _, p := range []string{"/api/v1/auth/mfa/setup", "/api/v1/auth/mfa/enable", "/api/v1/auth/mfa/disable"} {
		req, _ := http.NewRequest(http.MethodPost, p, nil)
		if publicPath(req) {
			t.Fatalf("%s 不应匿名可达", p)
		}
	}
	// 白名单函数本身也要精确：多放一个业务路径就是一条绕过。
	for _, p := range []string{"/api/v1/admin/dashboard", "/api/v1/sessions", "/api/v1/orders"} {
		req, _ := http.NewRequest(http.MethodGet, p, nil)
		if mfaEnrollPath(req) {
			t.Fatalf("%s 不应出现在绑定白名单里", p)
		}
	}
}

func TestMFAGateOrderingAfterRevocation(t *testing.T) {
	// 顺序刻意的：版本落后的 token 应先被判吊销（401），而不是被两步验证闸门判 403。
	// 顺序反了会让「已吊销 + 缺 MFA」的请求拿到 403，客户端会误以为「补个码就行」。
	t.Setenv("MFA_REQUIRED_ROLES", "admin")
	s := gatewayForMFA(t)
	s.vers.push("usr_admin", 3, "")

	stale := shared.Sign(shared.Claims{Sub: "usr_admin", Role: "admin", Ver: 1}, time.Hour)
	code, body := callGateway(t, s, http.MethodGet, "/api/v1/admin/dashboard", stale)
	if code != http.StatusUnauthorized {
		t.Fatalf("版本落后的 token 应 401（吊销），实际 %d（%s）", code, body)
	}
	if strings.Contains(body, "两步验证") {
		t.Fatalf("已吊销的 token 不应先报两步验证缺失：%s", body)
	}
}
