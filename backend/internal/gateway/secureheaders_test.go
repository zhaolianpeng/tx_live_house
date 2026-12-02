package gateway

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// v3.63 浏览器安全响应头：网关全站一次收口。
//
// 要证明的核心性质：
//  1. 静态页与 API 代理**所有响应**统一携带安全头——基线不能靠每个 handler
//     自觉，新端点不可能漏带头（中间件集中设置）；
//  2. CSP 关键指令齐备：script-src 'self'（注入脚本不执行）、
//     frame-ancestors 'none'（点击劫持双保险之一）、object-src 'none'；
//  3. CSP_POLICY env 可整体覆盖与显式关闭（应急逃生口）；
//  4. HSTS 按开关下发：默认不发（本地 http），配置后带 max-age 与可选指令；
//  5. 生产守卫强制 HSTS（见 shared 的 TestValidateProductionConfig）。
func newSecureHeaderEnv(t *testing.T) *httptest.Server {
	t.Helper()
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func headerOf(resp *http.Response, name string) string {
	return resp.Header.Get(name)
}

func TestSecureHeadersOnAllRoutes(t *testing.T) {
	srv := newSecureHeaderEnv(t)

	paths := []string{
		"/healthz",          // 健康检查
		"/",                 // 静态首页
		"/api/v1/providers", // API 匿名路径
		"/some/spa/route",   // SPA 回退
	}
	for _, p := range paths {
		resp, err := http.Get(srv.URL + p)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		resp.Body.Close()
		if got := headerOf(resp, "X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("%s: X-Content-Type-Options=%q，应为 nosniff", p, got)
		}
		if got := headerOf(resp, "X-Frame-Options"); got != "DENY" {
			t.Errorf("%s: X-Frame-Options=%q，应为 DENY", p, got)
		}
		if got := headerOf(resp, "Referrer-Policy"); got != "strict-origin-when-cross-origin" {
			t.Errorf("%s: Referrer-Policy=%q", p, got)
		}
		csp := headerOf(resp, "Content-Security-Policy")
		for _, directive := range []string{"script-src 'self'", "frame-ancestors 'none'", "object-src 'none'", "default-src 'self'"} {
			if !strings.Contains(csp, directive) {
				t.Errorf("%s: CSP 缺少关键指令 %q：%s", p, directive, csp)
			}
		}
		if got := headerOf(resp, "Permissions-Policy"); !strings.Contains(got, "camera=(self)") {
			t.Errorf("%s: Permissions-Policy 应允许同源摄像头：%q", p, got)
		}
		if got := headerOf(resp, "Strict-Transport-Security"); got != "" {
			t.Errorf("%s: 本地 http 不应发 HSTS，实际 %q", p, got)
		}
	}
}

func TestCSPPolicyOverrideAndOff(t *testing.T) {
	// 整体覆盖：部署侧按需收紧/调整。
	t.Setenv("CSP_POLICY", "default-src 'none'")
	if got := cspPolicy(); got != "default-src 'none'" {
		t.Fatalf("CSP_POLICY 应整体替换默认策略，实际 %q", got)
	}
	// 显式关闭：策略误杀功能时的应急逃生口。
	t.Setenv("CSP_POLICY", "off")
	if got := cspPolicy(); got != "" {
		t.Fatalf("CSP_POLICY=off 应关闭 CSP，实际 %q", got)
	}
	srv := newSecureHeaderEnv(t)
	resp, _ := http.Get(srv.URL + "/healthz")
	resp.Body.Close()
	if got := headerOf(resp, "Content-Security-Policy"); got != "" {
		t.Fatalf("off 模式不应下发 CSP，实际 %q", got)
	}
}

func TestHSTSHeaderSwitch(t *testing.T) {
	t.Setenv("HSTS_MAX_AGE", "")
	if got := hstsHeader(); got != "" {
		t.Fatalf("未配置不应发 HSTS，实际 %q", got)
	}
	t.Setenv("HSTS_MAX_AGE", "15552000")
	t.Setenv("HSTS_SUBDOMAINS", "true")
	t.Setenv("HSTS_PRELOAD", "true")
	got := hstsHeader()
	for _, part := range []string{"max-age=15552000", "includeSubDomains", "preload"} {
		if !strings.Contains(got, part) {
			t.Fatalf("HSTS 头缺少 %q：%s", part, got)
		}
	}
	// 非法值回退为不发（fail-safe：宁可不发也不发错误指令）。
	t.Setenv("HSTS_MAX_AGE", "abc")
	if got := hstsHeader(); got != "" {
		t.Fatalf("非法 HSTS_MAX_AGE 应回退不发，实际 %q", got)
	}
}
