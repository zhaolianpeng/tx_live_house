package shared

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// v3.17：CORS 的默认值与「哪些头可以从前端发」。
//
// 这段中间件在**每一个**响应上生效，所以它的默认值就是全网暴露面的默认值：
// 通配来源 + 允许 X-Internal-Token 等于对外宣布「内部端点可以从前端调」。
// 网关确实会在入口剥掉该头（gateway.forward），因此不是绕过，但**说明性错误**
// 同样是错误：它让后续维护者以为这条路径可用，也让安全评审多一条要解释的发现。

func serveThroughMiddleware(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	h := Middleware("test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		OK(w, r, map[string]any{"ok": true})
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/ping", nil))
	return rec
}

func TestCORSWildcardByDefaultButNeverAllowsInternalToken(t *testing.T) {
	rec := serveThroughMiddleware(t)
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("本地联调默认应为通配来源，实际 %q", got)
	}
	allow := rec.Header().Get("Access-Control-Allow-Headers")
	if strings.Contains(allow, "X-Internal-Token") {
		t.Fatalf("内部令牌头不得出现在 CORS 允许列表：%s", allow)
	}
	// 前端真正需要的三个头必须还在，否则同源之外的联调会失败。
	for _, h := range []string{"Content-Type", "Authorization", "X-Request-ID"} {
		if !strings.Contains(allow, h) {
			t.Fatalf("允许列表缺少必要的 %s：%s", h, allow)
		}
	}
}

func TestCORSOriginEmptyMeansSameOriginOnly(t *testing.T) {
	t.Setenv("CORS_ALLOW_ORIGIN", "")
	rec := serveThroughMiddleware(t)
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("同源部署下不应下发 Allow-Origin，实际 %q", got)
	}
}

func TestCORSOriginPinnedToList(t *testing.T) {
	t.Setenv("CORS_ALLOW_ORIGIN", "https://console.example.com")
	rec := serveThroughMiddleware(t)
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://console.example.com" {
		t.Fatalf("应下发配置的来源，实际 %q", got)
	}
}

// 预检请求不应该穿透到业务处理：OPTIONS 一律 204 直接返回。
func TestCORSPreflightShortCircuits(t *testing.T) {
	called := false
	h := Middleware("test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))
	req := httptest.NewRequest(http.MethodOptions, "/api/v1/ping", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("预检应返回 204，实际 %d", rec.Code)
	}
	if called {
		t.Fatal("预检不应进入业务处理器")
	}
}
