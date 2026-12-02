package shared

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// v3.57 内网守卫（纵深防御第二层）：Middleware 对 /internal/* 统一校验
// X-Internal-Token。
//
// 第一层防线在网关（不转发 /internal/*、入口剥离伪造头）；本层兜住
// 「网关路由回归」与「服务端口被旁路暴露」两种情形。v3.55/3.56 新增的
// 消息/通知按 uid 读口让这层的缺失从理论风险变成一个查询参数就能拉走
// 任意人的私聊——守卫必须钉死在所有服务的公共入口上。
// ---------------------------------------------------------------------------

func TestMiddlewareInternalGuard(t *testing.T) {
	mux := NewMux("testsvc")
	mux.HandleFunc("GET /internal/secret", func(w http.ResponseWriter, r *http.Request) {
		OK(w, r, map[string]any{"secret": true})
	})
	mux.HandleFunc("GET /api/v1/public", func(w http.ResponseWriter, r *http.Request) {
		OK(w, r, map[string]any{"public": true})
	})
	srv := httptest.NewServer(Middleware("testsvc", mux))
	t.Cleanup(srv.Close)

	// ① 无令牌访问内网端点：403，且响应体不泄露任何数据。
	res, err := http.Get(srv.URL + "/internal/secret")
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	body := readAll(t, res)
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("无令牌读内网端点应 403，实际 %d", res.StatusCode)
	}
	if strings.Contains(body, `"secret"`) {
		t.Fatalf("403 响应不应泄露内部数据：%s", body)
	}

	// ② 伪造令牌同样 403（恒时比较，令牌错一个字符都过不去）。
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/internal/secret", nil)
	req.Header.Set("X-Internal-Token", InternalToken()+"x")
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("伪造令牌应 403，实际 %d", res.StatusCode)
	}

	// ③ 正确令牌放行（服务间调用不受影响）。
	req, _ = http.NewRequest(http.MethodGet, srv.URL+"/internal/secret", nil)
	req.Header.Set("X-Internal-Token", InternalToken())
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	body = readAll(t, res)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `"secret":true`) {
		t.Fatalf("带正确令牌应放行，实际 %d %s", res.StatusCode, body)
	}

	// ④ 公开端点不受守卫影响。
	res, err = http.Get(srv.URL + "/api/v1/public")
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("公开端点不应被守卫拦截，实际 %d", res.StatusCode)
	}

	// ⑤ 健康检查不受守卫影响（探活不要求内网令牌）。
	res, err = http.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("healthz 不应被守卫拦截，实际 %d", res.StatusCode)
	}
}

func TestInternalGuardExempt(t *testing.T) {
	// 豁免清单精确到支付回调（外部 HMAC 签名鉴权）；相邻路径不得搭车。
	if !internalGuardExempt("/internal/payments/callback") {
		t.Fatal("支付回调应豁免内网令牌（外部签名鉴权）")
	}
	for _, p := range []string{"/internal/payments/callback/replay", "/internal/payments",
		"/internal/messages", "/internal/audit"} {
		if internalGuardExempt(p) {
			t.Fatalf("%s 不应豁免内网令牌校验", p)
		}
	}
}

func readAll(t *testing.T, res *http.Response) string {
	t.Helper()
	buf := make([]byte, 4096)
	n, _ := res.Body.Read(buf)
	return string(buf[:n])
}
