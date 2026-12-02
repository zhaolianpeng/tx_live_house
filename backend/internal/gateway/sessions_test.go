package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

// v3.14：网关侧的精确吊销校验。
//
// 版本号（v3.10）是全集操作，sid（v3.14）是单点操作——这里只钉网关侧的判定：
//  1. 被精确吊销的会话必须 401，且推送即时生效（不依赖 TTL）；
//  2. 失败策略与版本号**相反**（fail-open）：sid 校验覆盖所有请求，
//     fail-closed 意味着 user-svc 抖一下就把全站在线用户踢下线；
//  3. 老 token（无 sid）不受影响；不存在的会话记录按未吊销处理。

func newSessionCache(lookup func(ctx context.Context, sid string) (bool, bool, error)) *sessionRevCache {
	return &sessionRevCache{
		entries: map[string]sessionEntry{},
		ttl:     time.Hour,
		max:     4,
		lookup:  lookup,
	}
}

func TestSessionRevCheckByLookup(t *testing.T) {
	c := newSessionCache(func(_ context.Context, sid string) (bool, bool, error) {
		return sid == "dev_bad", true, nil
	})
	ctx := context.Background()

	if err := c.check(ctx, "dev_bad"); !errors.Is(err, errSessionRevoked) {
		t.Fatalf("已吊销的会话应被拒绝，实际 %v", err)
	}
	if err := c.check(ctx, "dev_good"); err != nil {
		t.Fatalf("未吊销的会话应放行，实际 %v", err)
	}
	if err := c.check(ctx, "dev_missing"); err != nil {
		t.Fatalf("不存在的会话记录应按未吊销处理（旧 token / 快照丢失），实际 %v", err)
	}
}

func TestSessionRevPushImmediate(t *testing.T) {
	c := newSessionCache(func(context.Context, string) (bool, bool, error) {
		return false, true, nil // 回源永远说没吊销
	})
	ctx := context.Background()

	if err := c.check(ctx, "dev_kicked"); err != nil {
		t.Fatalf("吊销前应放行，实际 %v", err)
	}
	c.push("dev_kicked")
	if err := c.check(ctx, "dev_kicked"); !errors.Is(err, errSessionRevoked) {
		t.Fatalf("推送到达后该会话应立即失效（不依赖 TTL），实际 %v", err)
	}
}

func TestSessionRevFailsOpenOnLookupError(t *testing.T) {
	boom := errors.New("user-svc down")
	c := newSessionCache(func(context.Context, string) (bool, bool, error) {
		return false, false, boom
	})
	ctx := context.Background()

	// 无缓存 + 回源失败 → 放行（fail-open）：精确吊销延迟一个 TTL 生效的代价，
	// 小于把全站在线用户踢下线的代价。这与版本校验的 fail-closed 是刻意相反。
	if err := c.check(ctx, "dev_x"); err != nil {
		t.Fatalf("回源失败且无缓存应放行（fail-open），实际 %v", err)
	}

	// 有缓存（哪怕过期）沿用旧值：缓存说已吊销就继续拒绝——宁可多踢不少踢。
	c.mu.Lock()
	c.entries["dev_y"] = sessionEntry{revoked: true, at: time.Now().Add(-time.Hour)}
	c.entries["dev_z"] = sessionEntry{revoked: false, at: time.Now().Add(-time.Hour)}
	c.mu.Unlock()
	if err := c.check(ctx, "dev_y"); !errors.Is(err, errSessionRevoked) {
		t.Fatalf("回源故障期间已吊销的会话应继续拒绝，实际 %v", err)
	}
	if err := c.check(ctx, "dev_z"); err != nil {
		t.Fatalf("回源故障期间未吊销的会话应放行，实际 %v", err)
	}
}

func TestSessionRevStoreNeverUnrevokes(t *testing.T) {
	c := newSessionCache(func(context.Context, string) (bool, bool, error) {
		return false, true, nil
	})
	ctx := context.Background()
	c.push("dev_a") // 已吊销
	// 回源返回「未吊销」（并发推送与回源交叉）：缓存必须保留较严格的结果。
	c.store("dev_a", false, time.Now())
	if err := c.check(ctx, "dev_a"); !errors.Is(err, errSessionRevoked) {
		t.Fatalf("store 不能把已吊销的会话重新激活，实际 %v", err)
	}
}

// 端到端：经 serveAPI 的完整判定链（签名 → 版本 → sid → 闸门 → 代理）。
// user-svc 用 httptest 桩掉；「放行」表现为 502（上游不可达）——
// 这与 mfa_test 的口径一致：断言的是判定逻辑而不是代理结果。
func newGatewayWithUserStub(t *testing.T, revoked map[string]bool) (*Service, *sync.Mutex) {
	t.Helper()
	var mu sync.Mutex
	usr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		rev := revoked[r.URL.Path]
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/internal/users/") && strings.HasSuffix(r.URL.Path, "/token-version"):
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"user_id": "usr_x", "ver": 0, "status": "active"}})
		case strings.HasPrefix(r.URL.Path, "/internal/auth/session-status/"):
			sid := strings.TrimPrefix(r.URL.Path, "/internal/auth/session-status/")
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"sid": sid, "revoked": rev, "exists": true}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(usr.Close)

	for _, name := range []string{"admin", "session", "provider", "safety", "billing", "risk", "notify", "signaling"} {
		t.Setenv("SERVICE_"+strings.ToUpper(name)+"_URL", "http://127.0.0.1:1")
	}
	t.Setenv("SERVICE_USER_URL", usr.URL)
	return New(), &mu
}

func TestRevokedSessionRejectedAtGateway(t *testing.T) {
	revoked := map[string]bool{}
	s, mu := newGatewayWithUserStub(t, revoked)
	// 预置版本缓存：版本校验必须命中，否则 503 会盖过本版要验证的 401。
	s.vers.push("usr_x", 0, "")

	tok := shared.Sign(shared.Claims{Sub: "usr_x", Role: "user", SID: "dev_1"}, time.Hour)
	if code, body := callGateway(t, s, http.MethodGet, "/api/v1/users/me", tok); code == http.StatusUnauthorized {
		t.Fatalf("吊销前应放行（502 = 已过全部闸门），实际 %d（%s）", code, body)
	}

	// user-svc 推来精确吊销事件（内部端点 + 内部令牌，外部无法调用）。
	mu.Lock()
	revoked["/internal/auth/session-status/dev_1"] = true
	mu.Unlock()
	push := httptest.NewRequest(http.MethodPost, "/internal/auth/session-revoked", strings.NewReader(`{"sid":"dev_1"}`))
	push.Header.Set("X-Internal-Token", shared.InternalToken())
	rec := httptest.NewRecorder()
	s.sessionRevokedPush(rec, push)
	if rec.Code != http.StatusOK {
		t.Fatalf("推送应成功，实际 %d（%s）", rec.Code, rec.Body.String())
	}

	code, body := callGateway(t, s, http.MethodGet, "/api/v1/users/me", tok)
	if code != http.StatusUnauthorized {
		t.Fatalf("被精确吊销的会话应 401，实际 %d（%s）", code, body)
	}
	if !strings.Contains(body, "该设备的登录状态已被移除") {
		t.Fatalf("文案应说明是「这台设备被移除」而不是口令变更：%s", body)
	}

	// 其它会话不受影响：换一个 sid 应照常通过全部闸门。
	tok2 := shared.Sign(shared.Claims{Sub: "usr_x", Role: "user", SID: "dev_2"}, time.Hour)
	if code, _ := callGateway(t, s, http.MethodGet, "/api/v1/users/me", tok2); code == http.StatusUnauthorized {
		t.Fatalf("精确吊销不应波及其它会话，实际 %d", code)
	}
}

func TestOldTokenWithoutSidStillAccepted(t *testing.T) {
	s, _ := newGatewayWithUserStub(t, map[string]bool{})
	s.vers.push("usr_x", 0, "")
	// v3.13 及之前签发的 token 没有 sid：只受版本号控制，升级不踢人。
	tok := shared.Sign(shared.Claims{Sub: "usr_x", Role: "user"}, time.Hour)
	if code, _ := callGateway(t, s, http.MethodGet, "/api/v1/users/me", tok); code == http.StatusUnauthorized {
		t.Fatalf("无 sid 的旧 token 不应被会话吊销检查拒绝，实际 %d", code)
	}
}

func TestSessionStatusEndpointRequiresInternalToken(t *testing.T) {
	s := gatewayForMFA(t)
	req := httptest.NewRequest(http.MethodPost, "/internal/auth/session-revoked", strings.NewReader(`{"sid":"dev_1"}`))
	rec := httptest.NewRecorder()
	s.sessionRevokedPush(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("无内部令牌的推送应 403，实际 %d（%s）", rec.Code, rec.Body.String())
	}
	req2 := httptest.NewRequest(http.MethodPost, "/internal/auth/session-revoked", strings.NewReader(`{}`))
	req2.Header.Set("X-Internal-Token", shared.InternalToken())
	rec2 := httptest.NewRecorder()
	s.sessionRevokedPush(rec2, req2)
	if rec2.Code != http.StatusBadRequest {
		t.Fatalf("缺少 sid 的推送应 400，实际 %d", rec2.Code)
	}
}
