package user

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"liveplatform/internal/shared"
)

// v3.10：token 版本号（吊销）。
//
// 这一组关注的不是「密码能不能改」，而是「改完之后旧 token 还算不算数」：
// 网关把 claims.ver 与用户当前版本比对，落后即 401。因此每个吊销动作都必须
// 同时做到三件事：版本 +1、审计留痕、把新版本推给网关（推送 = 即时生效）。

func tokenVer(token string) int64 {
	c, err := shared.ParseToken(token)
	if err != nil {
		return -1
	}
	return c.Ver
}

// storeVer 通过内部端点读「权威版本」——这正是网关看到的那份数据，
// 比直接读内存 store 更能证明链路是通的。
func storeVer(t *testing.T, srv *httptest.Server, uid string) int64 {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/internal/users/"+uid+"/token-version", nil)
	req.Header.Set("X-Internal-Token", shared.InternalToken())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("读取 token 版本失败：%v", err)
	}
	defer resp.Body.Close()
	var env struct {
		Data map[string]any `json:"data"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&env)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("内部端点应 200，实际 %d %v", resp.StatusCode, env.Data)
	}
	v, ok := env.Data["ver"].(float64)
	if !ok {
		t.Fatalf("响应缺少 ver：%v", env.Data)
	}
	return int64(v)
}

func loginToken(t *testing.T, srv *httptest.Server, phone, pass string) string {
	t.Helper()
	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
		map[string]any{"phone": phone, "password": pass}, "")
	data, _ := out["data"].(map[string]any)
	tok, _ := data["token"].(string)
	if code != http.StatusOK || tok == "" {
		t.Fatalf("登录应 200 且带 token，实际 %d（%v）", code, out["message"])
	}
	return tok
}

func pushedPaths(st *stubDownstream) []string {
	st.mu.Lock()
	defer st.mu.Unlock()
	return append([]string(nil), st.pushed...)
}

func TestChangePasswordBumpsTokenVersion(t *testing.T) {
	srv, st := newChangeService(t)
	uid, phone := registerAndLogin(t, srv)

	oldTok := loginToken(t, srv, phone, "Guard@12345")
	if v := tokenVer(oldTok); v != 0 {
		t.Fatalf("首次登录的 token 版本应为 0，实际 %d", v)
	}

	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/change-password", uid, "user",
		map[string]any{"old_password": "Guard@12345", "new_password": "Solid@42Qm!"}, "")
	if code != http.StatusOK {
		t.Fatalf("改密应 200，实际 %d（%v）", code, out["message"])
	}
	data, _ := out["data"].(map[string]any)
	newTok, _ := data["token"].(string)
	if v := tokenVer(newTok); v != 1 {
		t.Fatalf("改密后新 token 版本应为 1，实际 %d —— 版本没跟着用户走，吊销就是空的", v)
	}
	if v := tokenVer(oldTok); v != 0 {
		t.Fatalf("旧 token 的载荷不会被改写，应仍为 0，实际 %d", v)
	}
	if v := storeVer(t, srv, uid); v != 1 {
		t.Fatalf("用户当前版本应为 1，实际 %d", v)
	}
	if n := len(pushedPaths(st)); n == 0 {
		t.Fatal("改密后必须把新版本推给网关，否则吊销要等缓存 TTL 才生效")
	}
}

func TestLogoutAllRevokesEveryDevice(t *testing.T) {
	srv, st := newChangeService(t)
	uid, phone := registerAndLogin(t, srv)
	first := loginToken(t, srv, phone, "Guard@12345")

	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/logout-all", uid, "user", nil, "")
	if code != http.StatusOK {
		t.Fatalf("退出所有设备应 200，实际 %d（%v）", code, out["message"])
	}
	data, _ := out["data"].(map[string]any)
	if data["revoked"] != true {
		t.Fatalf("响应应标记 revoked=true：%v", data)
	}
	second, _ := data["token"].(string)
	if tokenVer(second) != 1 || tokenVer(first) != 0 {
		t.Fatalf("退出后版本应为 1（旧 0 / 新 1），实际 old=%d new=%d", tokenVer(first), tokenVer(second))
	}
	if v := storeVer(t, srv, uid); v != 1 {
		t.Fatalf("存储版本应为 1，实际 %d", v)
	}

	// 再来一次：版本继续单调递增（只增不减，避免把已吊销的 token 重新激活）。
	code, out, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/logout-all", uid, "user", nil, "")
	if code != http.StatusOK {
		t.Fatalf("第二次退出应 200，实际 %d", code)
	}
	data2, _ := out["data"].(map[string]any)
	third, _ := data2["token"].(string)
	if v := tokenVer(third); v != 2 {
		t.Fatalf("第二次退出后版本应为 2，实际 %d", v)
	}
	if n := len(pushedPaths(st)); n < 2 {
		t.Fatalf("每次吊销都应推送网关，实际推送 %d 次", n)
	}
}

func TestLogoutAllRequiresLogin(t *testing.T) {
	srv, _ := newChangeService(t)
	code, _, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/logout-all", "", "", nil, "")
	if code != http.StatusUnauthorized {
		t.Fatalf("未登录应 401，实际 %d", code)
	}
}

func TestPasswordResetBumpsTokenVersion(t *testing.T) {
	freezeResetClock(t)
	srv, _, box := newResetService(t)
	uid, phone := registerAndLogin(t, srv)

	if code, data := requestReset(t, srv, phone); code != http.StatusOK || data["sent"] != true {
		t.Fatalf("申领应 200，实际 %d %v", code, data)
	}
	sent, ok := box.last()
	if !ok {
		t.Fatal("应投递验证码")
	}
	code, data, msg := confirmReset(t, srv, phone, sent.Code, "Solid@42Qm!")
	if code != http.StatusOK {
		t.Fatalf("重置应 200，实际 %d %q", code, msg)
	}
	tok, _ := data["token"].(string)
	if v := tokenVer(tok); v != 1 {
		t.Fatalf("重置后 token 版本应为 1，实际 %d", v)
	}
	if v := storeVer(t, srv, uid); v != 1 {
		t.Fatalf("重置后存储版本应为 1，实际 %d", v)
	}
}

func TestBanRevokesSessions(t *testing.T) {
	srv, _ := newChangeService(t)
	uid, _ := registerAndLogin(t, srv)

	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/users/"+uid+"/ban", "usr_admin", "admin",
		map[string]any{"reason": "v3.10 测试"}, "")
	if code != http.StatusOK {
		t.Fatalf("封禁应 200，实际 %d（%v）", code, out["message"])
	}
	if v := storeVer(t, srv, uid); v != 1 {
		t.Fatalf("封禁应把版本推进一步，实际 %d", v)
	}
}

func TestTokenVersionEndpointNeedsInternalToken(t *testing.T) {
	srv, _ := newChangeService(t)
	uid, _ := registerAndLogin(t, srv)

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/internal/users/"+uid+"/token-version", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("无内部令牌应 403，实际 %d", resp.StatusCode)
	}

	if v := storeVer(t, srv, uid); v != 0 {
		t.Fatalf("新注册用户版本应为 0，实际 %d", v)
	}
	// 端点只暴露版本与状态，不应带出手机号等身份字段。
	req2, _ := http.NewRequest(http.MethodGet, srv.URL+"/internal/users/"+uid+"/token-version", nil)
	req2.Header.Set("X-Internal-Token", shared.InternalToken())
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp2.Body.Close()
	var env struct {
		Data map[string]any `json:"data"`
	}
	_ = json.NewDecoder(resp2.Body).Decode(&env)
	for _, k := range []string{"phone", "nickname", "password_hash", "birth_date"} {
		if _, leaked := env.Data[k]; leaked {
			t.Fatalf("版本端点不应返回 %s：%v", k, env.Data)
		}
	}
}
