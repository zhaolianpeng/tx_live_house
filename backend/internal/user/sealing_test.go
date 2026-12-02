package user

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"liveplatform/internal/shared"
)

// v3.11：密码摘要信封加密的用户侧行为。
//
// 重点不是「AES 能不能加解密」（shared 包已覆盖），而是三件事：
//  ① 新写入一律是密文（注册 / 改密 / 重置都不漏）；
//  ② 存量明文摘要在登录成功时被惰性重封，不需要批量刷库；
//  ③ 轮换密钥后，登录过的账号会换到新密钥（否则删旧密钥那天就全线登不上）。

func boxKey(seed byte) string {
	return base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{seed}, 32))
}

func enableSealing(t *testing.T) {
	t.Helper()
	t.Setenv("SECRET_BOX_KEYS", "k1:"+boxKey(3))
	t.Setenv("SECRET_BOX_KEY_ID", "k1")
}

// sealingStatus 读内部诊断端点：这正是运维用来判断「迁移有没有在推进」的那份数据。
func sealingStatus(t *testing.T, srv *httptest.Server) map[string]any {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/internal/auth/password-sealing", nil)
	req.Header.Set("X-Internal-Token", shared.InternalToken())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("读取加密状态失败：%v", err)
	}
	defer resp.Body.Close()
	var env struct {
		Data map[string]any `json:"data"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&env)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("加密状态端点应 200，实际 %d", resp.StatusCode)
	}
	return env.Data
}

func numOf(m map[string]any, k string) int {
	if v, ok := m[k].(float64); ok {
		return int(v)
	}
	return -1
}

func TestRegisterStoresSealedHash(t *testing.T) {
	enableSealing(t)
	srv, _ := newTestServer(t)

	phone := "13875931671"
	code, _, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/register", "", "",
		map[string]any{"phone": phone, "password": "Sealed@42Qm", "nickname": "加密测试"}, "")
	if code != http.StatusCreated {
		t.Fatalf("注册应 201，实际 %d", code)
	}
	st := sealingStatus(t, srv)
	if st["enabled"] != true || st["key_id"] != "k1" {
		t.Fatalf("应对运营可见「已启用 + 活跃 key id」，实际 %v", st)
	}
	if numOf(st, "plain") != 0 {
		t.Fatalf("启用加密后不应再有明文摘要，实际 %v", st)
	}
	if numOf(st, "sealed") < 4 { // 3 个种子账号 + 新注册
		t.Fatalf("种子与新注册账号都应已加密，实际 %v", st)
	}

	// 加密之后口令校验必须照样通过（解封路径是唯一入口）。
	code, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
		map[string]any{"phone": phone, "password": "Sealed@42Qm"}, "")
	if code != http.StatusOK {
		t.Fatalf("密文摘要应可正常登录，实际 %d", code)
	}
	code, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
		map[string]any{"phone": phone, "password": "Wrong@42Qm"}, "")
	if code != http.StatusUnauthorized {
		t.Fatalf("错误口令仍应 401，实际 %d", code)
	}
}

func TestLegacyPlaintextHashSealsOnLogin(t *testing.T) {
	// 先在未启用加密的实例上注册（等价于 v3.10 的存量数据），再切到启用加密。
	t.Setenv("SECRET_BOX_KEYS", "")
	t.Setenv("SECRET_BOX_KEY_ID", "")
	srv, _ := newTestServer(t)
	phone := "13875931672"
	if code, _, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/register", "", "",
		map[string]any{"phone": phone, "password": "Legacy@42Qm", "nickname": "存量"}, ""); code != http.StatusCreated {
		t.Fatalf("注册应 201，实际 %d", code)
	}
	if st := sealingStatus(t, srv); st["enabled"] != false || numOf(st, "plain") == 0 {
		t.Fatalf("未配置密钥时都应是明文，实际 %v", st)
	}

	// 开启加密（进程内无需重启：密钥环按环境变量内容缓存）。
	enableSealing(t)
	if st := sealingStatus(t, srv); st["enabled"] != true {
		t.Fatalf("切换配置后应立即生效，实际 %v", st)
	}
	before := sealingStatus(t, srv)
	if numOf(before, "sealed") != 0 {
		t.Fatalf("切换那一刻不应凭空出现密文，实际 %v", before)
	}

	// 登录成功 → 惰性重封：不需要批量刷库、也不需要用户重设口令。
	if code, _, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
		map[string]any{"phone": phone, "password": "Legacy@42Qm"}, ""); code != http.StatusOK {
		t.Fatalf("明文存量账号应能登录，实际 %d", code)
	}
	after := sealingStatus(t, srv)
	if numOf(after, "sealed") != 1 || numOf(after, "plain") != numOf(before, "plain")-1 {
		t.Fatalf("登录后该账号应转为密文（sealed 1，plain 减 1），实际 %v", after)
	}
	// 再登录一次仍然通过（说明写回的是可解密的密文，而不是坏数据）。
	if code, _, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
		map[string]any{"phone": phone, "password": "Legacy@42Qm"}, ""); code != http.StatusOK {
		t.Fatalf("重封后应仍可登录，实际 %d", code)
	}
}

func TestKeyRotationResealsOnLogin(t *testing.T) {
	enableSealing(t)
	srv, _ := newTestServer(t)
	phone := "13875931673"
	callWith(t, srv, http.MethodPost, "/api/v1/auth/register", "", "",
		map[string]any{"phone": phone, "password": "Rotate@42Qm", "nickname": "轮换"}, "")

	// 轮换：新增 k2 并设为活跃，k1 保留在环里（否则存量记录立刻解不开）。
	t.Setenv("SECRET_BOX_KEYS", "k1:"+boxKey(3)+",k2:"+boxKey(5))
	t.Setenv("SECRET_BOX_KEY_ID", "k2")
	st := sealingStatus(t, srv)
	if st["key_id"] != "k2" || numOf(st, "stale") == 0 {
		t.Fatalf("轮换后应能看到「仍在用旧密钥」的记录数，实际 %v", st)
	}

	// 登录一次即换到新密钥。
	if code, _, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
		map[string]any{"phone": phone, "password": "Rotate@42Qm"}, ""); code != http.StatusOK {
		t.Fatalf("轮换后旧密钥加密的账号应仍可登录，实际 %d", code)
	}
	after := sealingStatus(t, srv)
	if numOf(after, "stale") != numOf(st, "stale")-1 {
		t.Fatalf("登录过的账号应换到新密钥（stale 减 1），实际 %v → %v", st, after)
	}
}

func TestChangePasswordSealsNewHash(t *testing.T) {
	enableSealing(t)
	srv, _ := newTestServer(t)
	uid, phone := registerAndLogin(t, srv)

	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/change-password", uid, "user",
		map[string]any{"old_password": "Guard@12345", "new_password": "Sealed@42Qm"}, "")
	data, _ := out["data"].(map[string]any)
	if code != http.StatusOK || data["sealed"] != true {
		t.Fatalf("改密应 200 且标记 sealed=true，实际 %d %v", code, data)
	}
	if code, _, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
		map[string]any{"phone": phone, "password": "Sealed@42Qm"}, ""); code != http.StatusOK {
		t.Fatalf("改密后的新口令应可登录，实际 %d", code)
	}
	if st := sealingStatus(t, srv); numOf(st, "plain") != 0 || numOf(st, "stale") != 0 {
		t.Fatalf("改密后不应留下明文或旧密钥记录，实际 %v", st)
	}
}

// 种子账号用的是固定 id（usr_admin 等）。若「先随机 id 加密、再改 id」，
// 摘要就会用错误的 AAD 封起来 —— 表现是「账号存在但永远登不上」。
// 这条用例是那个 bug 的回归护栏（冒烟第一次跑就撞上了）。
func TestSeedAccountsLoginWithSealing(t *testing.T) {
	enableSealing(t)
	srv, _ := newTestServer(t)
	cases := []struct{ phone, pass string }{
		{"13800000000", "Admin@12345"},
		{"13900000001", "Demo@12345"},
		{"13900000002", "Demo@12345"},
	}
	for _, tc := range cases {
		code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
			map[string]any{"phone": tc.phone, "password": tc.pass}, "")
		if code != http.StatusOK {
			t.Errorf("种子账号 %s 在启用信封加密后应能登录，实际 %d（%v）",
				tc.phone, code, out["message"])
		}
	}
}

func TestSealingStatusRequiresInternalToken(t *testing.T) {
	enableSealing(t)
	srv, _ := newTestServer(t)
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/internal/auth/password-sealing", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("无内部令牌应 403，实际 %d", resp.StatusCode)
	}
	// 端点只暴露计数与 key id，不暴露任何摘要/手机号。
	req2, _ := http.NewRequest(http.MethodGet, srv.URL+"/internal/auth/password-sealing", nil)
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
	for _, k := range []string{"password_hash", "hash", "phone", "sealed_sample"} {
		if _, leaked := env.Data[k]; leaked {
			t.Fatalf("加密状态端点不应返回 %s：%v", k, env.Data)
		}
	}
}
