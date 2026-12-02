package user

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

// legacyDigest 是 v3.2 及之前写进库里的摘要算法，这里按当年实现独立复刻一份：
// 迁移测试断言的应该是「历史数据长什么样」，而不是「现在的实现输出什么」。
func legacyDigest(password, salt string) string {
	h := sha256.Sum256([]byte(salt + ":" + password))
	buf := h[:]
	for i := 0; i < 5000; i++ {
		next := sha256.Sum256(append(buf, []byte(salt)...))
		buf = next[:]
	}
	return hex.EncodeToString(buf)
}

func testService(t *testing.T) (*Service, *http.ServeMux) {
	t.Helper()
	// 参数压到最小，测试只关心行为不关心强度；生产默认参数由 shared 包的守卫测试覆盖。
	t.Setenv("PASSWORD_ARGON2_MEMORY", "8192")
	t.Setenv("PASSWORD_ARGON2_ITERATIONS", "1")
	t.Setenv("PASSWORD_ARGON2_PARALLELISM", "1")
	// 审计/通知上报失败不应影响登录与迁移逻辑，指向必然拒绝的地址快速失败。
	t.Setenv("SERVICE_RISK_URL", "http://127.0.0.1:1")
	t.Setenv("SERVICE_NOTIFY_URL", "http://127.0.0.1:1")
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	return s, mux
}

func postJSON(t *testing.T, mux *http.ServeMux, path string, body map[string]string) (int, map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	var env struct {
		Code    int            `json:"code"`
		Message string         `json:"message"`
		Data    map[string]any `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &env)
	if env.Data == nil {
		env.Data = map[string]any{"message": env.Message}
	}
	return rec.Code, env.Data
}

// 升级路径的核心保障：存量账号用旧格式密码照样能登录，
// 并且登录成功的那一刻被透明迁移到 argon2id——用户无感，运营不用批量刷库。
func TestLoginUpgradesLegacyDigestTransparently(t *testing.T) {
	s, mux := testService(t)

	salt := shared.RandomHex(8)
	if _, ok, err := s.users.Mutate("usr_demo", func(v *shared.User) error {
		v.Salt, v.PasswordHash = salt, legacyDigest("Demo@12345", salt)
		return nil
	}); err != nil || !ok {
		t.Fatalf("准备存量数据失败：ok=%v err=%v", ok, err)
	}

	code, out := postJSON(t, mux, "/api/v1/auth/login", map[string]string{
		"phone": "13900000001", "password": "Demo@12345",
	})
	if code != http.StatusOK {
		t.Fatalf("存量账号登录失败：code=%d body=%v", code, out)
	}
	if tok, _ := out["token"].(string); tok == "" {
		t.Fatal("登录未返回 token")
	}

	u, ok := s.users.Get("usr_demo")
	if !ok {
		t.Fatal("用户丢失")
	}
	if shared.PasswordSchemeOf(u.PasswordHash) != shared.Argon2Scheme {
		t.Fatalf("登录后摘要未迁移，仍是 %s", shared.PasswordSchemeOf(u.PasswordHash))
	}
	if u.Salt != "" {
		t.Fatalf("迁移后应清空独立盐列（盐已内嵌），实际 %q", u.Salt)
	}
	// 摘要里不能出现明文密码的痕迹。
	if strings.Contains(u.PasswordHash, "Demo@12345") {
		t.Fatal("摘要中出现明文密码")
	}

	// 迁移后必须还能正常登录（否则等于把账号锁死）。
	code, out = postJSON(t, mux, "/api/v1/auth/login", map[string]string{
		"phone": "13900000001", "password": "Demo@12345",
	})
	if code != http.StatusOK {
		t.Fatalf("迁移后登录失败：code=%d body=%v", code, out)
	}
}

// 密码错的时候绝不能顺手重算摘要：那意味着任何人只要提交一次
// 「手机号 + 随便一个密码」就能把别人的摘要覆盖掉。
func TestFailedLoginDoesNotTouchDigest(t *testing.T) {
	s, mux := testService(t)

	salt := shared.RandomHex(8)
	legacy := legacyDigest("Demo@12345", salt)
	if _, ok, _ := s.users.Mutate("usr_demo", func(v *shared.User) error {
		v.Salt, v.PasswordHash = salt, legacy
		return nil
	}); !ok {
		t.Fatal("准备存量数据失败")
	}

	if code, _ := postJSON(t, mux, "/api/v1/auth/login", map[string]string{
		"phone": "13900000001", "password": "Wrong@88888",
	}); code != http.StatusUnauthorized {
		t.Fatalf("错误密码应由 401 拒绝，实际 %d", code)
	}

	u, _ := s.users.Get("usr_demo")
	if u.PasswordHash != legacy || u.Salt != salt {
		t.Fatal("登录失败却改动了密码摘要")
	}
}

// 新注册账号从一开始就走 argon2id，且不再依赖独立盐列。
func TestRegisterStoresArgon2idDigest(t *testing.T) {
	s, mux := testService(t)

	code, out := postJSON(t, mux, "/api/v1/auth/register", map[string]string{
		"phone": "13700001111", "password": "Fresh@12345", "nickname": "新用户",
	})
	if code != http.StatusCreated {
		t.Fatalf("注册失败：code=%d body=%v", code, out)
	}

	uid := ""
	for _, u := range s.users.List() {
		if u.Phone == "13700001111" {
			uid = u.ID
			break
		}
	}
	if uid == "" {
		t.Fatal("注册后找不到用户")
	}
	u, _ := s.users.Get(uid)
	if shared.PasswordSchemeOf(u.PasswordHash) != shared.Argon2Scheme {
		t.Fatalf("新账号摘要不是 argon2id：%s", shared.PasswordSchemeOf(u.PasswordHash))
	}
	if u.Salt != "" {
		t.Fatalf("新账号不应再写独立盐列，实际 %q", u.Salt)
	}
	if code, out := postJSON(t, mux, "/api/v1/auth/login", map[string]string{
		"phone": "13700001111", "password": "Fresh@12345",
	}); code != http.StatusOK {
		t.Fatalf("新账号登录失败：code=%d body=%v", code, out)
	}
}

// 手机号不存在时的耗时必须与「密码错」同量级：否则登录接口就是一台
// 「这个号注册过没有」的查询机，慢的那个才是真账号。
func TestUnknownPhoneCostsSameAsWrongPassword(t *testing.T) {
	_, mux := testService(t)
	minOf := func(phone, password string) time.Duration {
		best := time.Duration(1 << 62)
		for i := 0; i < 3; i++ {
			start := time.Now()
			postJSON(t, mux, "/api/v1/auth/login", map[string]string{"phone": phone, "password": password})
			if d := time.Since(start); d < best {
				best = d
			}
		}
		return best
	}
	wrongPwd := minOf("13900000001", "Wrong@99999")
	unknown := minOf("13000000000", "Wrong@99999")
	t.Logf("耗时：密码错 %v，手机号不存在 %v", wrongPwd, unknown)
	if unknown*3 < wrongPwd {
		t.Fatalf("未注册手机号明显更快（%v vs %v），可被用于枚举平台用户", unknown, wrongPwd)
	}
}

// 种子演示账号（usr_admin / usr_demo / usr_provider_demo）必须能直接用文档里的密码登录，
// 这是运维与验收的日常入口，密码算法一换就全军覆没的话属于重大回归。
func TestSeededAccountsCanStillLogin(t *testing.T) {
	_, mux := testService(t)
	cases := []struct{ phone, password string }{
		{"13800000000", "Admin@12345"},
		{"13900000001", "Demo@12345"},
		{"13900000002", "Demo@12345"},
	}
	for _, c := range cases {
		if code, out := postJSON(t, mux, "/api/v1/auth/login", map[string]string{
			"phone": c.phone, "password": c.password,
		}); code != http.StatusOK {
			t.Fatalf("种子账号 %s 登录失败：code=%d body=%v", c.phone, code, out)
		}
	}
}
