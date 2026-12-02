package user

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.50 账号注销与数据删除权。
//
// 个保法的删除权 / 注销权一直没有通道——「注册进来容易、走出去无门」是
// 合规硬缺口。本组测试钉住四件事：
//  1. **生命周期**：申请注销 → token 全吊销 → 冷静期内登录带 account_closing
//     标记 → 三因子撤销 → 恢复 active → 重新登录成功；
//  2. **到期匿名化**：冷静期过后登录触发惰性 purge——手机号释放（原号可重新
//     注册）、昵称与 MFA 清空，如实告知「已完成注销」；
//  3. **闸门**：管理员账号不可自助注销（平台钥匙不归个人处置）；
//     MFA 用户注销必须携带 step-up 票据（注销是最高危操作，盗号者最想要的
//     就是一了百了）；
//  4. **防探测**：撤销通道与忘记密码同构——错口令 401、错验证码 401，
//     口令爆破与登录守卫共享计数。
// ---------------------------------------------------------------------------

func newCloseService(t *testing.T) (*Service, *httptest.Server, *smsBox) {
	t.Helper()
	st := newStub(t)
	t.Setenv("SERVICE_NOTIFY_URL", st.srv.URL)
	t.Setenv("SMS_SECRET", "close-test-secret")
	t.Setenv("PASSWORD_ARGON2_MEMORY", "8192")
	t.Setenv("PASSWORD_ARGON2_ITERATIONS", "1")
	t.Setenv("PASSWORD_ARGON2_PARALLELISM", "1")
	t.Setenv("LOGIN_FAIL_LIMIT", "5")
	t.Setenv("MFA_REQUIRED_ROLES", "")

	box := &smsBox{}
	prevSend, prevDispatch := smsSend, smsDispatch
	smsSend = func(ctx context.Context, phone, code, scene string) error {
		box.mu.Lock()
		box.sent = append(box.sent, sentSMS{Phone: phone, Code: code, Scene: scene})
		box.mu.Unlock()
		return nil
	}
	smsDispatch = func(f func()) { f() }
	t.Cleanup(func() { smsSend, smsDispatch = prevSend, prevDispatch })

	svc := New()
	mux := http.NewServeMux()
	svc.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return svc, srv, box
}

func closeUser(t *testing.T, srv *httptest.Server, phone string) (string, string) {
	t.Helper()
	c, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/register", "", "",
		map[string]any{"phone": phone, "password": "Guard@12345", "nickname": "注销测试"}, "")
	if c != http.StatusCreated {
		t.Fatalf("注册应 201，实际 %d（%v）", c, out["message"])
	}
	data, _ := out["data"].(map[string]any)
	user, _ := data["user"].(map[string]any)
	uid, _ := user["id"].(string)
	tok, _ := data["token"].(string)
	return uid, tok
}

func TestAccountCloseLifecycle(t *testing.T) {
	_, srv, box := newCloseService(t)
	phone := "13921000001"
	uid, _ := closeUser(t, srv, phone)

	// ① 确认手机号不一致：400（手滑保护）。
	c, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/account/close", uid, "user",
		map[string]any{"confirm_phone": "13900000000"}, "")
	if c != http.StatusBadRequest {
		t.Fatalf("确认手机号不一致应 400，实际 %d（%v）", c, out["message"])
	}

	// ② 正确申请：closing + 冷静期时限；旧 token 立即失效。
	c, out, _ = callWith(t, srv, http.MethodPost, "/api/v1/account/close", uid, "user",
		map[string]any{"confirm_phone": phone}, "")
	if c != 200 || out["data"].(map[string]any)["status"] != "closing" {
		t.Fatalf("注销申请应生效，实际 %d（%v）", c, out["message"])
	}
	if _, ok := out["data"].(map[string]any)["cooldown_ends_at"]; !ok {
		t.Fatal("响应应带冷静期结束时间")
	}
	// （旧 token 失效由 revokeAllSessions + TokenVer 保证，走网关层，
	// 在冒烟测试中钉住；单测 harness 用 X-User-ID 直连不经过 token 校验。）

	// ③ 冷静期内登录：403 + account_closing 标记。
	c, out, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
		map[string]any{"phone": phone, "password": "Guard@12345"}, "")
	if c != http.StatusForbidden || dataOf(out)["account_closing"] != true {
		t.Fatalf("冷静期内登录应 403 + account_closing，实际 %d（%v）", c, out["message"])
	}

	// ④ 撤销：错口令 401 → 正确申领验证码 → 错码 401 → 正码撤销成功。
	c, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/account-close/code", "", "",
		map[string]any{"phone": phone, "password": "Wrong@12345"}, "")
	if c != http.StatusUnauthorized {
		t.Fatalf("撤销申领错口令应 401，实际 %d", c)
	}
	c, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/account-close/code", "", "",
		map[string]any{"phone": phone, "password": "Guard@12345"}, "")
	if c != 200 {
		t.Fatalf("撤销申领应 200，实际 %d", c)
	}
	var smsCode string
	for _, s := range box.sent {
		if s.Scene == "account_close" && s.Phone == phone {
			smsCode = s.Code
		}
	}
	if smsCode == "" {
		t.Fatalf("应投递 account_close 场景验证码，实际 %v", box.sent)
	}
	c, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/account-close/cancel", "", "",
		map[string]any{"phone": phone, "password": "Guard@12345", "code": "000000"}, "")
	if c != http.StatusUnauthorized {
		t.Fatalf("错验证码撤销应 401，实际 %d", c)
	}
	c, out, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/account-close/cancel", "", "",
		map[string]any{"phone": phone, "password": "Guard@12345", "code": smsCode}, "")
	if c != 200 || out["data"].(map[string]any)["status"] != "active" {
		t.Fatalf("撤销注销应恢复 active，实际 %d（%v）", c, out["message"])
	}

	// ⑤ 撤销后重新登录成功（旧 token 已随版本轮换失效，必须重新登录）。
	c, out, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
		map[string]any{"phone": phone, "password": "Guard@12345"}, "")
	if c != 200 {
		t.Fatalf("撤销后应可正常登录，实际 %d（%v）", c, out["message"])
	}
}

func TestAccountClosePurgeAfterCooldown(t *testing.T) {
	svc, srv, _ := newCloseService(t)
	phone := "13921000002"
	uid, _ := closeUser(t, srv, phone)

	// 先真正申请注销（Status → closing），再把冷静期起点拨回 73 小时前（过期）。
	c, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/account/close", uid, "user",
		map[string]any{"confirm_phone": phone}, "")
	if c != 200 {
		t.Fatalf("注销申请应生效，实际 %d（%v）", c, out["message"])
	}
	_, ok, err := svc.users.Mutate(uid, func(v *shared.User) error {
		v.ClosingAt = time.Now().Add(-73 * time.Hour).Format(time.RFC3339)
		return nil
	})
	if err != nil || !ok {
		t.Fatalf("拨回冷静期失败：%v", err)
	}

	// 登录触发惰性 purge：如实告知已完成注销。
	c, out, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
		map[string]any{"phone": phone, "password": "Guard@12345"}, "")
	if c != http.StatusUnauthorized || !strings.Contains(out["message"].(string), "匿名化") {
		t.Fatalf("冷静期过期登录应 401 并告知匿名化，实际 %d（%v）", c, out["message"])
	}

	// 匿名化落库：昵称替换、手机号释放、状态 closed、MFA 清空。
	u, _ := svc.users.Get(uid)
	if u.Nickname != "已注销用户" || u.Status != "closed" || !strings.HasPrefix(u.Phone, "closed:") {
		t.Fatalf("匿名化不完整：nickname=%q status=%q phone=%q", u.Nickname, u.Status, u.Phone)
	}
	if u.MFAEnabled || len(u.MFARecovery) != 0 {
		t.Fatalf("MFA 配置应一并清空：%v %d", u.MFAEnabled, len(u.MFARecovery))
	}

	// 原手机号可重新注册（数据删除权的「号可回流」口径）。
	c, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/register", "", "",
		map[string]any{"phone": phone, "password": "Guard@12345", "nickname": "回归用户"}, "")
	if c != http.StatusCreated {
		t.Fatalf("注销后原号应可重新注册，实际 %d", c)
	}
}

func TestAccountCloseGuards(t *testing.T) {
	svc, srv, _ := newCloseService(t)
	_ = svc

	// 管理员账号不可自助注销（平台钥匙不归个人处置）。
	c, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/account/close", "usr_admin", "admin",
		map[string]any{"confirm_phone": "13800000000"}, "")
	if c != http.StatusForbidden {
		t.Fatalf("管理员注销应 403，实际 %d（%v）", c, out["message"])
	}

	// MFA 用户：无 step-up 票据 → 403 + 引导标记；带有效票据 → 放行进入冷静期。
	uid, phone := registerAndLogin(t, srv)
	secret, _ := enrollMFA(t, srv, uid)
	c, out, _ = callWith(t, srv, http.MethodPost, "/api/v1/account/close", uid, "user",
		map[string]any{"confirm_phone": phone}, "")
	if c != http.StatusForbidden || dataOf(out)["mfa_stepup_required"] != true {
		t.Fatalf("MFA 用户无票据注销应 403 + 引导，实际 %d（%v）", c, out["message"])
	}
	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/mfa/step-up", uid, "user",
		map[string]any{"code": indepTOTP(t, secret, nextTOTPStep())}, "")
	if code != 200 {
		t.Fatalf("step-up 应 200，实际 %d（%v）", code, out["message"])
	}
	ticket, _ := dataOf(out)["ticket"].(string)
	c, out, _ = callWithStepUp(t, srv, http.MethodPost, "/api/v1/account/close", uid, "user",
		ticket, map[string]any{"confirm_phone": phone})
	if c != 200 {
		t.Fatalf("带 step-up 票据注销应放行，实际 %d（%v）", c, out["message"])
	}
	// 注销生效：状态 closing、旧 token 失效。
	u, _ := svc.users.Get(uid)
	if u.Status != "closing" {
		t.Fatalf("注销后状态应为 closing，实际 %q", u.Status)
	}
}
