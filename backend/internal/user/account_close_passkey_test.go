package user

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

// v3.66 注销生命周期 × 通行密钥：两个交叉洞。
//
//  1. 冷静期拦截只在口令登录路径（service.go 的 closing 分支），passkey finish
//     是免口令直达路径——closing 账号凭 passkey 可绕过冷静期正常登录拿到
//     token，「注销受理即吊销全部凭证」的闸门被打穿。修复：finish 与口令登录
//     完全同构——冷静期 403 + account_closing，冷静期已过当场 purge。
//  2. purge 匿名化只清 MFA（密钥/恢复码），WebAuthnCred 表被漏掉——closed
//     账号的凭证行（凭证 ID、公钥、用户自定义名称）无限期留存，违反 v3.50
//     「可关联到自然人的资料字段清空」口径。修复：purge 同步清场全部 passkey。
func newClosePasskeyService(t *testing.T) (*Service, *httptest.Server, *stubDownstream, *smsBox) {
	t.Helper()
	st := newStub(t)
	t.Setenv("SERVICE_NOTIFY_URL", st.srv.URL)
	t.Setenv("SMS_SECRET", "close-wa-secret")
	t.Setenv("PASSWORD_ARGON2_MEMORY", "8192")
	t.Setenv("PASSWORD_ARGON2_ITERATIONS", "1")
	t.Setenv("PASSWORD_ARGON2_PARALLELISM", "1")
	t.Setenv("LOGIN_FAIL_LIMIT", "5")
	t.Setenv("MFA_REQUIRED_ROLES", "")
	t.Setenv("WEBAUTHN_RP_ID", "localhost")
	t.Setenv("WEBAUTHN_ORIGIN", "http://localhost:5173")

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
	return svc, srv, st, box
}

func closeRegister(t *testing.T, srv *httptest.Server, phone string) (string, string) {
	t.Helper()
	c, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/register", "", "",
		map[string]any{"phone": phone, "password": "Guard@12345", "nickname": "注销passkey测试"}, "")
	if c != http.StatusCreated {
		t.Fatalf("注册应 201，实际 %d（%v）", c, out["message"])
	}
	data, _ := out["data"].(map[string]any)
	user, _ := data["user"].(map[string]any)
	tok, _ := data["token"].(string)
	return user["id"].(string), tok
}

// 冷静期内 passkey 不得登录：403 + account_closing（与口令登录同口径）；
// 三因子撤销后 passkey 登录恢复 200。
func TestPasskeyLoginBlockedDuringCloseCooldown(t *testing.T) {
	_, srv, _, box := newClosePasskeyService(t)
	phone := "13922000001"
	uid, _ := closeRegister(t, srv, phone)
	f := newFakeAuthn(t)
	bindPasskey(t, srv, uid, f, "注销前绑的钥匙")

	// 申请注销：旧 token 失效、进入冷静期。
	c, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/account/close", uid, "user",
		map[string]any{"confirm_phone": phone}, "")
	if c != http.StatusOK || out["data"].(map[string]any)["status"] != "closing" {
		t.Fatalf("注销申请应生效，实际 %d（%v）", c, out["message"])
	}

	// begin 防探测口径：closing 账号不列 allow_credentials。
	c, res, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/webauthn/login/begin", "", "",
		map[string]any{"phone": phone}, "")
	if c != http.StatusOK {
		t.Fatalf("begin 应 200，实际 %d", c)
	}
	if allow := res["data"].(map[string]any)["allow_credentials"]; allow != nil {
		t.Fatalf("closing 账号 begin 不应列 allow_credentials：%v", allow)
	}

	// finish：403 + account_closing 标记。
	sCode, sRes := passkeySignIn(t, srv, phone, f, 1)
	if sCode != http.StatusForbidden {
		t.Fatalf("冷静期内 passkey 登录应 403，实际 %d（%v）", sCode, sRes["message"])
	}
	if dataOf(sRes)["account_closing"] != true {
		t.Fatalf("应带 account_closing 标记：%v", sRes)
	}

	// 三因子撤销：申领验证码 → cancel → 恢复 active。
	c, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/account-close/code", "", "",
		map[string]any{"phone": phone, "password": "Guard@12345"}, "")
	if c != http.StatusOK {
		t.Fatalf("撤销申领应 200，实际 %d", c)
	}
	sent, ok := box.last()
	if !ok {
		t.Fatal("应投递 account_close 验证码")
	}
	c, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/account-close/cancel", "", "",
		map[string]any{"phone": phone, "password": "Guard@12345", "code": sent.Code}, "")
	if c != http.StatusOK {
		t.Fatalf("三因子撤销应 200，实际 %d", c)
	}

	// 撤销后 passkey 登录恢复（签名计数器递增）。
	if sCode, sRes = passkeySignIn(t, srv, phone, f, 2); sCode != http.StatusOK {
		t.Fatalf("撤销注销后 passkey 登录应 200，实际 %d（%v）", sCode, sRes["message"])
	}
}

// 冷静期已过：passkey 登录当场触发惰性 purge，账号匿名化 + 全部 passkey 清场。
func TestAccountPurgeWipesPasskeys(t *testing.T) {
	svc, srv, _, _ := newClosePasskeyService(t)
	phone := "13922000002"
	uid, _ := closeRegister(t, srv, phone)
	f := newFakeAuthn(t)
	bindPasskey(t, srv, uid, f, "将被清场的钥匙")

	c, _, _ := callWith(t, srv, http.MethodPost, "/api/v1/account/close", uid, "user",
		map[string]any{"confirm_phone": phone}, "")
	if c != http.StatusOK {
		t.Fatalf("注销申请应 200，实际 %d", c)
	}

	// 回拨 ClosingAt 越过冷静期（72h），模拟时间流逝。
	past := time.Now().Add(-time.Duration(CloseCooldownHours()+1) * time.Hour).Format(time.RFC3339)
	if _, ok, err := svc.users.Mutate(uid, func(v *shared.User) error {
		v.ClosingAt = past
		return nil
	}); err != nil || !ok {
		t.Fatalf("回拨 ClosingAt 失败：%v", err)
	}

	// passkey 登录：当场 purge 后 401「已完成注销」。
	if sCode, sRes := passkeySignIn(t, srv, phone, f, 1); sCode != http.StatusUnauthorized {
		t.Fatalf("冷静期已过 passkey 登录应 401，实际 %d（%v）", sCode, sRes["message"])
	}

	// 凭证已清场：表内不再有该账号的任何 passkey 记录。
	if left := svc.waCreds.Find(func(v shared.WebAuthnCred) bool { return v.UserID == uid }); len(left) != 0 {
		t.Fatalf("purge 后应清场全部 passkey，剩 %d 条", len(left))
	}
	// 账号状态已 closed、手机号已释放。
	u, ok := svc.users.Get(uid)
	if !ok || u.Status != "closed" {
		t.Fatalf("账号应已 closed，实际 %v", u.Status)
	}
}
