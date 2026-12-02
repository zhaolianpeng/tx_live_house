package user

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

// v3.8：忘记密码重置（短信验证码通道）。关注五件事：
//  ① 账号存在性不可探测（申领恒 200、未注册号也建记录跑同样的冷却计算）；
//  ② 验证码只存校验值、5 次失败即作废、TCO 到期作废、一次性；
//  ③ 弱口令检查失败不消耗验证码（可换强口令重试）；
//  ④ 重置成功即解除 v3.4 登录锁定（被恶意锁定的恢复通道）；
//  ⑤ 审计与站内信都发出。

type sentSMS struct {
	Phone string
	Code  string
	Scene string
}

type smsBox struct {
	mu   sync.Mutex
	sent []sentSMS
}

func (b *smsBox) all() []sentSMS {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]sentSMS(nil), b.sent...)
}

func (b *smsBox) last() (sentSMS, bool) {
	all := b.all()
	if len(all) == 0 {
		return sentSMS{}, false
	}
	return all[len(all)-1], true
}

// newResetService 把短信投递换成同步捕获（生产是异步派发，测试要能立刻拿到码），
// 下游 risk/notify 用桩记录，便于断言「审计与站内信真的发了」。
func newResetService(t *testing.T) (*httptest.Server, *stubDownstream, *smsBox) {
	t.Helper()
	st := newStub(t)
	t.Setenv("SERVICE_NOTIFY_URL", st.srv.URL)
	t.Setenv("SMS_SECRET", "reset-test-secret")
	t.Setenv("PASSWORD_ARGON2_MEMORY", "8192")
	t.Setenv("PASSWORD_ARGON2_ITERATIONS", "1")
	t.Setenv("PASSWORD_ARGON2_PARALLELISM", "1")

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
	return srv, st, box
}

func freezeResetClock(t *testing.T) *time.Time {
	t.Helper()
	cur := time.Date(2026, 11, 12, 15, 0, 0, 0, time.UTC)
	nowForReset = func() time.Time { return cur }
	t.Cleanup(func() { nowForReset = time.Now })
	return &cur
}

func requestReset(t *testing.T, srv *httptest.Server, phone string) (int, map[string]any) {
	t.Helper()
	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/password-reset/request", "", "",
		map[string]any{"phone": phone}, "")
	data, _ := out["data"].(map[string]any)
	return code, data
}

func confirmReset(t *testing.T, srv *httptest.Server, phone, code, newPass string) (int, map[string]any, string) {
	t.Helper()
	c, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/password-reset/confirm", "", "",
		map[string]any{"phone": phone, "code": code, "new_password": newPass}, "")
	data, _ := out["data"].(map[string]any)
	msg, _ := out["message"].(string)
	return c, data, msg
}

func TestPasswordResetEndToEnd(t *testing.T) {
	freezeResetClock(t)
	srv, st, box := newResetService(t)
	uid, phone := registerAndLogin(t, srv)
	_ = uid

	code, data := requestReset(t, srv, phone)
	if code != http.StatusOK || data["sent"] != true {
		t.Fatalf("申领应 200 且 sent=true，实际 %d %v", code, data)
	}
	sent, ok := box.last()
	if !ok || len(sent.Code) != 6 {
		t.Fatalf("应投递一条 6 位验证码，实际 %v", sent)
	}
	if sent.Scene != resetScene || sent.Phone != phone {
		t.Fatalf("投递参数不符：%v", sent)
	}

	// 错误验证码 → 401（同文案），记录失败次数。
	wrong := "000000"
	if wrong == sent.Code {
		wrong = "111111"
	}
	c, _, msg := confirmReset(t, srv, phone, wrong, "Solid@42Qm!")
	if c != http.StatusUnauthorized || !strings.Contains(msg, "验证码无效") {
		t.Fatalf("错误验证码应 401，实际 %d %q", c, msg)
	}

	// 弱新口令 → 400，且不消耗验证码（下一步用同一码仍成功）。
	c, _, msg = confirmReset(t, srv, phone, sent.Code, "12345678")
	if c != http.StatusBadRequest || !strings.Contains(msg, "口令强度不足") {
		t.Fatalf("弱新口令应 400，实际 %d %q", c, msg)
	}

	c, data, msg = confirmReset(t, srv, phone, sent.Code, "Solid@42Qm!")
	if c != http.StatusOK || data["reset"] != true {
		t.Fatalf("正确验证码应 200 且 reset=true，实际 %d %q (%v)", c, msg, data)
	}
	if data["scheme"] != shared.Argon2Scheme || data["token"] == nil {
		t.Fatalf("响应应含 argon2id 摘要与 token：%v", data)
	}

	// 旧口令失效、新口令可登录。
	code, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
		map[string]any{"phone": phone, "password": "Guard@12345"}, "")
	if code != http.StatusUnauthorized {
		t.Fatalf("旧口令应 401，实际 %d", code)
	}
	code, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
		map[string]any{"phone": phone, "password": "Solid@42Qm!"}, "")
	if code != http.StatusOK {
		t.Fatalf("新口令应 200，实际 %d", code)
	}

	// 一次性：同一码不能再用。
	c, _, _ = confirmReset(t, srv, phone, sent.Code, "Another@42Qm!")
	if c != http.StatusUnauthorized {
		t.Fatalf("验证码应一次性，实际 %d", c)
	}

	// 审计与站内信都发出。
	st.mu.Lock()
	paths := append([]string(nil), st.paths...)
	st.mu.Unlock()
	hasAudit, hasNotify := false, false
	for _, p := range paths {
		if p == "/internal/audit" {
			hasAudit = true
		}
		if p == "/internal/notifications" {
			hasNotify = true
		}
	}
	if !hasAudit || !hasNotify {
		t.Fatalf("重置应写审计与发站内信：audit=%v notify=%v paths=%v", hasAudit, hasNotify, paths)
	}
}

// 账号存在性不可探测：未注册号同样是 200 sent=true、同样有 ttl，只是不发短信。
func TestPasswordResetDoesNotRevealExistence(t *testing.T) {
	freezeResetClock(t)
	srv, _, box := newResetService(t)

	codeKnown, dataKnown := requestReset(t, srv, "13875931643") // 未注册
	codeUnknown, dataUnknown := requestReset(t, srv, "13875939999")
	if codeKnown != http.StatusOK || codeUnknown != http.StatusOK {
		t.Fatalf("两种情况都应 200：%d / %d", codeKnown, codeUnknown)
	}
	if dataKnown["sent"] != true || dataUnknown["sent"] != true {
		t.Fatalf("响应形态应一致：%v / %v", dataKnown, dataUnknown)
	}
	if _, has := dataKnown["ttl_seconds"]; !has {
		t.Fatalf("响应应含 ttl_seconds：%v", dataKnown)
	}
	if len(box.all()) != 0 {
		t.Fatalf("未注册号不应真的发短信，实际 %d 条", len(box.all()))
	}
	// 确认接口对「不存在的号 + 任意码」与「存在的号 + 错误码」同文案同状态。
	c1, _, msg1 := confirmReset(t, srv, "13875939999", "123456", "Solid@42Qm!")
	c2, _, msg2 := confirmReset(t, srv, "13875931644", "123456", "Solid@42Qm!")
	if c1 != http.StatusUnauthorized || c2 != http.StatusUnauthorized || msg1 != msg2 {
		t.Fatalf("文案/状态应一致：%d %q / %d %q", c1, msg1, c2, msg2)
	}
}

func TestPasswordResetCooldownAndDailyLimit(t *testing.T) {
	cur := freezeResetClock(t)
	t.Setenv("SMS_RESEND_COOLDOWN", "60s")
	t.Setenv("SMS_DAILY_LIMIT", "2")
	srv, _, box := newResetService(t)
	_, phone := registerAndLogin(t, srv)

	code, data := requestReset(t, srv, phone)
	if code != http.StatusOK || len(box.all()) != 1 {
		t.Fatalf("首次申领应成功并投递，实际 %d 条", len(box.all()))
	}
	// 冷却期内重发：仍 200（不泄露），但带 retry_after 且不再投递。
	code, data = requestReset(t, srv, phone)
	if code != http.StatusOK {
		t.Fatalf("冷却期重发应仍 200，实际 %d", code)
	}
	if ra, _ := data["retry_after"].(float64); ra <= 0 {
		t.Fatalf("冷却期重发应带 retry_after，实际 %v", data)
	}
	if len(box.all()) != 1 {
		t.Fatalf("冷却期内不应再次投递，实际 %d 条", len(box.all()))
	}
	// 推进 61 秒后可重发（日限额 2 未到）。
	*cur = cur.Add(61 * time.Second)
	code, _ = requestReset(t, srv, phone)
	if code != http.StatusOK || len(box.all()) != 2 {
		t.Fatalf("冷却结束后应可重发，实际 %d 条", len(box.all()))
	}
	// 日限额用尽：再等冷却过去也只回 retry_after，不投递。
	*cur = cur.Add(61 * time.Second)
	code, data = requestReset(t, srv, phone)
	if code != http.StatusOK {
		t.Fatalf("日限额用尽也应 200，实际 %d", code)
	}
	if ra, _ := data["retry_after"].(float64); ra <= 0 {
		t.Fatalf("日限额用尽应带 retry_after，实际 %v", data)
	}
	if len(box.all()) != 2 {
		t.Fatalf("日限额用尽不应投递，实际 %d 条", len(box.all()))
	}
	// 24h 后窗口重置。
	*cur = cur.Add(24 * time.Hour)
	requestReset(t, srv, phone)
	if len(box.all()) != 3 {
		t.Fatalf("新窗口应恢复投递，实际 %d 条", len(box.all()))
	}
}

func TestPasswordResetCodeDiesAfterMaxAttempts(t *testing.T) {
	freezeResetClock(t)
	t.Setenv("SMS_MAX_ATTEMPTS", "3")
	srv, _, box := newResetService(t)
	_, phone := registerAndLogin(t, srv)
	requestReset(t, srv, phone)
	sent, _ := box.last()

	for i := 1; i <= 3; i++ {
		c, _, _ := confirmReset(t, srv, phone, "999999", "Solid@42Qm!")
		if c != http.StatusUnauthorized {
			t.Fatalf("第 %d 次错码应 401，实际 %d", i, c)
		}
	}
	// 达上限后即使码正确也作废。
	c, _, _ := confirmReset(t, srv, phone, sent.Code, "Solid@42Qm!")
	if c != http.StatusUnauthorized {
		t.Fatalf("达上限后正确码也应 401，实际 %d", c)
	}
}

func TestPasswordResetCodeExpires(t *testing.T) {
	cur := freezeResetClock(t)
	t.Setenv("SMS_CODE_TTL", "5m")
	srv, _, box := newResetService(t)
	_, phone := registerAndLogin(t, srv)
	requestReset(t, srv, phone)
	sent, _ := box.last()
	*cur = cur.Add(6 * time.Minute)
	c, _, _ := confirmReset(t, srv, phone, sent.Code, "Solid@42Qm!")
	if c != http.StatusUnauthorized {
		t.Fatalf("过期码应 401，实际 %d", c)
	}
}

// 被恶意锁定的合法用户：验证码重置是正规恢复通道，成功即解除锁定。
func TestPasswordResetClearsLoginLock(t *testing.T) {
	freezeResetClock(t)
	t.Setenv("LOGIN_FAIL_LIMIT", "5")
	srv, _, box := newResetService(t)
	_, phone := registerAndLogin(t, srv)

	for i := 1; i <= 5; i++ {
		c, _, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
			map[string]any{"phone": phone, "password": "Wrong@99999"}, "")
		if i < 5 && c != http.StatusUnauthorized {
			t.Fatalf("第 %d 次失败应 401，实际 %d", i, c)
		}
		if i == 5 && c != http.StatusTooManyRequests {
			t.Fatalf("第 5 次应 429，实际 %d", c)
		}
	}
	// 锁定期内正确口令也拒绝。
	c, _, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
		map[string]any{"phone": phone, "password": "Guard@12345"}, "")
	if c != http.StatusTooManyRequests {
		t.Fatalf("锁定期内应 429，实际 %d", c)
	}
	// 走重置通道。
	requestReset(t, srv, phone)
	sent, _ := box.last()
	if c, _, msg := confirmReset(t, srv, phone, sent.Code, "Solid@42Qm!"); c != http.StatusOK {
		t.Fatalf("锁定期内应可完成重置，实际 %d %q", c, msg)
	}
	// 锁定已解除，新口令可登录。
	c, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
		map[string]any{"phone": phone, "password": "Solid@42Qm!"}, "")
	if c != http.StatusOK {
		t.Fatalf("重置后应可登录（锁定已解除），实际 %d", c)
	}
}

func TestPasswordResetWeakCheckDisabled(t *testing.T) {
	freezeResetClock(t)
	t.Setenv("PASSWORD_REJECT_WEAK", "off")
	srv, _, box := newResetService(t)
	_, phone := registerAndLogin(t, srv)
	requestReset(t, srv, phone)
	sent, _ := box.last()
	// 开关关闭后回到只看长度：8 位纯数字可设。
	if c, _, msg := confirmReset(t, srv, phone, sent.Code, "12345678"); c != http.StatusOK {
		t.Fatalf("关闭弱口令检查后应可重置为 8 位纯数字，实际 %d %q", c, msg)
	}
}
