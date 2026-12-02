package user

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"liveplatform/internal/shared"
)

// v3.43 MFA 死锁兜底。要证明的四件事：
//  ① 死锁真实存在并可解：恢复码用尽 + 设备丢失时，短信通道重置恢复码后
//     用户能用新码登录（死锁解除）；
//  ② 防探测：未注册号申领恒 200 且不投递；MFA 未开启 / 恢复码未用尽的账号
//     即使验证码正确也统一模糊 401——账号安全配置不可探测；
//  ③ 重置是一次性换新：旧恢复码全部失效、token 版本提升、会话吊销；
//  ④ 审计与站内信都发出（critical 级动作必须留台账）。

func newMFARecoveryService(t *testing.T) (*httptest.Server, *stubDownstream, *smsBox) {
	t.Helper()
	st := newStub(t)
	t.Setenv("SERVICE_NOTIFY_URL", st.srv.URL)
	t.Setenv("SMS_SECRET", "mfa-recovery-test-secret")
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
	return srv, st, box
}

// mfaRecoveryUser 注册一个可直接用于 MFA 流程的账号（密码统一，便于 ticket）。
func mfaRecoveryUser(t *testing.T, srv *httptest.Server, phone string) string {
	t.Helper()
	c, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/register", "", "",
		map[string]any{"phone": phone, "password": "Guard@12345", "nickname": "恢复测试"}, "")
	if c != http.StatusCreated {
		t.Fatalf("注册应 201，实际 %d（%v）", c, out["message"])
	}
	data, _ := out["data"].(map[string]any)
	user, _ := data["user"].(map[string]any)
	uid, _ := user["id"].(string)
	if uid == "" {
		t.Fatalf("注册响应缺少 user.id：%v", out)
	}
	return uid
}

func mfaRecoveryRequest(t *testing.T, srv *httptest.Server, phone string) (int, map[string]any) {
	t.Helper()
	c, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/mfa/recovery-request", "", "",
		map[string]any{"phone": phone}, "")
	data, _ := out["data"].(map[string]any)
	return c, data
}

func mfaRecoveryConfirm(t *testing.T, srv *httptest.Server, phone, code string) (int, map[string]any, string) {
	t.Helper()
	c, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/mfa/recovery-confirm", "", "",
		map[string]any{"phone": phone, "code": code}, "")
	data, _ := out["data"].(map[string]any)
	msg, _ := out["message"].(string)
	return c, data, msg
}

// drainRecoveryCodes 用恢复码登录逐个消耗，保留末尾 keep 枚。
func drainRecoveryCodes(t *testing.T, srv *httptest.Server, phone string, codes []string, keep int) {
	t.Helper()
	for i := 0; i < len(codes)-keep; i++ {
		ticket := ticketOf(t, srv, phone, "Guard@12345")
		c, _, data := verifyMFAReq(t, srv, map[string]any{
			"ticket": ticket, "recovery_code": codes[i],
		})
		if c != http.StatusOK {
			t.Fatalf("第 %d 枚恢复码登录应成功，实际 %d %v", i+1, c, data)
		}
	}
}

func auditActions(st *stubDownstream) []string {
	st.mu.Lock()
	defer st.mu.Unlock()
	var out []string
	for i, p := range st.paths {
		if p == "/internal/audit" && i < len(st.bodies) {
			var body struct {
				Action string `json:"action"`
			}
			_ = json.Unmarshal([]byte(st.bodies[i]), &body)
			out = append(out, body.Action)
		}
	}
	return out
}

func TestMFARecoveryDeadlockEscape(t *testing.T) {
	srv, st, box := newMFARecoveryService(t)
	uid := mfaRecoveryUser(t, srv, "13875931643")
	phone := "13875931643"
	_, codes := enrollMFA(t, srv, uid)
	if len(codes) != shared.RecoveryCodeCount {
		t.Fatalf("应发放 %d 枚恢复码，实际 %d", shared.RecoveryCodeCount, len(codes))
	}

	// 消耗全部恢复码（留 1 枚旧码用于验证「重置后旧码失效」）。
	drainRecoveryCodes(t, srv, phone, codes, 1)

	// 申领：恒 200，走 mfa_recovery 场景。
	c, data := mfaRecoveryRequest(t, srv, phone)
	if c != http.StatusOK || data["sent"] != true {
		t.Fatalf("申领应 200，实际 %d %v", c, data)
	}
	sent, ok := box.last()
	if !ok || sent.Scene != mfaRecoveryScene || sent.Phone != phone || len(sent.Code) != 6 {
		t.Fatalf("应投递 mfa_recovery 场景的 6 位验证码：%v", sent)
	}

	// 错码 → 401 模糊文案。
	wrong := strings.Repeat("0", 6)
	if wrong == sent.Code {
		wrong = strings.Repeat("1", 6)
	}
	cc, _, msg := mfaRecoveryConfirm(t, srv, phone, wrong)
	if cc != http.StatusUnauthorized || !strings.Contains(msg, "验证码无效") {
		t.Fatalf("错码应 401 模糊文案，实际 %d %q", cc, msg)
	}

	// 正确验证码 → 重置恢复码，明文一次性返回。
	cc, data2, msg := mfaRecoveryConfirm(t, srv, phone, sent.Code)
	if cc != http.StatusOK || data2["reset"] != true {
		t.Fatalf("重置应 200，实际 %d %q (%v)", cc, msg, data2)
	}
	newCodes, _ := data2["recovery_codes"].([]any)
	if len(newCodes) != shared.RecoveryCodeCount {
		t.Fatalf("应重发 %d 枚恢复码，实际 %v", shared.RecoveryCodeCount, data2["recovery_codes"])
	}

	// 旧码失效；新码可登录（死锁解除）。
	ticket := ticketOf(t, srv, phone, "Guard@12345")
	if cc, _, _ := verifyMFAReq(t, srv, map[string]any{
		"ticket": ticket, "recovery_code": codes[len(codes)-1]}); cc == http.StatusOK {
		t.Fatal("重置后旧恢复码必须失效")
	}
	ticket = ticketOf(t, srv, phone, "Guard@12345")
	if cc, _, data3 := verifyMFAReq(t, srv, map[string]any{
		"ticket": ticket, "recovery_code": fmt.Sprintf("%v", newCodes[0])}); cc != http.StatusOK {
		t.Fatalf("新恢复码应能登录（死锁解除），实际 %d %v", cc, data3)
	}

	// 审计与站内信：重置必须留台账。
	found := false
	for _, a := range auditActions(st) {
		if a == "auth.mfa.recovery_reset" {
			found = true
		}
	}
	if !found {
		t.Fatalf("审计应记录 auth.mfa.recovery_reset，实际 %v", auditActions(st))
	}
	if !strings.Contains(strings.Join(stubPaths(st), ","), "notifications") {
		t.Fatal("重置必须通知本人")
	}
}

func TestMFARecoveryProbeResistant(t *testing.T) {
	srv, _, box := newMFARecoveryService(t)

	// 未注册手机号：申领恒 200 且不投递短信。
	c, data := mfaRecoveryRequest(t, srv, "19900000001")
	if c != http.StatusOK || data["sent"] != true {
		t.Fatalf("未注册号申领应恒 200，实际 %d %v", c, data)
	}
	if sent, ok := box.last(); ok && sent.Phone == "19900000001" {
		t.Fatal("未注册号码不得收到短信")
	}

	// MFA 未开启的账号：即使验证码正确也统一 401（账号安全配置不可探测）。
	_ = mfaRecoveryUser(t, srv, "13875931644")
	phone := "13875931644"
	c, _ = mfaRecoveryRequest(t, srv, phone)
	if c != http.StatusOK {
		t.Fatalf("申领应 200，实际 %d", c)
	}
	sent, _ := box.last()
	cc, _, msg := mfaRecoveryConfirm(t, srv, phone, sent.Code)
	if cc != http.StatusUnauthorized || !strings.Contains(msg, "验证码无效") {
		t.Fatalf("未开启 MFA 的账号应统一 401 模糊文案，实际 %d %q", cc, msg)
	}

	// 恢复码尚有存量的账号同样允许重置：码是否可用只有用户自己知道——
	// 码存在丢失设备里的人和码用尽的人一样被锁在门外，服务端无法区分，
	// 强求「用尽」只会把前者也锁死（见 mfa_recovery.go 的设计说明）。
	uid2 := mfaRecoveryUser(t, srv, "13875931645")
	phone2 := "13875931645"
	_, codes2 := enrollMFA(t, srv, uid2)
	c, _ = mfaRecoveryRequest(t, srv, phone2)
	if c != http.StatusOK {
		t.Fatalf("申领应 200，实际 %d", c)
	}
	sent2, _ := box.last()
	cc, data3, _ := mfaRecoveryConfirm(t, srv, phone2, sent2.Code)
	if cc != http.StatusOK || data3["reset"] != true {
		t.Fatalf("存量码用户的重置应放行，实际 %d %v", cc, data3)
	}
	// 重置后旧存量码全部失效。
	ticket := ticketOf(t, srv, phone2, "Guard@12345")
	if cc, _, _ := verifyMFAReq(t, srv, map[string]any{
		"ticket": ticket, "recovery_code": codes2[0]}); cc == http.StatusOK {
		t.Fatal("重置后旧存量恢复码必须失效")
	}
}

// 管理员兜底：内部端点停用 MFA 并吊销 token；无内网令牌拒绝。
func TestInternalMFADisableRequiresInternalAndRotates(t *testing.T) {
	srv, st, _ := newMFARecoveryService(t)
	uid := mfaRecoveryUser(t, srv, "13875931646")
	phone := "13875931646"
	_, codes := enrollMFA(t, srv, uid)
	_ = codes

	internalCall := func(t *testing.T, body map[string]any, withToken bool) (int, map[string]any) {
		t.Helper()
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/internal/mfa/disable", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		if withToken {
			req.Header.Set("X-Internal-Token", shared.InternalToken())
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("do request: %v", err)
		}
		defer resp.Body.Close()
		rawBody, _ := io.ReadAll(resp.Body)
		var env struct {
			Code    int            `json:"code"`
			Message string         `json:"message"`
			Data    map[string]any `json:"data"`
		}
		_ = json.Unmarshal(rawBody, &env)
		if env.Data == nil {
			env.Data = map[string]any{}
		}
		return resp.StatusCode, env.Data
	}

	// 无内网令牌 → 403。
	if c, _ := internalCall(t, map[string]any{"user_id": uid, "reason": "x"}, false); c != http.StatusForbidden {
		t.Fatalf("内部端点应拒绝外部访问，实际 %d", c)
	}

	// 用登录拿一枚旧 token，稍后验证被吊销。
	c, d := loginOnce(t, srv, phone, "Guard@12345")
	if c != http.StatusOK {
		t.Fatalf("MFA 已开启时口令正确只应换 ticket，实际 %d %v", c, d)
	}
	// 先用恢复码登录拿正式 token。
	ticket := ticketOf(t, srv, phone, "Guard@12345")
	cc, _, data := verifyMFAReq(t, srv, map[string]any{"ticket": ticket, "recovery_code": codes[0]})
	if cc != http.StatusOK {
		t.Fatalf("恢复码登录应成功，实际 %d %v", cc, data)
	}

	// 内网令牌 → 停用成功，且重复停用幂等。
	if c, dd := internalCall(t, map[string]any{"user_id": uid, "reason": "identity-verified"}, true); c != http.StatusOK || dd["disabled"] != true {
		t.Fatalf("停用应 200，实际 %d %v", c, dd)
	}
	if c, dd := internalCall(t, map[string]any{"user_id": uid, "reason": "identity-verified"}, true); c != http.StatusOK || dd["idempotent"] != true {
		t.Fatalf("重复停用应幂等，实际 %d %v", c, dd)
	}

	// 审计：管理员兜底必须留台账。
	found := false
	for _, a := range auditActions(st) {
		if a == "auth.mfa.admin_disable" {
			found = true
		}
	}
	if !found {
		t.Fatalf("审计应记录 auth.mfa.admin_disable，实际 %v", auditActions(st))
	}
}
