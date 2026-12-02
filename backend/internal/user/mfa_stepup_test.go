package user

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.44 step-up：高危操作（导出申领）前的第二因子再验证。
//
// 要证明的不是「验码能通过」（verifyMFA 的测试已经覆盖），而是四件事：
//  1. **闸门存在**：MFAEnabled 用户不携带 step-up 票据申领导出必须被 403 拒绝，
//     且响应带 mfa_stepup_required 标记（前端据此引导，而不是让用户猜）；
//  2. **票据不能挪用**：mfa-ticket 与 step-up 票据共用一把 HMAC 密钥，
//     域分离必须真的把两套格式隔开——登录票据当 step-up 票据用必须被拒；
//  3. **票据不能换人**：别人的有效票据也不能替自己完成 step-up；
//  4. **没有第二因子的用户不受影响**：未启用 MFA 的用户导出零变化——
//     强求他们 step-up 等于把功能锁死（诚实边界）。
//
// step-up 端点本身复用 verifyMFA 的全部防线：错码计入登录守卫、
// TOTP step 严格递增、恢复码用掉即删——这里只做主链路抽验。
// ---------------------------------------------------------------------------

// callWithStepUp 与 callWith 等价，但把 X-MFA-StepUp 头也带上——
// callWith 只认 X-Export-Passphrase，而 step-up 票据走的是另一个头。
func callWithStepUp(t *testing.T, srv *httptest.Server, method, path, uid, role, stepUp string, body map[string]any) (int, map[string]any, string) {
	t.Helper()
	req, err := http.NewRequest(method, srv.URL+path, nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	if body != nil {
		raw, mErr := json.Marshal(body)
		if mErr != nil {
			t.Fatalf("marshal body: %v", mErr)
		}
		req.Body = io.NopCloser(bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
	}
	if uid != "" {
		req.Header.Set("X-Gateway", "1")
		req.Header.Set("X-User-ID", uid)
		req.Header.Set("X-User-Role", role)
	}
	if stepUp != "" {
		req.Header.Set("X-MFA-StepUp", stepUp)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var env struct {
		Code    int            `json:"code"`
		Message string         `json:"message"`
		Data    map[string]any `json:"data"`
	}
	_ = json.Unmarshal(raw, &env)
	if env.Data == nil {
		env.Data = map[string]any{}
	}
	return resp.StatusCode, map[string]any{"code": env.Code, "message": env.Message, "data": env.Data}, string(raw)
}

// mfaLoginToken 走完「口令 → ticket → 动态码」两步登录，取正式 token。
// enrollMFA 之后用户的登录流程变了，不能再用 loginToken（只走一步）。
func mfaLoginToken(t *testing.T, srv *httptest.Server, uid, role, phone, secret string) string {
	t.Helper()
	ticket := ticketOf(t, srv, phone, "Guard@12345")
	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/mfa/verify", uid, role,
		map[string]any{"ticket": ticket, "code": indepTOTP(t, secret, nextTOTPStep())}, "")
	if code != http.StatusOK {
		t.Fatalf("第二因子应 200，实际 %d：%v", code, out["message"])
	}
	tok, _ := dataOf(out)["token"].(string)
	if tok == "" {
		t.Fatalf("第二因子通过应签发 token：%v", out)
	}
	return tok
}

// stepUp 用给定动态码（或恢复码字段）请求 step-up，返回 data。
func stepUp(t *testing.T, srv *httptest.Server, uid, role string, body map[string]any) (int, map[string]any) {
	t.Helper()
	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/mfa/step-up", uid, role, body, "")
	return code, out
}

// registerSecondUser 与 registerAndLogin 同构，但手机号可指定——
// 同一测试里要两个用户，registerAndLogin 的固定手机号会撞 409。
func registerSecondUser(t *testing.T, srv *httptest.Server, phone string) string {
	t.Helper()
	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/register", "", "",
		map[string]any{"phone": phone, "password": "Guard@12345", "nickname": "step-up 次用户"}, "")
	if code != http.StatusCreated {
		t.Fatalf("注册应 201，实际 %d（%v）", code, out["message"])
	}
	data, _ := dataOf(out)["user"].(map[string]any)
	uid, _ := data["id"].(string)
	if uid == "" {
		t.Fatalf("注册响应缺少 user.id：%v", out)
	}
	return uid
}

func TestStepUpExportGate(t *testing.T) {
	_, srv, st := newMFAService(t)
	uid, _ := registerAndLogin(t, srv)
	secret, _ := enrollMFA(t, srv, uid)
	// 注意：不需要真实走两步登录——导出与 step-up 都用网关身份头模拟。
	// enrollMFA 已消费当前步的码，step-up 用下一步的码（±1 窗口内且未消费）。

	// ① 未带票据：403 + mfa_stepup_required 标记。
	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/account/export", uid, "user", nil, "")
	if code != http.StatusForbidden {
		t.Fatalf("MFA 用户无票据申领导出应 403，实际 %d（%v）", code, out["message"])
	}
	if dataOf(out)["mfa_stepup_required"] != true {
		t.Fatalf("403 响应应带 mfa_stepup_required 标记：%v", out)
	}

	// ② 错码：401，且计入登录守卫（错 5 次会锁——这里只抽验单次拒绝）。
	code, out = stepUp(t, srv, uid, "user", map[string]any{"code": "000000"})
	if code != http.StatusUnauthorized {
		t.Fatalf("step-up 错码应 401，实际 %d（%v）", code, out["message"])
	}

	// ③ mfa-ticket 不能当 step-up 票据用（域分离证明）：
	//    两套格式共用一把密钥，登录票据直接塞进 X-MFA-StepUp 必须被拒。
	code, _, _ = callWithStepUp(t, srv, http.MethodPost, "/api/v1/account/export", uid, "user",
		shared.SignMFATicket(uid, shared.MFATicketTTL), nil)
	if code != http.StatusForbidden {
		t.Fatalf("mfa-ticket 挪用为 step-up 票据应 403，实际 %d", code)
	}

	// ④ 正确码 → 200 + 短时票据；票据不携带任何身份信息以外的内容。
	stepTS := nextTOTPStep()
	code, out = stepUp(t, srv, uid, "user", map[string]any{"code": indepTOTP(t, secret, stepTS)})
	if code != http.StatusOK {
		t.Fatalf("step-up 正确码应 200，实际 %d（%v）", code, out["message"])
	}
	d := dataOf(out)
	ticket, _ := d["ticket"].(string)
	if ticket == "" {
		t.Fatalf("step-up 应返回票据：%v", d)
	}
	if exp, _ := d["expires_in"].(float64); exp <= 0 || exp > 3600 {
		t.Fatalf("step-up 票据有效期应 ≤1 小时，实际 %v", d["expires_in"])
	}
	if strings.Contains(ticket, secret) {
		t.Fatal("step-up 票据不应包含共享密钥")
	}
	// 同一个码重放：step 单调，必须被拒（且不计入登录守卫）。
	code, out = stepUp(t, srv, uid, "user", map[string]any{"code": indepTOTP(t, secret, stepTS)})
	if code != http.StatusUnauthorized || !strings.Contains(out["message"].(string), "已被使用") {
		t.Fatalf("step-up 重放同码应 401（已被使用），实际 %d（%v）", code, out["message"])
	}

	// ⑤ 带有效票据：导出申领放行（201）。
	code, out, _ = callWithStepUp(t, srv, http.MethodPost, "/api/v1/account/export", uid, "user", ticket, nil)
	if code != http.StatusCreated {
		t.Fatalf("带有效票据申领导出应 201，实际 %d（%v）", code, out["message"])
	}

	// ⑥ 票据不能换人：给第二个用户也绑上 MFA，用他的票据替 ①号用户 step-up 必须被拒。
	uid2 := registerSecondUser(t, srv, "13875931699")
	secret2, _ := enrollMFA(t, srv, uid2)
	code, out = stepUp(t, srv, uid2, "user", map[string]any{"code": indepTOTP(t, secret2, nextTOTPStep())})
	if code != http.StatusOK {
		t.Fatalf("第二用户的 step-up 应 200，实际 %d（%v）", code, out["message"])
	}
	ticket2, _ := dataOf(out)["ticket"].(string)
	code, _, _ = callWithStepUp(t, srv, http.MethodPost, "/api/v1/account/export", uid, "user", ticket2, nil)
	if code != http.StatusForbidden {
		t.Fatalf("用他人的 step-up 票据申领导出应 403，实际 %d", code)
	}

	// ⑦ 审计：两次成功 step-up 都要留下痕迹。
	actions := auditActions(st)
	passCount := 0
	for _, a := range actions {
		if a == "auth.mfa.step_up" {
			passCount++
		}
	}
	if passCount < 2 {
		t.Fatalf("应至少 2 条 step_up 审计，实际 %d：%v", passCount, actions)
	}
}

func TestStepUpRecoveryCodeConsumed(t *testing.T) {
	_, srv, _ := newMFAService(t)
	uid, phone := registerAndLogin(t, srv)
	secret, codes := enrollMFA(t, srv, uid)
	_ = mfaLoginToken(t, srv, uid, "user", phone, secret)

	code, out := stepUp(t, srv, uid, "user", map[string]any{"recovery_code": codes[0]})
	if code != http.StatusOK {
		t.Fatalf("恢复码 step-up 应 200，实际 %d（%v）", code, out["message"])
	}
	d := dataOf(out)
	if d["recovery_used"] != true {
		t.Fatalf("恢复码 step-up 应标记 recovery_used：%v", d)
	}
	if rem, _ := d["recovery_remaining"].(float64); int(rem) != shared.RecoveryCodeCount-1 {
		t.Fatalf("恢复码应剩 %d 枚，实际 %v", shared.RecoveryCodeCount-1, d["recovery_remaining"])
	}
	ticket, _ := d["ticket"].(string)
	code2, _, _ := callWithStepUp(t, srv, http.MethodPost, "/api/v1/account/export", uid, "user", ticket, nil)
	if code2 != http.StatusCreated {
		t.Fatalf("恢复码换来的票据应能申领导出，实际 %d", code2)
	}
	// 同一枚恢复码第二次 step-up：用掉即删，必须 401。
	code, out = stepUp(t, srv, uid, "user", map[string]any{"recovery_code": codes[0]})
	if code != http.StatusUnauthorized {
		t.Fatalf("已用过的恢复码不得再次 step-up，实际 %d（%v）", code, out["message"])
	}
}

func TestStepUpSkippedWithoutMFA(t *testing.T) {
	_, srv, _ := newMFAService(t)
	uid, _ := registerAndLogin(t, srv)

	// 未绑定 MFA：step-up 端点明确拒绝（没有第二因子可验）。
	code, out := stepUp(t, srv, uid, "user", map[string]any{"code": "123456"})
	if code != http.StatusBadRequest {
		t.Fatalf("未绑定 MFA 的 step-up 应 400，实际 %d（%v）", code, out["message"])
	}
	// 且导出闸门不生效——诚实边界：没有第二因子的用户不被强求。
	code, out, _ = callWithStepUp(t, srv, http.MethodPost, "/api/v1/account/export", uid, "user", "", nil)
	if code != http.StatusCreated {
		t.Fatalf("未绑定 MFA 用户导出不应被闸门拦截，实际 %d（%v）", code, out["message"])
	}
}
