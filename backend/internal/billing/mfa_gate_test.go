package billing

import (
	"net/http"
	"testing"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.45 资金高危操作的 step-up 闸门。
//
// 要证明的五件事：
//  1. **闸门存在**：MFA 用户（X-User-MFA=1）不带票据退款必须 403，
//     且响应带 mfa_stepup_required 标记；
//  2. **票据不能挪用**：mfa-ticket（登录 challenge ticket）当 step-up
//     票据用必须被拒——三套格式共用密钥，域分离必须真的隔开；
//  3. **票据不能换人**：他人的有效票据同样 403；
//  4. **豁免面正确**：未开 MFA 的用户、管理员都不受影响；
//  5. **两个资金出口都覆盖**：订单退款与金币余额退现是独立端点，
//     只护一处等于没护。
// ---------------------------------------------------------------------------

func mfaHeaders(uid string) map[string]string {
	return map[string]string{
		"X-Gateway": "1", "X-User-ID": uid, "X-User-Role": "user", "X-User-MFA": "1",
	}
}

func TestMoneyStepUpGateCoinsRefund(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	plain := map[string]string{"X-Gateway": "1", "X-User-ID": "usr_mfa1", "X-User-Role": "user"}
	mfa := mfaHeaders("usr_mfa1")

	// 给账号充值到有余额（先充值再支付确认入账）。
	code, created := call(t, mux, http.MethodPost, "/api/v1/coins/recharge", `{"package_id":"pkg_68"}`, plain)
	if code != http.StatusCreated {
		t.Fatalf("recharge failed: %d %+v", code, created)
	}
	order, _ := created["order"].(map[string]any)
	oid, _ := order["id"].(string)
	if code, _ := call(t, mux, http.MethodPost, "/api/v1/orders/"+oid+"/pay", `{}`, plain); code != 200 {
		t.Fatalf("pay failed: %d", code)
	}

	// ① MFA 用户无票据：403 + 引导标记，余额不能被动一分。
	code, d := call(t, mux, http.MethodPost, "/api/v1/coins/refund", `{}`, mfa)
	if code != http.StatusForbidden {
		t.Fatalf("MFA 用户无票据退现应 403，实际 %d（%+v）", code, d)
	}
	if d["mfa_stepup_required"] != true {
		t.Fatalf("403 响应应带 mfa_stepup_required 标记：%+v", d)
	}

	// ② 他人有效票据：403（票据必须属于本人）。
	code, _ = call(t, mux, http.MethodPost, "/api/v1/coins/refund", `{}`, func() map[string]string {
		h := mfaHeaders("usr_mfa1")
		h["X-MFA-StepUp"] = shared.SignStepUpTicket("usr_other", shared.StepUpTicketTTL())
		return h
	}())
	if code != http.StatusForbidden {
		t.Fatalf("用他人票据退现应 403，实际 %d", code)
	}

	// ③ 域分离：登录 challenge ticket 不能当 step-up 票据用。
	code, _ = call(t, mux, http.MethodPost, "/api/v1/coins/refund", `{}`, func() map[string]string {
		h := mfaHeaders("usr_mfa1")
		h["X-MFA-StepUp"] = shared.SignMFATicket("usr_mfa1", shared.MFATicketTTL)
		return h
	}())
	if code != http.StatusForbidden {
		t.Fatalf("mfa-ticket 挪用为 step-up 票据应 403，实际 %d", code)
	}

	// ④ 本人有效票据：放行，余额原路退回。
	code, d = call(t, mux, http.MethodPost, "/api/v1/coins/refund", `{}`, func() map[string]string {
		h := mfaHeaders("usr_mfa1")
		h["X-MFA-StepUp"] = shared.SignStepUpTicket("usr_mfa1", shared.StepUpTicketTTL())
		return h
	}())
	if code != 200 {
		t.Fatalf("带有效票据退现应 200，实际 %d（%+v）", code, d)
	}

	// ⑤ 未开 MFA 的用户（无 X-User-MFA 头）：闸门不生效。
	s2 := New()
	mux2 := http.NewServeMux()
	s2.Register(mux2)
	code, created = call(t, mux2, http.MethodPost, "/api/v1/coins/recharge", `{"package_id":"pkg_68"}`, plain)
	if code != http.StatusCreated {
		t.Fatalf("recharge failed: %d", code)
	}
	order, _ = created["order"].(map[string]any)
	oid, _ = order["id"].(string)
	if code, _ := call(t, mux2, http.MethodPost, "/api/v1/orders/"+oid+"/pay", `{}`, plain); code != 200 {
		t.Fatalf("pay failed: %d", code)
	}
	if code, _ := call(t, mux2, http.MethodPost, "/api/v1/coins/refund", `{}`, plain); code != 200 {
		t.Fatalf("未开 MFA 用户退现不应被闸门拦截，实际 %d", code)
	}

	// ⑥ 管理员豁免：即使 MFA 开启、不带票据也放行（有自己的鉴权与审计路径）。
	admin := map[string]string{"X-Gateway": "1", "X-User-ID": "usr_admin", "X-User-Role": "admin", "X-User-MFA": "1"}
	s3 := New()
	mux3 := http.NewServeMux()
	s3.Register(mux3)
	code, created = call(t, mux3, http.MethodPost, "/api/v1/coins/recharge", `{"package_id":"pkg_68"}`, admin)
	if code != http.StatusCreated {
		t.Fatalf("recharge failed: %d", code)
	}
	order, _ = created["order"].(map[string]any)
	oid, _ = order["id"].(string)
	if code, _ := call(t, mux3, http.MethodPost, "/api/v1/orders/"+oid+"/pay", `{}`, admin); code != 200 {
		t.Fatalf("pay failed: %d", code)
	}
	if code, _ := call(t, mux3, http.MethodPost, "/api/v1/coins/refund", `{}`, admin); code != 200 {
		t.Fatalf("管理员退现不应被闸门拦截，实际 %d", code)
	}
}

func TestMoneyStepUpGateOrderRefund(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	plain := map[string]string{"X-Gateway": "1", "X-User-ID": "usr_mfa2", "X-User-Role": "user"}

	// 建单 + 支付（frozen → paid）。
	code, created := call(t, mux, http.MethodPost, "/internal/orders",
		`{"session_id":"ses_mfa","user_id":"usr_mfa2","provider_id":"prv_mfa","amount_fen":3000}`)
	if code != http.StatusCreated {
		t.Fatalf("create order failed: %d", code)
	}
	oid, _ := created["id"].(string)
	if code, _ := call(t, mux, http.MethodPost, "/api/v1/orders/"+oid+"/pay", `{}`, plain); code != 200 {
		t.Fatalf("pay failed: %d", code)
	}

	// ① MFA 用户无票据：403，订单状态不动。
	code, d := call(t, mux, http.MethodPost, "/api/v1/orders/"+oid+"/refund", `{}`, mfaHeaders("usr_mfa2"))
	if code != http.StatusForbidden || d["mfa_stepup_required"] != true {
		t.Fatalf("MFA 用户无票据退款应 403+引导标记，实际 %d（%+v）", code, d)
	}
	_, cur := call(t, mux, http.MethodGet, "/api/v1/orders/"+oid, "", plain)
	if cur["state"] != "paid" {
		t.Fatalf("被拒退款不得改动订单状态，实际 %v", cur["state"])
	}

	// ② 带本人有效票据：放行，订单转 refunded。
	code, d = call(t, mux, http.MethodPost, "/api/v1/orders/"+oid+"/refund", `{}`, func() map[string]string {
		h := mfaHeaders("usr_mfa2")
		h["X-MFA-StepUp"] = shared.SignStepUpTicket("usr_mfa2", shared.StepUpTicketTTL())
		return h
	}())
	if code != 200 {
		t.Fatalf("带有效票据退款应 200，实际 %d（%+v）", code, d)
	}
	_, cur = call(t, mux, http.MethodGet, "/api/v1/orders/"+oid, "", plain)
	if cur["state"] != "refunded" {
		t.Fatalf("退款后订单应为 refunded，实际 %v", cur["state"])
	}

	// ③ 内网服务退款（session 的拒麦/超时退款）：不受闸门约束。
	internal := map[string]string{"X-Internal-Token": shared.InternalToken()}
	code, created = call(t, mux, http.MethodPost, "/internal/orders",
		`{"session_id":"ses_mfa2","user_id":"usr_mfa3","provider_id":"prv_mfa","amount_fen":3000}`)
	if code != http.StatusCreated {
		t.Fatalf("create order failed: %d", code)
	}
	oid2, _ := created["id"].(string)
	if code, _ := call(t, mux, http.MethodPost, "/internal/orders/"+oid2+"/pay", `{}`, internal); code != 200 {
		t.Fatalf("internal pay failed: %d", code)
	}
	if code, _ := call(t, mux, http.MethodPost, "/internal/orders/"+oid2+"/refund", `{"reason":"拒麦"}`, internal); code != 200 {
		t.Fatalf("内网退款不应被闸门拦截，实际 %d", code)
	}
}
