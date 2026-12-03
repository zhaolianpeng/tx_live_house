package user

import (
	"net/http"
	"testing"
	"time"
)

// v3.65 凭证生命周期闭环：通行密钥与口令的生命周期必须联动。
//
// 两个洞：
//  1. 口令重置不清通行密钥——攻击者借照抄 UA（v3.64 承认的残余风险）绑定过
//     自己的 passkey 后，本人通过忘记密码重置口令，passkey 本体不受 TokenVer
//     影响，依然有效——重置「换锁」却给攻击者留了一把免验证的万能钥匙。
//     修复：重置成功清除全部通行密钥（重置通道凭短信验证码，无法区分本人与
//     攻击者，安全默认清场）；MFA 保留（动态码在本人手机上，重置本身要求
//     本人手机收码，MFA 在场是本人的护城河）。
//  2. MFA 用户绑定 passkey 不验第二因子——passkey 登录是免第二因子的直达
//     路径，口令被泄的攻击者凭口令即可绑自己的 passkey，等于绕过 TOTP。
//     修复：MFA 用户绑定前必须持有效 step-up 票据（与导出/注销同构）。
func TestPasswordResetWipesPasskeys(t *testing.T) {
	freezeResetClock(t)
	srv, st, box := newResetService(t)
	uid, phone := registerAndLogin(t, srv)
	f := newFakeAuthn(t)

	bindPasskey(t, srv, uid, f, "被盗场景下被绑的钥匙")

	// 忘记密码重置（短信验证码通道）。
	requestReset(t, srv, phone)
	sent, ok := box.last()
	if !ok {
		t.Fatal("应投递重置验证码")
	}
	code, _, msg := confirmReset(t, srv, phone, sent.Code, "NewPass@42Qm")
	if code != http.StatusOK {
		t.Fatalf("重置应 200，实际 %d（%s）", code, msg)
	}

	// 旧 passkey 登录必须失效：凭证已被清场，finish 侧无绑定可验。
	sCode, res := passkeySignIn(t, srv, phone, f, 1)
	if sCode != http.StatusUnauthorized {
		t.Fatalf("口令重置后旧 passkey 登录应 401，实际 %d（%v）", sCode, res["message"])
	}
	// 新口令登录正常。
	nCode, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/login", "", "",
		map[string]any{"phone": phone, "password": "NewPass@42Qm"}, "")
	if nCode != http.StatusOK {
		t.Fatalf("重置后新口令登录应 200，实际 %d（%v）", nCode, out["message"])
	}

	// 审计与站内信都发出（告知本人需重新绑定）。
	paths := stubPaths(st)
	if !containsPath(paths, "/internal/audit") || !containsPath(paths, "/internal/notifications") {
		t.Fatal("重置应写审计并通知本人")
	}
}

// MFA 用户绑定 passkey 必须持有效 step-up 票据：无票据 403（mfa_stepup_required），
// 带票据通过。非 MFA 用户不受影响（既有 webauthn 用例已覆盖无票据成功路径）。
func TestMFAPasskeyBindRequiresStepUp(t *testing.T) {
	srv, _ := newWAService(t)
	uid, _ := registerAndLogin(t, srv)

	secret, _ := enrollMFA(t, srv, uid)

	// 无票据：403 且带 mfa_stepup_required 标记。
	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/webauthn/register/begin",
		uid, "user", nil, "")
	if code != http.StatusForbidden {
		t.Fatalf("MFA 用户无票据绑 passkey 应 403，实际 %d", code)
	}
	if out["data"].(map[string]any)["mfa_stepup_required"] != true {
		t.Fatalf("应带 mfa_stepup_required 标记：%v", out["data"])
	}

	// 取 step-up 票据后绑定 begin 放行（finish 侧由质询绑定保护）。
	suCode, suOut := stepUp(t, srv, uid, "user",
		map[string]any{"code": indepTOTP(t, secret, nextTOTPStep())})
	if suCode != http.StatusOK {
		t.Fatalf("step-up 应 200，实际 %d（%v）", suCode, suOut["message"])
	}
	ticket, _ := suOut["data"].(map[string]any)["ticket"].(string)
	bCode, out, _ := callWithStepUp(t, srv, http.MethodPost,
		"/api/v1/auth/webauthn/register/begin", uid, "user", ticket, nil)
	if bCode != http.StatusOK {
		t.Fatalf("持票据绑定 begin 应 200，实际 %d（%v）", bCode, out["message"])
	}
	// 质询应正常下发（绑定流程继续）。
	if d, _ := out["data"].(map[string]any); d["challenge_id"] == "" {
		t.Fatalf("应下发绑定质询：%v", d)
	}
	_ = time.Now
}
