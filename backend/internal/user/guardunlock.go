package user

import (
	"log"
	"net/http"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.52 登录锁定的自助提前解锁（三因子）。
//
// v3.4 建登录守卫时留下的可用性敞口：达到失败阈值即锁定，锁定期间
// 即使口令正确也拒绝（这是对的——否则锁定可以被一次正确口令绕过），
// 正常用户只能干等锁定期结束或找管理员解锁。v3.8 的忘记密码重置
// 虽然会顺带清零守卫，但代价是强制换密 + 吊销全部 token——对
// 「自己手滑输错 5 次」的用户太重了。
//
// 本通道的立场：**锁定的代价止于「再验一次身份」，而不是「强制换密」**。
// 手机号 + 口令 + 短信验证码三因子验明正身后提前解锁，凭证不轮换。
// 相比 CAPTCHA 挑战（可被农场打码），三因子是更强的身份证明；
// 与 v3.43 MFA 死锁兜底、v3.50 注销撤销、v3.8 忘记密码同构——
// 第四次复用同一套「短信三因子自救」骨架。
//
// 防探测口径（与忘记密码完全一致）：
//   - 申领恒 200：不区分「号码不存在」「口令错误」与「未锁定」——
//     但只有「口令正确 且 当前确实被锁」才真正投递验证码；
//   - 错口令 401，与登录守卫同一阈值与窗口，按手机号单独限次（账号已处于
//     锁定态，守卫计数对它没有约束力，见 failRescuePassword）；
//   - 错验证码 401，单码 5 次机会，用尽即作废本条码；
//   - 未锁定时 confirm 幂等返回 unlocked=false——重复点击无害，
//     不必为「已经自己解锁了」的场景制造错误码。
//
// 解锁写审计 auth.login.unlock_self（actor = 本人，v3.51 时间线可见），
// 并通知本人——「有人试图解锁我的账号」本身值得被看见。
// ---------------------------------------------------------------------------

const guardUnlockScene = "guard_unlock"

// requestGuardUnlock 解锁第一步：手机号 + 口令申领验证码。
func (s *Service) requestGuardUnlock(w http.ResponseWriter, r *http.Request) {
	phone, password, ok := decodePhonePasswordRequest(w, r)
	if !ok {
		return
	}
	// v3.70：口令错误按手机号限次，且限次先于口令校验（账号已处于锁定态，
	// 登录守卫的计数对这里没有约束力）。
	if wait, limited := s.rescueThrottled(phone); limited {
		rejectRescueThrottled(w, r, password, wait)
		return
	}
	locked := false
	_, authenticated := s.verifyPhonePassword(phone, password)
	if authenticated {
		locked = s.loginLockedFor(phone) > 0
	}
	if !authenticated {
		s.failRescuePassword(w, r, phone)
		return
	}
	if !locked {
		// 未锁定无需解锁：诚实告知，不投递（发给「没被锁的自己」的解锁码
		// 只会变成一条可以拿去误用的短信）。
		shared.OK(w, r, map[string]any{"sent": false, "locked": false,
			"message": "账号当前未处于锁定状态，无需解锁"})
		return
	}

	code, retryAfter, err := s.issueSMSCode(phone, guardUnlockScene, time.Now())
	if err != nil {
		shared.Fail(w, r, http.StatusInternalServerError, "验证码发送失败，请稍后重试")
		return
	}
	if retryAfter <= 0 {
		dispatchSMSCode(phone, code, guardUnlockScene)
	}
	shared.OK(w, r, smsIssueResponse(retryAfter, map[string]any{"locked": true}))
}

// confirmGuardUnlock 解锁第二步：手机号 + 口令 + 验证码三因子。
func (s *Service) confirmGuardUnlock(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeSMSConfirmRequest(w, r)
	if !ok {
		return
	}
	now := time.Now()
	if !s.smsCodeValid(in.Phone, guardUnlockScene, in.Code, now) {
		// v3.70：错码同样消耗尝试次数——此前解冻与解锁的确认步骤不计次，
		// 与「单码 5 次机会」的声明及另外三个场景相矛盾。
		s.failSMSCode(in.Phone, guardUnlockScene, now)
		rejectSMSCode(w, r)
		return
	}
	target, good := s.verifyPhonePassword(in.Phone, in.Password)
	if target == nil {
		rejectSMSCode(w, r)
		return
	}
	if !good {
		// 口令错同样消耗验证码尝试次数（三因子缺一不可，不给拆分爆破留通道）。
		s.failSMSCode(in.Phone, guardUnlockScene, now)
		rejectSMSCode(w, r)
		return
	}

	// 标记验证码已用（一次性），无论是否真的需要解锁。
	s.consumeSMSCode(in.Phone, guardUnlockScene, now)

	if s.loginLockedFor(in.Phone) <= 0 {
		// 锁定期已自然结束（或本来就没锁）：幂等成功，不重复审计。
		shared.OK(w, r, map[string]any{"unlocked": false, "locked": false,
			"message": "账号当前未处于锁定状态"})
		return
	}
	s.unlockLoginGuard(in.Phone)

	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": target.ID, "action": "auth.login.unlock_self", "target": target.ID,
		"payload": "three-factor sms self unlock",
	}, nil)
	if err := shared.Post(r.Context(), "notify", "/internal/notifications", map[string]any{
		"user_id": target.ID, "title": "登录锁定已解除",
		"body": "你已通过短信验证码提前解除登录锁定，可直接重新登录；若这不是你的操作，请立即修改密码并退出所有其它设备。",
	}, nil); err != nil {
		log.Printf("[user] guard-unlock notification failed: %v", err)
	}
	shared.OK(w, r, map[string]any{"unlocked": true, "message": "登录锁定已解除，请重新登录"})
}
