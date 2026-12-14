package user

import (
	"context"
	"crypto/subtle"
	"log"
	"net/http"
	"strings"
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
//   - 错口令 401，与登录守卫共享失败计数（已锁定时不再续写计数，
//     锁定本身就是上限）；
//   - 错验证码 401，单码 5 次机会，与登录失败共用计数语义；
//   - 未锁定时 confirm 幂等返回 unlocked=false——重复点击无害，
//     不必为「已经自己解锁了」的场景制造错误码。
//
// 解锁写审计 auth.login.unlock_self（actor = 本人，v3.51 时间线可见），
// 并通知本人——「有人试图解锁我的账号」本身值得被看见。
// ---------------------------------------------------------------------------

const guardUnlockScene = "guard_unlock"

// requestGuardUnlock 解锁第一步：手机号 + 口令申领验证码。
func (s *Service) requestGuardUnlock(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Phone    string `json:"phone"`
		Password string `json:"password"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	phone := strings.TrimSpace(in.Phone)
	if len(phone) < 11 {
		shared.Fail(w, r, http.StatusBadRequest, "手机号格式不符合要求")
		return
	}

	now := time.Now()
	id := smsCodeID(phone, guardUnlockScene)
	var code string
	var locked bool
	authenticated := false

	target := s.findByPhone(phone)
	if target != nil {
		if good, unsealErr := verifyStored(target.ID, target.Salt, target.PasswordHash, in.Password); unsealErr != nil {
			logUnsealFailure(target.ID, unsealErr)
		} else if good {
			authenticated = true
			locked = s.loginLockedFor(phone) > 0
		}
	} else {
		// 不存在的号也付一次哈希成本，不泄露注册状态。
		shared.VerifyPassword(in.Password, "", "")
	}
	if !authenticated {
		// 已锁定的账号不再追加失败计数——锁定本身就是计数上限。
		shared.Fail(w, r, http.StatusUnauthorized, "手机号或口令不正确")
		return
	}
	if !locked {
		// 未锁定无需解锁：诚实告知，不投递（发给「没被锁的自己」的解锁码
		// 只会变成一条可以拿去误用的短信）。
		shared.OK(w, r, map[string]any{"sent": false, "locked": false,
			"message": "账号当前未处于锁定状态，无需解锁"})
		return
	}

	ttl := shared.SMSCodeTTL()
	cooldown := shared.SMSResendCooldown()
	daily := shared.SMSDailyLimit()
	var retryAfter time.Duration
	apply := func(v *smsCode) error {
		retryAfter = resetCooldown(v, now, cooldown, daily)
		if retryAfter > 0 {
			return nil
		}
		code = newSMSCode()
		applyNewCode(v, phone, code, now, ttl, guardUnlockScene)
		return nil
	}
	s.sweepStaleCodes(now) // v3.69：匿名可达的写入点，顺手触发惰性清扫
	if _, ok, err := s.codes.Mutate(id, apply); err != nil {
		shared.Fail(w, r, http.StatusInternalServerError, "验证码发送失败，请稍后重试")
		return
	} else if !ok {
		s.codes.Create(smsCode{ID: id, Scene: guardUnlockScene})
		if _, ok2, err2 := s.codes.Mutate(id, apply); err2 != nil || !ok2 {
			retryAfter = cooldown
		}
	}

	if retryAfter <= 0 && code != "" {
		sent := code
		smsDispatch(func() {
			ctx, cancel := context.WithTimeout(context.Background(), shared.SMSTimeout()+2*time.Second)
			defer cancel()
			if err := smsSend(ctx, phone, sent, guardUnlockScene); err != nil {
				log.Printf("[user] sms send failed phone=%s scene=%s: %v", shared.MaskPhone(phone), guardUnlockScene, err)
			}
		})
	}
	out := map[string]any{"sent": true, "locked": true, "ttl_seconds": int(ttl.Seconds())}
	if retryAfter > 0 {
		out["retry_after"] = int(retryAfter.Seconds()) + 1
	}
	shared.OK(w, r, out)
}

// confirmGuardUnlock 解锁第二步：手机号 + 口令 + 验证码三因子。
func (s *Service) confirmGuardUnlock(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Phone    string `json:"phone"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	phone := strings.TrimSpace(in.Phone)
	code := strings.TrimSpace(in.Code)
	now := time.Now()
	id := smsCodeID(phone, guardUnlockScene)

	rec, hasCode := s.codes.Get(id)
	if !hasCode || rec.CodeHash == "" || !rec.UsedAt.IsZero() || now.After(rec.ExpiresAt) ||
		rec.Attempts >= shared.SMSMaxAttempts() ||
		subtle.ConstantTimeCompare([]byte(smsCodeHash(id, code)), []byte(rec.CodeHash)) != 1 {
		shared.Fail(w, r, http.StatusUnauthorized, "验证码无效或已过期，请重新获取")
		return
	}
	target := s.findByPhone(phone)
	if target == nil {
		shared.Fail(w, r, http.StatusUnauthorized, "验证码无效或已过期，请重新获取")
		return
	}
	good, unsealErr := verifyStored(target.ID, target.Salt, target.PasswordHash, in.Password)
	if unsealErr != nil {
		logUnsealFailure(target.ID, unsealErr)
	}
	if !good {
		// 口令错同样消耗验证码尝试次数（三因子缺一不可，不给拆分爆破留通道）。
		_, _, _ = s.codes.Mutate(id, func(v *smsCode) error {
			v.Attempts++
			if v.Attempts >= shared.SMSMaxAttempts() {
				v.CodeHash = ""
				v.ExpiresAt = now
			}
			return nil
		})
		shared.Fail(w, r, http.StatusUnauthorized, "验证码无效或已过期，请重新获取")
		return
	}

	// 标记验证码已用（一次性），无论是否真的需要解锁。
	_, _, _ = s.codes.Mutate(id, func(v *smsCode) error {
		v.UsedAt = now
		v.CodeHash = ""
		return nil
	})

	if s.loginLockedFor(phone) <= 0 {
		// 锁定期已自然结束（或本来就没锁）：幂等成功，不重复审计。
		shared.OK(w, r, map[string]any{"unlocked": false, "locked": false,
			"message": "账号当前未处于锁定状态"})
		return
	}
	s.unlockLoginGuard(phone)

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
