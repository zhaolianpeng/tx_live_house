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
// v3.43 MFA 死锁兜底：恢复码用尽 + 验证器设备丢失的自助恢复
//
// 原设计的死锁：登录需要第二因子（动态码/恢复码），停用 MFA 也需要第二因子
// （口令+动态码/恢复码）——恢复码用尽且设备丢失的用户两条路都走不通，
// 只能找客服，而 admin 侧此前没有任何 MFA 管理端点，客服也没有工具。
//
// v3.43 两条兜底路径，都保持「MFA 是安全边界」的立场：
//   ① 自助：凭手机验证码**重置恢复码**（不是停用 MFA）。恢复码本就是
//      「替代验证器的第二因子」，验证码换一组新恢复码是最小权限路径——
//      用户拿到新码后仍可用 口令+恢复码 登录并自行管理 TOTP。
//      诚实边界：SMS 强度低于 TOTP（SIM 劫持面），这是降级但可审计的兜底。
//   ② 管理员：核实身份后停用该用户的 MFA（不吐恢复码明文），用户凭口令
//      登录（手机验证码可找回口令）后重新绑定。停用 + 吊销全部 token/会话。
//
// 防探测立场与 v3.8 忘记密码完全一致：申领恒 200（账号存在性不可探测）、
// 验证码只存 HMAC、失败计数达上限作废、错误文案统一模糊。
// ---------------------------------------------------------------------------

const mfaRecoveryScene = "mfa_recovery"

// requestMFARecovery 申领恢复验证码。恒 200（同 v3.8，账号存在性不可探测）。
func (s *Service) requestMFARecovery(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Phone string `json:"phone"`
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
	now := nowForReset()
	id := smsCodeID(phone, mfaRecoveryScene)
	ttl := shared.SMSCodeTTL()
	cooldown := shared.SMSResendCooldown()
	daily := shared.SMSDailyLimit()

	var retryAfter time.Duration
	var code string
	apply := func(v *smsCode) error {
		retryAfter = resetCooldown(v, now, cooldown, daily)
		if retryAfter > 0 {
			return nil
		}
		code = newSMSCode()
		applyNewCode(v, phone, code, now, ttl, mfaRecoveryScene)
		return nil
	}
	s.sweepStaleCodes(now) // v3.69：匿名可达的写入点，顺手触发惰性清扫
	_, ok, err := s.codes.Mutate(id, apply)
	if err != nil {
		shared.Fail(w, r, http.StatusInternalServerError, "验证码发送失败，请稍后重试")
		return
	}
	if !ok {
		s.codes.Create(smsCode{ID: id, Scene: mfaRecoveryScene})
		if _, ok2, err2 := s.codes.Mutate(id, apply); err2 != nil || !ok2 {
			retryAfter = cooldown
		}
	}
	exists := s.findByPhone(phone)
	if retryAfter <= 0 && exists != nil {
		sent := code
		smsDispatch(func() {
			ctx, cancel := context.WithTimeout(context.Background(), shared.SMSTimeout()+2*time.Second)
			defer cancel()
			if err := smsSend(ctx, phone, sent, mfaRecoveryScene); err != nil {
				log.Printf("[user] sms send failed phone=%s scene=%s: %v", shared.MaskPhone(phone), mfaRecoveryScene, err)
			}
		})
	}
	out := map[string]any{"sent": true, "ttl_seconds": int(ttl.Seconds())}
	if retryAfter > 0 {
		out["retry_after"] = int(retryAfter.Seconds()) + 1
	}
	shared.OK(w, r, out)
}

// confirmMFARecovery 校验验证码并重置恢复码。
// MFA 未开启的账号统一模糊 401（与验证码错误同文案，不透露账号安全配置）。
func (s *Service) confirmMFARecovery(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Phone string `json:"phone"`
		Code  string `json:"code"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	phone := strings.TrimSpace(in.Phone)
	code := strings.TrimSpace(in.Code)
	if len(phone) < 11 || len(code) != 6 {
		shared.Fail(w, r, http.StatusUnauthorized, "验证码无效或已过期，请重新获取")
		return
	}
	now := nowForReset()
	id := smsCodeID(phone, mfaRecoveryScene)
	rec, ok := s.codes.Get(id)
	if !ok || rec.CodeHash == "" || !rec.UsedAt.IsZero() || now.After(rec.ExpiresAt) ||
		rec.Attempts >= shared.SMSMaxAttempts() {
		shared.Fail(w, r, http.StatusUnauthorized, "验证码无效或已过期，请重新获取")
		return
	}
	if subtle.ConstantTimeCompare([]byte(smsCodeHash(id, code)), []byte(rec.CodeHash)) != 1 {
		// 失败计数：达上限即作废本条码，挡住 6 位码枚举。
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
	target := s.findByPhone(phone)
	if target == nil || !target.MFAEnabled {
		// 账号不存在 / 未开 MFA：统一模糊文案（账号安全配置不可探测）。
		// 刻意不检查「恢复码是否用尽」：码是否可用只有用户自己知道——
		// 码存在丢失设备里的人和码用尽的人一样被锁在门外，服务端无法
		// 区分这两种情况，强求「用尽」只会把前者也锁死。
		shared.Fail(w, r, http.StatusUnauthorized, "验证码无效或已过期，请重新获取")
		return
	}

	codes := shared.NewRecoveryCodes(shared.RecoveryCodeCount)
	if len(codes) == 0 {
		shared.Fail(w, r, http.StatusInternalServerError, "恢复码生成失败，请稍后重试")
		return
	}
	checks := make([]string, 0, len(codes))
	for _, c := range codes {
		checks = append(checks, shared.RecoveryCheck(c))
	}
	updated, mutOK, err := s.users.Mutate(target.ID, func(v *shared.User) error {
		v.MFARecovery = checks
		// 恢复码重置意味着账号正在被恢复：旧 token 全部失效更安全
		//（此刻用户本来就没有可用登录态，吊销无副作用）。
		v.TokenVer++
		return nil
	})
	if err != nil || !mutOK {
		log.Printf("[user] mfa recovery reset failed for %s: ok=%v err=%v", target.ID, mutOK, err)
		shared.Fail(w, r, http.StatusInternalServerError, "恢复失败，请稍后重试")
		return
	}
	pushTokenVersion(r.Context(), updated.ID, updated.TokenVer)
	s.revokeAllSessions(r.Context(), updated.ID, "mfa_recovery_reset")
	s.loginCleared(phone)
	_, _, _ = s.codes.Mutate(id, func(v *smsCode) error {
		v.UsedAt = now
		v.CodeHash = ""
		return nil
	})
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": target.ID, "action": "auth.mfa.recovery_reset", "target": target.ID,
		"payload": "sms-code; recovery codes re-issued; tokens rotated",
	}, nil)
	if err := shared.Post(r.Context(), "notify", "/internal/notifications", map[string]any{
		"user_id": target.ID, "title": "两步验证恢复码已重置",
		"body": "您的两步验证恢复码已通过短信验证码重置，旧恢复码全部作废，请立即用新恢复码登录并重新绑定验证器；若非本人操作，请立即联系平台。",
	}, nil); err != nil {
		log.Printf("[user] mfa-recovery notification failed: %v", err)
	}
	shared.OK(w, r, map[string]any{
		"reset":              true,
		"recovery_codes":     codes,
		"recovery_remaining": len(codes),
		"next_step":          "请立即离线保存新恢复码；重新登录后建议重新绑定验证器",
	})
}

// ---------------------------------------------------------------------------
// 安全权衡说明（v3.43）：本通道等于把短信验证码当作「恢复码级」的凭证。
// 攻击面：口令泄露 + SIM 劫持的组合可以从短信重置恢复码绕过 TOTP。缓解：
// 冷却 + 日限额 + 5 次失败作废（v3.8 同款）+ critical 审计 + 立即通知本人 +
// 旧恢复码全部作废与 token 轮换。更强的兜底（KYC 人工核实）走管理员通道。
// ---------------------------------------------------------------------------

// internalDisableMFA 是管理员兜底通道的 user 内部端点：核实身份后停用 MFA。
// 管理员拿不到恢复码明文——用户重新登录后自行重新绑定。
func (s *Service) internalDisableMFA(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "仅内网服务可执行管理员 MFA 兜底操作")
		return
	}
	var in struct {
		UserID string `json:"user_id"`
		Reason string `json:"reason"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	uid := strings.TrimSpace(in.UserID)
	if uid == "" {
		shared.Fail(w, r, http.StatusBadRequest, "缺少 user_id")
		return
	}
	u, ok := s.users.Get(uid)
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "用户不存在")
		return
	}
	if !u.MFAEnabled {
		shared.OK(w, r, map[string]any{"disabled": false, "idempotent": true})
		return
	}
	updated, mutOK, err := s.users.Mutate(uid, func(v *shared.User) error {
		v.MFAEnabled = false
		v.MFASecret, v.MFAPending, v.MFAStep = "", "", 0
		v.MFARecovery = nil
		v.TokenVer++
		return nil
	})
	if err != nil || !mutOK {
		log.Printf("[user] admin mfa disable failed for %s: ok=%v err=%v", uid, mutOK, err)
		shared.Fail(w, r, http.StatusInternalServerError, "停用失败，请稍后重试")
		return
	}
	pushTokenVersion(r.Context(), updated.ID, updated.TokenVer)
	s.revokeAllSessions(r.Context(), uid, "admin_mfa_disable")
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": "admin-svc", "action": "auth.mfa.admin_disable", "target": uid,
		"payload": "reason=" + strings.TrimSpace(in.Reason) + "; tokens rotated; sessions revoked",
	}, nil)
	if err := shared.Post(r.Context(), "notify", "/internal/notifications", map[string]any{
		"user_id": uid, "title": "两步验证已被管理员重置",
		"body": "管理员已停用您的两步验证（身份核实流程），所有会话已退出。请重新登录并立即重新绑定验证器；若非本人操作，请立即联系平台。",
	}, nil); err != nil {
		log.Printf("[user] admin-mfa-disable notification failed: %v", err)
	}
	shared.OK(w, r, map[string]any{"disabled": true})
}
