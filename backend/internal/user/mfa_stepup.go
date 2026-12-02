package user

import (
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.44 step-up：高危操作前的第二因子再验证（step-up authentication）。
//
// 背景：MFAEnabled 用户的 token 在整个 TTL 内有效，但对「个人数据导出」
// 这类一次性拿走全量数据的操作，仅凭「今天早些时候登录过」不够——
// token 被盗的场景下，攻击者手里正是一个完全有效的登录态。
// step-up 要求在执行高危操作前**刚刚**再验一次动态码（或消耗一枚恢复码），
// 换回一枚 10 分钟、绑定本人、不携带业务数据的短时票据。
//
// 防线与登录第二因子完全一致（复用 verifyMFA 的全部机制）：
//   - 错码计入 v3.4 登录守卫（与口令错误同一份计数，不多给攻击者额度）；
//   - TOTP step 严格递增，同一个码不能重复提交；
//   - 恢复码用掉即删，一次性消费。
//
// 与 verifyMFA 的差别：这里必须带登录态（uid 来自网关头而不是 challenge
// ticket），成功后不发新 token、只发 step-up 票据——票据只有消费方
// （目前是导出申领）检查，其它业务接口零感知。
// ---------------------------------------------------------------------------

// stepUpMFA 验证一次动态码（或恢复码），签发短时 step-up 票据。
func (s *Service) stepUpMFA(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	var in struct {
		Code         string `json:"code"`
		RecoveryCode string `json:"recovery_code"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	u, ok := s.users.Get(uid)
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "用户不存在")
		return
	}
	if !u.MFAEnabled {
		shared.Fail(w, r, http.StatusBadRequest, "尚未启用两步验证，无需二次验证")
		return
	}
	// 锁定期内即使码正确也拒绝（与 verifyMFA 同一条规则）：
	// 否则「锁」可以被一次恰好正确的动态码绕过。
	if wait := s.loginLockedFor(u.Phone); wait > 0 {
		lockResponse(w, r, wait)
		return
	}
	secret, err := openMFASecret(uid, u.MFASecret)
	if err != nil {
		log.Printf("[user] mfa secret unseal failed for %s: %v", uid, err)
		shared.Fail(w, r, http.StatusInternalServerError, "两步验证配置异常，请联系平台")
		return
	}

	recovery := shared.NormalizeRecoveryCode(in.RecoveryCode)
	if recovery != "" {
		check := shared.RecoveryCheck(recovery)
		hit := -1
		for i, stored := range u.MFARecovery {
			if stored == check {
				hit = i
				break
			}
		}
		if hit < 0 {
			s.mfaFail(w, r, u, clientIPMask(r))
			return
		}
		updated, ok, err := s.users.Mutate(uid, func(v *shared.User) error {
			out := v.MFARecovery[:0]
			for i, c := range v.MFARecovery {
				if i != hit {
					out = append(out, c)
				}
			}
			v.MFARecovery = out
			return nil
		})
		if err != nil || !ok {
			shared.Fail(w, r, http.StatusInternalServerError, "验证失败，请稍后重试")
			return
		}
		s.loginCleared(u.Phone)
		_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
			"actor": uid, "action": "auth.mfa.step_up", "target": uid,
			"payload": "recovery code consumed for step-up",
		}, nil)
		shared.OK(w, r, map[string]any{
			"ticket":        shared.SignStepUpTicket(uid, shared.StepUpTicketTTL()),
			"expires_in":    int64(shared.StepUpTicketTTL() / time.Second),
			"recovery_used": true, "recovery_remaining": len(updated.MFARecovery),
		})
		return
	}

	step, ok := shared.VerifyTOTP(secret, in.Code, time.Now(), 1)
	if !ok {
		s.mfaFail(w, r, u, clientIPMask(r))
		return
	}
	// step 严格递增的判断放进 Mutate：并发提交同一个码时只有第一个能推进。
	updated, ok, mutErr := s.users.Mutate(uid, func(v *shared.User) error {
		if step <= v.MFAStep {
			return shared.ErrBadRequest
		}
		v.MFAStep = step
		return nil
	})
	if errors.Is(mutErr, shared.ErrBadRequest) {
		// 重放不计入登录失败（与 verifyMFA 同理）：多半是「刚登录完顺手导出」
		// 的正常用户在重复提交同一个码。
		shared.Fail(w, r, http.StatusUnauthorized, "该动态码已被使用，请等待验证器刷新后输入新码")
		return
	}
	if mutErr != nil {
		s.mfaFail(w, r, u, clientIPMask(r))
		return
	}
	if !ok {
		shared.Fail(w, r, http.StatusInternalServerError, "验证失败，请稍后重试")
		return
	}
	s.loginCleared(u.Phone)
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": uid, "action": "auth.mfa.step_up", "target": uid, "payload": "totp",
	}, nil)
	shared.OK(w, r, map[string]any{
		"ticket":        shared.SignStepUpTicket(uid, shared.StepUpTicketTTL()),
		"expires_in":    int64(shared.StepUpTicketTTL() / time.Second),
		"recovery_used": false, "recovery_remaining": len(updated.MFARecovery),
	})
}

// requireStepUp 是消费方（导出申领）使用的新鲜度闸门。
//
// 只对 MFAEnabled 用户生效：没启用两步验证的用户没有「第二因子」可验，
// 强行要求等于把功能锁死。票据必须属于本人——拿别人的票据（即使有效）
// 也不能替自己完成 step-up。
func requireStepUp(r *http.Request, uid string) bool {
	ticket := strings.TrimSpace(r.Header.Get("X-MFA-StepUp"))
	if ticket == "" {
		return false
	}
	tuid, err := shared.ParseStepUpTicket(ticket)
	return err == nil && tuid == uid
}
