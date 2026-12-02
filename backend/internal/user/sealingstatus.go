package user

import (
	"net/http"

	"liveplatform/internal/shared"
)

// passwordSealingStatus 是「摘要与两步验证密钥加密迁移进度」的内部诊断端点
// （v3.11 建立，v3.16 扩展到 MFA 密钥与「能否移除旧密钥」的判断）。
//
// 为什么需要它：信封加密是**逐账号惰性迁移**的——存量明文摘要在用户下次登录成功时
// 才被重封，因此上线后必然存在一段「一部分已加密、一部分还是明文」的过渡期。
// 没有这个视图，运营既不知道迁移有没有在推进，也不知道轮换密钥后还有多少行
// 用的是旧密钥（那批记录一旦删掉旧密钥就全部解不开）。
//
// v3.16 的关键补强：`mfa_secret` / `mfa_pending` 用的是**同一套信封**，
// 只看口令侧的 stale 就删旧密钥，会让所有两步验证用户立刻登不进来。
// 因此本端点分维度给出计数，并直接算出 `old_key_removable`——
// 把「现在能不能删旧钥匙」从人的判断变成机器可读的结论（v3.15 之前只能靠人盯计数）。
//
// 只暴露计数与 key id，不返回任何摘要、密文片段、密钥或手机号。
func (s *Service) passwordSealingStatus(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "仅内部服务可调用")
		return
	}
	active := shared.SecretBoxKeyID()

	var pw, mfa, pending struct{ total, sealed, stale int }
	for _, u := range s.users.List() {
		if u.PasswordHash != "" {
			pw.total++
			switch kid := shared.SecretKeyIDOf(u.PasswordHash); {
			case kid == "":
				// 还是明文（v3.10 及之前写入，或加密未启用时写入）
			default:
				pw.sealed++
				if kid != active {
					pw.stale++
				}
			}
		}
		// 只统计「已绑定 MFA」的账号：MFASecret 非空即已确认过。
		if u.MFASecret != "" {
			mfa.total++
			switch kid := shared.SecretKeyIDOf(u.MFASecret); {
			case kid == "":
				// 明文（理论上不会出现：MFA 密钥从引入起就信封加密；兼容旧数据）
			default:
				mfa.sealed++
				if kid != active {
					mfa.stale++
				}
			}
		}
		// 未确认的绑定密钥（setup 后没输码）：短命但同样不能漏——
		// 漏掉它，用户「绑定到一半 + 删旧钥匙」之后就永远启用不了 MFA。
		if u.MFAPending != "" {
			pending.total++
			if kid := shared.SecretKeyIDOf(u.MFAPending); kid != "" && kid != active {
				pending.stale++
			}
		}
	}

	// 「旧密钥可移除」= 三个维度都没有旧密钥记录（且加密确实启用）。
	// 注意：这里判断的是「没有记录引用非活跃 key」，不是「密钥环里只有一把钥匙」。
	removable := shared.SecretBoxEnabled() && pw.stale == 0 && mfa.stale == 0 && pending.stale == 0

	shared.OK(w, r, map[string]any{
		"enabled": shared.SecretBoxEnabled(),
		"key_id":  active,
		"total":   pw.total,
		"sealed":  pw.sealed,
		"plain":   pw.total - pw.sealed,
		"stale":   pw.stale,
		// v3.16：两步验证密钥维度（MFASecret 非空 = 已绑定）
		"mfa_total":  mfa.total,
		"mfa_sealed": mfa.sealed,
		"mfa_plain":  mfa.total - mfa.sealed,
		"mfa_stale":  mfa.stale,
		// v3.16：未确认的绑定密钥维度（只给总数与旧密钥数）
		"mfa_pending_total": pending.total,
		"mfa_pending_stale": pending.stale,
		// v3.16：机器可读的「可以移除非活跃密钥」
		"old_key_removable": removable,
	})
}
