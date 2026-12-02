package user

import (
	"net/http"

	"liveplatform/internal/shared"
)

// v3.15 摘要重封批处理，v3.16 扩展到两步验证密钥。
//
// v3.11 的信封加密与密钥轮换都是逐账号惰性的——只有用户下次登录成功那一刻，
// 摘要才会被重封为当前活跃密钥。问题是：**长期不登录的账号会永远停在旧 key**，
// 而密钥环里的旧密钥因此永远不能删——「轮换完成」变成一个没有终点的状态，
// `GET /internal/auth/password-sealing` 的 stale 只能观测、不能清零。
//
// 关键观察：**重封不需要明文口令**。信封里包的是 argon2 摘要字符串（不是口令
// 本身），解开旧信封、用活跃密钥重新封装同一个字符串即可——整个过程摘要对
// 服务端始终是「一串不可逆的哈希」，与登录时的处理完全同一形态。
//
// v3.16 补上的缺口：v3.15 只重封 `password_hash`，但 `mfa_secret` / `mfa_pending`
// 用的是**同一套信封**（AAD=`mfa|<uid>`）。如果只清口令侧的 stale，运维看到
// 「stale=0」就把旧密钥删了，所有两步验证用户会立刻登不进来（动态码算不出来、
// 已绑定的密钥解不开）——这比「轮换没完成」严重得多。因此三个字段必须同批收敛，
// 状态端点也必须同口径给出「可以移除旧密钥」的判断。
//
// 四条边界是刻意为之：
//   - **argon2 参数重算不在此列**：把 m=65536,t=3 换成新参数必须拿明文口令重算，
//     离线做不到（这是摘要安全性的前提，不是缺陷）——那半条仍靠登录时惰性迁移；
//   - **并发安全靠 Mutate 内复核**：批量遍历与单账号改密 / 重新绑定 MFA 可能交错，
//     覆盖写之前逐字段确认「仍是遍历时看到的那一条」，不同则跳过本轮；
//   - **失败保留现场**：旧密钥已从环里删掉的记录解不开，如实计数并给出缺失的
//     key id，绝不把解不开的记录改写掉——保留现场比掩盖强；
//   - **写库前回读自检**：新密文必须能被当前密钥环解开且内容一致，
//     把「AAD 写错 / 活跃密钥配错」挡在写库之前（一条坏密文 = 一个永久登不上的账号）。

// resealField 描述一个信封字段：怎么读、怎么写、用哪个 AAD 封解。
// 三个字段共用同一套遍历逻辑，避免「口令重封了、MFA 忘了」这类漏项。
type resealField struct {
	key  string
	get  func(*shared.User) string
	set  func(*shared.User, string)
	open func(uid, stored string) (string, error)
	seal func(uid, plain string) (string, error)
}

func resealFields() []resealField {
	return []resealField{
		{key: "password", get: func(u *shared.User) string { return u.PasswordHash },
			set:  func(u *shared.User, v string) { u.PasswordHash = v },
			open: shared.OpenPasswordHash, seal: shared.SealPasswordHash},
		{key: "mfa", get: func(u *shared.User) string { return u.MFASecret },
			set:  func(u *shared.User, v string) { u.MFASecret = v },
			open: openMFASecret, seal: sealMFASecret},
		{key: "mfa_pending", get: func(u *shared.User) string { return u.MFAPending },
			set:  func(u *shared.User, v string) { u.MFAPending = v },
			open: openMFASecret, seal: sealMFASecret},
	}
}

type resealPlan struct {
	field    resealField
	from, to string
}

type resealCount struct{ total, resealed, skipped, failed int }

// passwordReseal 是内部端点（admin-svc 转发）：遍历全部用户，把三个信封字段
// （口令摘要、两步验证密钥、未确认的绑定密钥）的「明文 / 旧密钥」记录重封为
// 当前活跃密钥。幂等：已是活跃密钥的记录原样跳过。
func (s *Service) passwordReseal(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "仅内部服务可调用")
		return
	}
	if !shared.SecretBoxEnabled() {
		// 没有密钥环时 SealSecret 是直通明文——「重封」只会把明文原样写回去，
		// 还会给运营一种「已经处理过了」的错觉，不如直接拒绝。
		shared.Fail(w, r, http.StatusBadRequest, "未启用信封加密（SECRET_BOX_KEYS 为空），没有可重封的内容")
		return
	}
	active := shared.SecretBoxKeyID()
	fields := resealFields()
	counts := map[string]*resealCount{}
	for _, f := range fields {
		counts[f.key] = &resealCount{}
	}
	firstErr := ""
	fail := func(c *resealCount, msg string) {
		c.failed++
		if firstErr == "" {
			firstErr = msg
		}
	}

	for _, u := range s.users.List() {
		var plans []resealPlan
		for _, f := range fields {
			stored := f.get(&u)
			if stored == "" {
				continue
			}
			c := counts[f.key]
			c.total++
			kid := shared.SecretKeyIDOf(stored)
			if kid == active {
				c.skipped++ // 已是活跃密钥：幂等跳过
				continue
			}
			// 明文直接封装；旧密钥密文先解开（拿到的是摘要 / base32 密钥，不是口令）。
			plain := stored
			if kid != "" {
				p, err := f.open(u.ID, stored)
				if err != nil {
					fail(c, f.key+"："+err.Error())
					continue
				}
				plain = p
			}
			sealed, err := f.seal(u.ID, plain)
			if err != nil {
				fail(c, f.key+"："+err.Error())
				continue
			}
			// 回读自检：新密文必须能被当前密钥环解开且内容一致。
			// 这一步把「AAD 写错」「活跃密钥配错」挡在写库之前——
			// 一条坏密文写进去，那个账号就永远登不上了。
			if back, err := f.open(u.ID, sealed); err != nil || back != plain {
				fail(c, f.key+"：重封后回读自检失败，已放弃写入")
				continue
			}
			plans = append(plans, resealPlan{field: f, from: stored, to: sealed})
		}
		if len(plans) == 0 {
			continue
		}
		// 一次 Mutate 覆盖三个字段：逐字段复核「仍是遍历时看到的那条」才写，
		// 并发改密 / 重新绑定 MFA 时对应字段保持新值不动（不报错——跳过不是失败）。
		s.users.Mutate(u.ID, func(v *shared.User) error {
			for _, p := range plans {
				if p.field.get(v) == p.from {
					p.field.set(v, p.to)
				}
			}
			return nil
		})
		// 复核写回结果：成功落地的计 resealed，被并发改掉或未落地的计 skipped。
		after, ok := s.users.Get(u.ID)
		if !ok {
			continue
		}
		for _, p := range plans {
			c := counts[p.field.key]
			switch p.field.get(&after) {
			case p.to:
				c.resealed++
			case p.from:
				c.skipped++
			}
		}
	}

	pw, mfa, pending := counts["password"], counts["mfa"], counts["mfa_pending"]
	out := map[string]any{
		"key_id": active,
		// 顶层沿用 v3.15 的口令维度，避免既有看板/脚本改口径。
		"total": pw.total, "resealed": pw.resealed, "skipped": pw.skipped, "failed": pw.failed,
		"mfa_total": mfa.total, "mfa_resealed": mfa.resealed, "mfa_skipped": mfa.skipped, "mfa_failed": mfa.failed,
		"mfa_pending_total":    pending.total,
		"mfa_pending_resealed": pending.resealed,
		"mfa_pending_skipped":  pending.skipped,
		"mfa_pending_failed":   pending.failed,
	}
	if firstErr != "" {
		out["first_error"] = firstErr
	}
	shared.OK(w, r, out)
}
