package user

import (
	"log"
	"net/http"

	"liveplatform/internal/shared"
)

// v3.7 修改密码：存量弱口令用户的自助升级路径。
//
// 设计边界（刻意为之）：
//   - 改密是「证明知道当前口令」的操作，旧口令校验就是一个口令预言机——
//     与登录同源：错误同样按 v3.4 的登录守卫计数（同一手机号、同一窗口、
//     同样会触发 429 锁定），锁定期内不允许改密（否则拿错误口令就能改密绕锁）。
//   - 新口令必须过 v3.6 的五类弱口令检查（注册入口挡住了新用户，
//     这里给存量用户留的「窗户」不能又开回弱口令）。
//   - 摘要重写为当前算法（argon2id），盐列清空——顺带完成该账号的算法迁移。
//   - 改密写审计链（不含任何摘要与口令片段），并给本人发站内信——
//     这是「异地改密告警」的雏形：用户下次看信箱能发现非本人操作。
//   - 诚实边界（v3.10 起已收窄）：改密会把 token 版本号 +1，因此**旧 token 立即失效**
//     ——除本设备换到的新 token 外，其它设备会被要求重新登录。这条通道的存在意义
//     本就是「口令可能已泄露」，若旧 token 还能用满 24 小时，改密就只关了一半的门。

func (s *Service) changePassword(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	var in struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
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
	ipMask := clientIPMask(r)
	// 锁定期内拒绝改密并跑一次等时占位：旧口令校验与登录同源，
	// 被锁的手机号不能通过改密通道绕开锁定（或用它探测剩余次数）。
	if wait := s.loginLockedFor(u.Phone); wait > 0 {
		shared.VerifyPassword(in.OldPassword, "", "")
		lockResponse(w, r, wait)
		return
	}
	ok, unsealErr := verifyStored(u.ID, u.Salt, u.PasswordHash, in.OldPassword)
	if unsealErr != nil {
		logUnsealFailure(u.ID, unsealErr)
	}
	if !ok {
		// 错误旧口令走登录守卫：计数、可能 429、审计。
		s.failLogin(w, r, u.Phone, ipMask)
		return
	}
	// 通过了「知道当前口令」的证明，清零失败计数（与登录成功同语义）。
	s.loginCleared(u.Phone)

	if in.NewPassword == in.OldPassword {
		shared.Fail(w, r, http.StatusBadRequest, "新口令与当前口令相同")
		return
	}
	if shared.PasswordWeakCheckEnabled() {
		if reason := shared.CheckPasswordStrength(in.NewPassword, u.Phone); reason != "" {
			shared.Fail(w, r, http.StatusBadRequest, "口令强度不足："+reason)
			return
		}
	} else if len(in.NewPassword) < 8 {
		shared.Fail(w, r, http.StatusBadRequest, "新口令至少 8 位")
		return
	}

	next := shared.HashPassword(in.NewPassword)
	// v3.11：先加密再落库；加密失败直接失败（静默退回明文等于悄悄降级）。
	stored, err := sealHash(u.ID, next)
	if err != nil {
		log.Printf("[user] password sealing failed for %s: %v", uid, err)
		shared.Fail(w, r, http.StatusInternalServerError, "密码修改失败，请稍后重试")
		return
	}
	updated, mutOK, err := s.users.Mutate(uid, func(v *shared.User) error {
		v.PasswordHash, v.Salt = stored, ""
		// v3.10：口令变了，所有旧 token 必须一起作废——否则「改密」只是换了个
		// 登录方式，窃得 token 的人一点也没被赶走。版本号 +1 与摘要重写同一把锁内完成。
		v.TokenVer++
		return nil
	})
	if err != nil || !mutOK {
		log.Printf("[user] password change failed for %s: ok=%v err=%v", uid, mutOK, err)
		shared.Fail(w, r, http.StatusInternalServerError, "密码修改失败，请稍后重试")
		return
	}
	pushTokenVersion(r.Context(), updated.ID, updated.TokenVer)
	// v3.14：改密是全集吊销——旧会话（含被窃的那台）全部标记为已退出。
	s.revokeAllSessions(r.Context(), updated.ID, "password_change")
	// 改密是安全事件：进审计链。payload 只有结果，不含摘要与口令。
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": uid, "action": "auth.password.change", "target": uid, "payload": "self-service",
	}, nil)
	// 通知本人：非本人操作时用户看信箱能第一时间发现。
	if err := shared.Post(r.Context(), "notify", "/internal/notifications", map[string]any{
		"user_id": uid, "title": "密码已修改",
		"body": "您刚修改了登录密码；若非本人操作，请立即联系平台并修改密码。",
	}, nil); err != nil {
		log.Printf("[user] password-change notification failed: %v", err)
	}
	shared.OK(w, r, map[string]any{
		"changed": true,
		"scheme":  shared.PasswordSchemeOf(next),
		"sealed":  shared.SecretBoxEnabled(),
		"token":   s.issueToken(updated, r),
	})
}
