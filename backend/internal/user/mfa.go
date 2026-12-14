package user

import (
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"liveplatform/internal/shared"
)

// v3.12 两步验证（TOTP）的服务端编排。
//
// 分工：shared/totp.go 只做算法（RFC 6238），shared/mfa.go 做 ticket 与恢复码，
// 这里负责「绑定 / 登录第二因子 / 停用」三条状态迁移，以及把第二因子
// 接进 v3.4 的登录守卫（错码同样计数、同样会锁）。
//
// 五个设计要点：
//  1. **绑定必须确认**：setup 只写 MFAPending，必须用一次正确动态码换 enable，
//     才把 MFAEnabled 置真。否则「扫不进二维码 / 手机时钟不对」的用户会被
//     自己锁在门外，而且没有任何自救路径（第二因子没配好，恢复码也还没生成）。
//  2. **密钥同样信封加密**（复用 v3.11）：AAD = `mfa|<uid>`。落库的是密文，
//     拖库者拿到 MFASecret 列也解不开——否则「加了两步验证」反而多存了一份
//     可以直接生成动态码的明文材料，等于把第二因子也拖走了。
//  3. **码一次性（step 单调）**：命中 step 必须严格大于已用过的 step。
//     6 位码只有 10^6 种，一个码在有效窗口内能重复使用就等于给穷举开了口子。
//  4. **恢复码只存 HMAC 校验值**，用掉即删；明文只在 enable 响应里出现一次。
//     没有恢复码的 MFA 是「手机丢了就永久锁号」，上线即事故。
//  5. **停用要三要素**：登录态 + 当前口令 + 一个有效动态码（或恢复码）。
//     否则「token 被盗」就等于「攻击者可以自己关掉两步验证」——那两步验证
//     在真正的威胁模型（凭证泄露）下就是零收益。

// mfaAAD 把密钥与用户绑定：把 A 的密文搬到 B 那一行会解密失败，
// 否则「换一行密钥」就是一次静默的因子替换（和 v3.11 的摘要换行同理）。
func mfaAAD(uid string) string { return "mfa|" + uid }

func sealMFASecret(uid, secret string) (string, error) {
	return shared.SealSecret(secret, mfaAAD(uid))
}

func openMFASecret(uid, stored string) (string, error) {
	return shared.OpenSecret(stored, mfaAAD(uid))
}

// setupMFA 生成一枚待确认的共享密钥，返回 otpauth:// URI 供前端渲染二维码。
//
// 重复调用会覆盖上一条 pending：用户重装 App、换手机、或者单纯把二维码
// 关掉了，都应该能重新来一遍，而不是卡在「上一条 pending 永远有效」。
func (s *Service) setupMFA(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	u, ok := s.users.Get(uid)
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "用户不存在")
		return
	}
	if u.MFAEnabled {
		shared.Fail(w, r, http.StatusConflict, "已启用两步验证，如需更换设备请先停用再重新绑定")
		return
	}
	secret, err := shared.NewTOTPSecret()
	if err != nil {
		shared.Fail(w, r, http.StatusInternalServerError, "生成密钥失败，请稍后重试")
		return
	}
	sealed, err := sealMFASecret(uid, secret)
	if err != nil {
		// 与 v3.11 的注册同一条原则：能加密却不加密就是无人察觉的降级。
		log.Printf("[user] mfa secret sealing failed for %s: %v", uid, err)
		shared.Fail(w, r, http.StatusInternalServerError, "密钥保存失败，请稍后重试")
		return
	}
	if _, ok, err := s.users.Mutate(uid, func(v *shared.User) error {
		v.MFAPending = sealed
		return nil
	}); err != nil || !ok {
		log.Printf("[user] mfa pending save failed for %s: ok=%v err=%v", uid, ok, err)
		shared.Fail(w, r, http.StatusInternalServerError, "密钥保存失败，请稍后重试")
		return
	}
	account := u.Phone
	if account == "" {
		account = u.ID
	}
	shared.OK(w, r, map[string]any{
		"secret":      secret,
		"otpauth_uri": shared.TOTPURI(shared.MFAIssuer(), account, secret),
		"issuer":      shared.MFAIssuer(),
		"account":     account,
		"digits":      shared.TOTPDigits,
		"period":      shared.TOTPStepSeconds,
		"algorithm":   "SHA1",
	})
}

// enableMFA 用一次正确动态码确认绑定，并返回一次性恢复码。
func (s *Service) enableMFA(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	var in struct {
		Code string `json:"code"`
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
	if u.MFAEnabled {
		shared.Fail(w, r, http.StatusConflict, "两步验证已启用")
		return
	}
	if u.MFAPending == "" {
		shared.Fail(w, r, http.StatusBadRequest, "请先获取绑定密钥（setup）")
		return
	}
	secret, err := openMFASecret(uid, u.MFAPending)
	if err != nil {
		log.Printf("[user] mfa pending unseal failed for %s: %v", uid, err)
		shared.Fail(w, r, http.StatusInternalServerError, "密钥读取失败，请重新生成绑定密钥")
		return
	}
	step, ok := shared.VerifyTOTP(secret, in.Code, time.Now(), 1)
	if !ok {
		// 绑定时错码不计入登录锁定：此时用户还没完成绑定，把它算成「登录失败」
		// 会让一个时钟偏差 40 秒的人被锁 15 分钟，而他要的只是把码输对。
		shared.Fail(w, r, http.StatusBadRequest, "动态码不正确，请确认手机时间准确后重试")
		return
	}
	codes := shared.NewRecoveryCodes(shared.RecoveryCodeCount)
	if len(codes) == 0 {
		shared.Fail(w, r, http.StatusInternalServerError, "生成恢复码失败，请稍后重试")
		return
	}
	checks := make([]string, 0, len(codes))
	for _, c := range codes {
		checks = append(checks, shared.RecoveryCheck(c))
	}
	updated, ok, err := s.users.Mutate(uid, func(v *shared.User) error {
		v.MFAEnabled = true
		v.MFASecret = v.MFAPending
		v.MFAPending = ""
		v.MFAStep = step
		v.MFARecovery = checks
		return nil
	})
	if err != nil || !ok {
		log.Printf("[user] mfa enable failed for %s: ok=%v err=%v", uid, ok, err)
		shared.Fail(w, r, http.StatusInternalServerError, "启用失败，请稍后重试")
		return
	}
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": uid, "action": "auth.mfa.enable", "target": uid,
		"payload": "totp enabled, recovery codes issued",
	}, nil)
	_ = shared.Post(r.Context(), "notify", "/internal/notifications", map[string]any{
		"user_id": uid, "title": "两步验证已启用",
		"body": "此后登录除口令外还需输入验证器动态码。恢复码仅展示这一次，请离线妥善保存；若手机丢失可用它登录，用掉一个少一个。",
	}, nil)
	// 直接换发一枚「已通过第二因子」的 token：用户刚用动态码证明了持机，
	// 让他再登录一次纯属折磨，而且中间那段状态（绑定成功但 token 不带 MFA）
	// 会让被强制两步验证的角色看不到任何业务接口。
	shared.OK(w, r, map[string]any{
		"enabled": true, "recovery_codes": codes,
		"recovery_remaining": len(codes), "token": s.issueToken(updated, r),
	})
}

// verifyMFA 是登录的第二步：用 challenge ticket + 动态码（或恢复码）换正式 token。
//
// 三条防线叠在一起，使「猜 6 位码」在算术上不可行：
//   - ticket 只有 5 分钟且绑定 uid（换人用不了）；
//   - 错码计入 v3.4 的登录守卫，5 次即锁 15 分钟（6 位码 10^6 种，5 次/15 分钟
//     意味着期望耗时以年计）；
//   - 命中的 step 必须严格递增，截获的码不能在有效期内重复使用。
func (s *Service) verifyMFA(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Ticket       string `json:"ticket"`
		Code         string `json:"code"`
		RecoveryCode string `json:"recovery_code"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	uid, err := shared.ParseMFATicket(strings.TrimSpace(in.Ticket))
	if err != nil {
		shared.Fail(w, r, http.StatusUnauthorized, "验证会话已过期，请重新登录")
		return
	}
	u, ok := s.users.Get(uid)
	if !ok || !u.MFAEnabled {
		shared.Fail(w, r, http.StatusUnauthorized, "验证会话已过期，请重新登录")
		return
	}
	ipMask := clientIPMask(r)
	// 锁定期内即使码正确也拒绝：否则「锁」可以被一次正确的动态码绕过，
	// 而攻击者手里可能恰好有一个（撞库字典早就不只包含口令了）。
	if wait := s.loginLockedFor(u.Phone); wait > 0 {
		lockResponse(w, r, wait)
		return
	}
	secret, err := openMFASecret(uid, u.MFASecret)
	if err != nil {
		// 这是密钥/数据问题，不是「码错了」——回 401 会把运维引到错误方向。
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
			s.mfaFail(w, r, u, ipMask)
			return
		}
		// 用掉即删：恢复码是一次性的，留在列表里等于允许重放。
		// 按**值**在同一次写入里查找并删除——此前用的是锁外快照算出的下标，
		// 两个请求并发用掉不同恢复码时会错位：用掉 A 却删了 B，A 留在表里可重放。
		updated, ok, err := s.users.Mutate(uid, func(v *shared.User) error {
			out := make([]string, 0, len(v.MFARecovery))
			found := false
			for _, c := range v.MFARecovery {
				if !found && c == check {
					found = true
					continue
				}
				out = append(out, c)
			}
			if !found {
				return shared.ErrBadRequest // 已被并发请求用掉
			}
			v.MFARecovery = out
			return nil
		})
		if err != nil || !ok {
			shared.Fail(w, r, http.StatusInternalServerError, "验证失败，请稍后重试")
			return
		}
		s.loginCleared(u.Phone)
		// v3.13：第二因子通过也算一次成功登录。口令那一步已经登记过网段，
		// 这里是「用户在另一个网段上输动态码」的情形——恰好是最该被本人看见的。
		s.recordLoginNet(r.Context(), uid, ipMask)
		_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
			"actor": uid, "action": "auth.mfa.recovery_used", "target": uid,
			"payload": "one recovery code consumed",
		}, nil)
		shared.OK(w, r, map[string]any{
			"user": updated.Public(), "token": s.issueToken(updated, r),
			"recovery_used": true, "recovery_remaining": len(updated.MFARecovery),
		})
		return
	}

	step, ok := shared.VerifyTOTP(secret, in.Code, time.Now(), 1)
	if !ok {
		s.mfaFail(w, r, u, ipMask)
		return
	}
	// 在 Mutate 里做「step 必须更大」的判断，而不是先读后写：
	// 两个并发请求拿着同一个码时，只有第一个能推进 step。
	updated, ok, mutErr := s.users.Mutate(uid, func(v *shared.User) error {
		if step <= v.MFAStep {
			return shared.ErrBadRequest
		}
		v.MFAStep = step
		return nil
	})
	if errors.Is(mutErr, shared.ErrBadRequest) {
		// 重放**不**计入登录失败：这通常不是攻击，而是用户「刚绑定完就换设备登录」，
		// 那个码刚刚被用于确认绑定、已经消费掉了。把它算成错码会让正常用户在
		// 30 秒内连输两次就被提示「动态码不正确」，进而开始怀疑自己的手机。
		// 但要给一句能解释现象的文案——否则用户只会反复重试同一个码。
		shared.Fail(w, r, http.StatusUnauthorized, "该动态码已被使用，请等待验证器刷新后输入新码")
		return
	}
	if mutErr != nil {
		s.mfaFail(w, r, u, ipMask)
		return
	}
	if !ok {
		shared.Fail(w, r, http.StatusUnauthorized, "验证会话已过期，请重新登录")
		return
	}
	s.loginCleared(u.Phone)
	// v3.13：动态码通过同样登记网段（口令步骤已登记过一次，同网段不会重复通知）。
	s.recordLoginNet(r.Context(), uid, ipMask)
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": uid, "action": "auth.mfa.pass", "target": uid, "payload": "totp",
	}, nil)
	shared.OK(w, r, map[string]any{
		"user": updated.Public(), "token": s.issueToken(updated, r),
		"recovery_used": false, "recovery_remaining": len(updated.MFARecovery),
	})
}

// mfaFail 把错码计入 v3.4 的登录守卫（与口令错误同一份计数）。
//
// 共用计数是刻意的：如果第二因子单独计数，攻击者就多出一份免费额度；
// 而共用的副作用（「口令对、码错」也会累计）正是我们要的——
// 真实用户不会连续输错 5 次动态码。
func (s *Service) mfaFail(w http.ResponseWriter, r *http.Request, u shared.User, ipMask string) {
	pol := loginGuardPolicy()
	wait, justLocked := s.loginFail(u.Phone, ipMask)
	if justLocked {
		s.auditLoginLock(r, u.Phone, ipMask, pol.limit)
		s.maybeAlertSubnet(r.Context(), ipMask, u.Phone)
	}
	if wait > 0 {
		lockResponse(w, r, wait)
		return
	}
	shared.Fail(w, r, http.StatusUnauthorized, "动态码不正确")
}

// disableMFA 停用两步验证：需要登录态 + 当前口令 + 一个有效动态码（或恢复码）。
//
// 停用是**安全降级**，因此额外做两件事：把 token 版本 +1（所有旧 token 立即失效，
// 免得「攻击者在别处留了一个会话」）并写审计 + 通知本人。
func (s *Service) disableMFA(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	var in struct {
		Password     string `json:"password"`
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
		shared.Fail(w, r, http.StatusBadRequest, "尚未启用两步验证")
		return
	}
	// 口令校验与登录同源（v3.4 守卫、v3.11 信封加密的摘要）。
	if passOK, unsealErr := verifyStored(u.ID, u.Salt, u.PasswordHash, in.Password); !passOK {
		if unsealErr != nil {
			logUnsealFailure(u.ID, unsealErr)
		}
		wait, justLocked := s.loginFail(u.Phone, clientIPMask(r))
		if justLocked {
			s.auditLoginLock(r, u.Phone, clientIPMask(r), loginGuardPolicy().limit)
		}
		if wait > 0 {
			lockResponse(w, r, wait)
			return
		}
		shared.Fail(w, r, http.StatusUnauthorized, "口令错误，无法停用两步验证")
		return
	}
	secret, err := openMFASecret(uid, u.MFASecret)
	if err != nil {
		log.Printf("[user] mfa secret unseal failed for %s: %v", uid, err)
		shared.Fail(w, r, http.StatusInternalServerError, "两步验证配置异常，请联系平台")
		return
	}
	passSecond := false
	if rec := shared.NormalizeRecoveryCode(in.RecoveryCode); rec != "" {
		check := shared.RecoveryCheck(rec)
		for _, stored := range u.MFARecovery {
			if stored == check {
				passSecond = true
				break
			}
		}
	} else if _, ok := shared.VerifyTOTP(secret, in.Code, time.Now(), 1); ok {
		passSecond = true
	}
	if !passSecond {
		s.mfaFail(w, r, u, clientIPMask(r))
		return
	}
	updated, ok, err := s.users.Mutate(uid, func(v *shared.User) error {
		v.MFAEnabled = false
		v.MFASecret = ""
		v.MFAPending = ""
		v.MFAStep = 0
		v.MFARecovery = nil
		v.TokenVer++
		return nil
	})
	if err != nil || !ok {
		shared.Fail(w, r, http.StatusInternalServerError, "停用失败，请稍后重试")
		return
	}
	pushTokenVersion(r.Context(), updated.ID, updated.TokenVer)
	s.revokeAllSessions(r.Context(), updated.ID, "mfa_disable")
	s.loginCleared(u.Phone)
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": uid, "action": "auth.mfa.disable", "target": uid,
		"payload": "totp disabled, all tokens revoked",
	}, nil)
	_ = shared.Post(r.Context(), "notify", "/internal/notifications", map[string]any{
		"user_id": uid, "title": "两步验证已停用",
		"body": "两步验证已停用，此后仅凭口令即可登录。如非本人操作，请立即修改密码并重新启用。",
	}, nil)
	shared.OK(w, r, map[string]any{
		"enabled": false, "version": updated.TokenVer, "token": s.issueToken(updated, r),
	})
}

// mfaStatus 返回本人两步验证状态（不含密钥、恢复码，也不含任何可用于推演的材料）。
func (s *Service) mfaStatus(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	u, ok := s.users.Get(uid)
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "用户不存在")
		return
	}
	shared.OK(w, r, map[string]any{
		"enabled":            u.MFAEnabled,
		"recovery_remaining": len(u.MFARecovery),
		"required":           shared.MFARoleRequires2FA(u.Role),
		"digits":             shared.TOTPDigits,
		"period":             shared.TOTPStepSeconds,
		"algorithm":          "SHA1",
		"hint":               recoveryHint(len(u.MFARecovery)),
	})
}

// recoveryHint 把「还剩几个恢复码」翻译成人话，并把阈值定在这里而不是前端：
// 用户不会去看数字，但会在只剩 2 个的时候收到一句「建议重新绑定」。
func recoveryHint(remaining int) string {
	switch {
	case remaining == 0:
		return "恢复码已用完，建议停用后重新绑定以生成新的恢复码"
	case remaining <= 2:
		return "恢复码即将用尽，建议停用后重新绑定以生成新的恢复码"
	default:
		return "每个恢复码只能使用一次，请离线妥善保存"
	}
}

// mfaTicketExpiresIn 供响应与文档共用（秒）。
func mfaTicketExpiresIn() int64 { return int64(shared.MFATicketTTL / time.Second) }
