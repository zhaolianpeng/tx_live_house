package user

import (
	"context"
	"crypto/subtle"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.50 账号注销与数据删除权（right to erasure & account closure）。
//
// 个保法给数据主体的权利里，「查阅复制权」在 v3.x 用数据导出收了口，
// 「删除权 / 注销账号」却一直没有通道——产品上「注册进来容易、走出去无门」
// 本身就是合规硬缺口。这版补上，语义刻意做成三段：
//
//   1. **申请注销**（POST /api/v1/account/close）：登录态必需；已启用两步验证
//      的用户必须携带 step-up 票据（v3.44 的闸门直接复用——注销是最高危操作，
//      盗号者最想做的就是把账号注销掉一了百了）；管理员账号不可注销
//      （平台钥匙不归个人处置）。生效后立即吊销全部 token 与会话、
//      状态转 closing（冷静期开始）。
//   2. **冷静期**（默认 72h，ACCOUNT_CLOSE_COOLDOWN_HOURS 可覆盖）：注销不是
//      立即执行——冲动注销 / 被诱导注销都可能在冷静期内反悔。冷静期内
//      登录返回 403 + account_closing 标记（不透露更多状态）。
//   3. **到期匿名化（惰性 purge）**：冷静期过后该账号的任何登录尝试都会
//      触发清理——手机号释放（改写为 closed:<id>，原号可重新注册）、
//      昵称 / MFA 密钥 / 恢复码清空、token 版本推进。**交易与审计记录依法保留**
//      （订单、评价、审计链是法定留存项，不随注销删除——行业通行口径）。
//
//   反悔通道（POST /api/v1/auth/account-close/code + /cancel）：冷静期内可撤销，
//   要求手机号 + 口令 + 短信验证码三因子（与忘记密码同构的防探测口径：
//   申领恒 200 不投递错号、校验统一 401 不区分原因）。
//
// **诚实边界**：注销清理是「匿名化」而非物理删除——存储引擎（JSON 快照）
// 不支持选择性抹除历史行，匿名化已达成「不再可关联到自然人」的法规口径；
// 服务者档案下线与已结算资金的后续处理需人工流程配合。
// ---------------------------------------------------------------------------

const closeScene = "account_close"

// CloseCooldownHours 是注销冷静期（小时），默认 72。
func CloseCooldownHours() int {
	n, err := strconv.Atoi(shared.Env("ACCOUNT_CLOSE_COOLDOWN_HOURS", "72"))
	if err != nil || n <= 0 {
		return 72
	}
	return n
}

// closeAccount 申请注销本人账号。
func (s *Service) closeAccount(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	if role == "admin" {
		shared.Fail(w, r, http.StatusForbidden, "管理员账号不可自助注销，请联系治理流程处理")
		return
	}
	var in struct {
		ConfirmPhone string `json:"confirm_phone"`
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
	// 二次确认：必须原样输入本人手机号。注销的破坏性足够大，
	// 只靠一个按钮的手滑保护是不够的。
	if strings.TrimSpace(in.ConfirmPhone) != u.Phone {
		shared.Fail(w, r, http.StatusBadRequest, "请输入与账号一致的手机号以确认注销")
		return
	}
	// v3.44 step-up 闸门复用：MFA 用户注销前必须刚验过第二因子——
	// 盗号场景下攻击者手里的 token 完全有效，「今天登录过」拦不住他注销。
	if u.MFAEnabled && !requireStepUp(r, uid) {
		shared.WriteJSON(w, http.StatusForbidden, shared.Envelope{
			Code:      http.StatusForbidden,
			Message:   "该账号已启用两步验证：注销前请先调用 POST /api/v1/auth/mfa/step-up 验证动态码，并在请求头 X-MFA-StepUp 携带返回的票据",
			Data:      map[string]any{"mfa_stepup_required": true},
			RequestID: shared.RequestID(r),
		})
		return
	}
	if u.Status == "closing" {
		shared.Fail(w, r, http.StatusConflict, "该账号已在注销冷静期中")
		return
	}
	cooldown := CloseCooldownHours()
	updated, ok, err := s.users.Mutate(uid, func(v *shared.User) error {
		v.Status = "closing"
		v.ClosingAt = shared.Now()
		v.TokenVer++
		return nil
	})
	if err != nil || !ok {
		shared.Fail(w, r, http.StatusInternalServerError, "注销申请失败，请稍后重试")
		return
	}
	pushTokenVersion(r.Context(), uid, updated.TokenVer)
	s.revokeAllSessions(r.Context(), uid, "account_close")
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": uid, "action": "account.close", "target": uid,
		"payload": "role=" + role + " cooldown_hours=" + strconv.Itoa(cooldown),
	}, nil)
	// 冷静期内 token 已全部吊销，这条站内信要等撤销注销并重新登录后才能看到——
	// 这本身就是「撤销入口」的告知渠道。
	_ = shared.Post(r.Context(), "notify", "/internal/notifications", map[string]any{
		"user_id": uid, "title": "账号注销已受理",
		"body": "你的账号已进入 " + strconv.Itoa(cooldown) + " 小时注销冷静期，期间可凭手机号、口令与短信验证码撤销注销；逾期将匿名化处理。",
	}, nil)
	shared.OK(w, r, map[string]any{
		"status": "closing", "cooldown_hours": cooldown,
		"cooldown_ends_at": time.Now().Add(time.Duration(cooldown) * time.Hour).Format(time.RFC3339),
		"message":          "注销已受理，冷静期内可撤销；逾期账号将匿名化处理",
	})
}

// requestCloseCancelCode 冷静期撤销的第一步：手机号 + 口令换短信验证码。
// 防探测与忘记密码同构：恒 200，口令正确且账号确实在冷静期才真正投递；
// 口令错误与登录守卫共享计数（不给爆破开额外通道）。
func (s *Service) requestCloseCancelCode(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Phone    string `json:"phone"`
		Password string `json:"password"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	phone := strings.TrimSpace(in.Phone)
	target := s.findByPhone(phone)
	ok := false
	if target != nil && target.Status == "closing" {
		if good, _ := verifyStored(target.ID, target.Salt, target.PasswordHash, in.Password); good {
			ok = true
		}
	} else {
		// 不存在的号也付一次哈希成本，不泄露注册状态。
		shared.VerifyPassword(in.Password, "", "")
	}
	if !ok {
		// failLogin 自带响应（未锁定 401 / 达阈值 429），不要再补一次写——
		// 锁定场景下二次写会破坏 429 响应体。
		s.failLogin(w, r, phone, clientIPMask(r))
		return
	}
	s.loginCleared(phone)

	now := time.Now()
	id := smsCodeID(phone, closeScene)
	var code string
	apply := func(v *smsCode) error {
		if retry := resetCooldown(v, now, shared.SMSResendCooldown(), shared.SMSDailyLimit()); retry > 0 {
			return nil
		}
		code = newSMSCode()
		applyNewCode(v, phone, code, now, shared.SMSCodeTTL(), closeScene)
		return nil
	}
	s.sweepStaleCodes(now) // v3.69：匿名可达的写入点，顺手触发惰性清扫
	if _, okMut, errMut := s.codes.Mutate(id, apply); errMut != nil || !okMut {
		s.codes.Create(smsCode{ID: id, Scene: closeScene})
		_, _, _ = s.codes.Mutate(id, apply)
	}
	if code != "" {
		smsDispatch(func() {
			ctx, cancel := context.WithTimeout(context.Background(), shared.SMSTimeout()+2*time.Second)
			defer cancel()
			if err := smsSend(ctx, phone, code, closeScene); err != nil {
				log.Printf("[user] sms send failed phone=%s scene=%s: %v", shared.MaskPhone(phone), closeScene, err)
			}
		})
	}
	shared.OK(w, r, map[string]any{"sent": true, "ttl_seconds": int(shared.SMSCodeTTL().Seconds())})
}

// cancelClose 冷静期撤销：手机号 + 口令 + 短信验证码三因子。
// 统一 401 不区分失败原因——不区分「号没在冷静期」与「验证码错」。
func (s *Service) cancelClose(w http.ResponseWriter, r *http.Request) {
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
	id := smsCodeID(phone, closeScene)
	rec, hasCode := s.codes.Get(id)
	if !hasCode || rec.CodeHash == "" || !rec.UsedAt.IsZero() || now.After(rec.ExpiresAt) ||
		rec.Attempts >= shared.SMSMaxAttempts() ||
		subtle.ConstantTimeCompare([]byte(smsCodeHash(id, code)), []byte(rec.CodeHash)) != 1 {
		// 验证码无效同样计一次失败尝试（与登录守卫共享计数，不给枚举通道）。
		s.failLogin(w, r, phone, clientIPMask(r))
		return
	}
	target := s.findByPhone(phone)
	if target == nil || target.Status != "closing" {
		s.failLogin(w, r, phone, clientIPMask(r))
		return
	}
	good, unsealErr := verifyStored(target.ID, target.Salt, target.PasswordHash, in.Password)
	if unsealErr != nil {
		logUnsealFailure(target.ID, unsealErr)
	}
	if !good {
		s.failLogin(w, r, phone, clientIPMask(r))
		return
	}
	s.loginCleared(phone)
	_, _, _ = s.codes.Mutate(id, func(v *smsCode) error {
		v.UsedAt = now
		v.CodeHash = ""
		return nil
	})
	updated, ok, err := s.users.Mutate(target.ID, func(v *shared.User) error {
		if v.Status != "closing" {
			return shared.ErrBadRequest
		}
		v.Status = "active"
		v.ClosingAt = ""
		v.TokenVer++
		return nil
	})
	if err != nil || !ok {
		shared.Fail(w, r, http.StatusInternalServerError, "撤销注销失败，请稍后重试")
		return
	}
	pushTokenVersion(r.Context(), target.ID, updated.TokenVer)
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": target.ID, "action": "account.close_cancel", "target": target.ID,
		"payload": "cooldown reverted",
	}, nil)
	_ = shared.Post(r.Context(), "notify", "/internal/notifications", map[string]any{
		"user_id": target.ID, "title": "注销已撤销",
		"body": "你的账号已恢复正常使用；为保护账号安全，请重新登录。",
	}, nil)
	shared.OK(w, r, map[string]any{"status": "active", "message": "注销已撤销，请重新登录"})
}

// purgeIfExpired 对冷静期已过的账号执行匿名化清理，返回是否执行了清理。
// 惰性触发：挂在登录对 closing 账号的拒绝路径上——「有人来碰这个账号」
// 的时刻正是执行清理最自然的时刻（与 SLA 惰性告警同一设计立场）。
func (s *Service) purgeIfExpired(ctx context.Context, u shared.User) bool {
	if u.Status != "closing" || u.ClosingAt == "" {
		return false
	}
	at, err := time.Parse(time.RFC3339, u.ClosingAt)
	if err != nil || time.Since(at) < time.Duration(CloseCooldownHours())*time.Hour {
		return false
	}
	updated, ok, err := s.users.Mutate(u.ID, func(v *shared.User) error {
		if v.Status != "closing" {
			return shared.ErrBadRequest
		}
		// 匿名化：手机号释放（closed:<id> 保留唯一性且原号可重新注册），
		// 可关联到自然人的资料字段清空；KYC 与交易/审计记录依法保留。
		v.Phone = "closed:" + v.ID
		v.Nickname = "已注销用户"
		v.MFAEnabled, v.MFASecret, v.MFARecovery = false, "", nil
		v.TokenVer++
		v.Status = "closed"
		return nil
	})
	if err != nil || !ok {
		return false
	}
	// v3.66 匿名化同步清场全部通行密钥：凭证 ID、公钥与用户自定义名称都是
	// 可关联材料——closed 账号不应再留任何持证记录（与 MFA 密钥/恢复码清空
	// 同一口径）。此前只清 MFA，WebAuthnCred 表被漏掉，注销后的凭证行带着
	// 用户起的名字（可能是个人信息）无限期留存。
	wiped := 0
	for _, c := range s.waCreds.Find(func(v shared.WebAuthnCred) bool { return v.UserID == updated.ID }) {
		if s.waCreds.Delete(c.ID) {
			wiped++
		}
	}
	pushTokenVersion(ctx, updated.ID, updated.TokenVer)
	_ = shared.Post(ctx, "risk", "/internal/audit", map[string]any{
		"actor": "user-svc", "action": "account.purged", "target": updated.ID,
		"payload": fmt.Sprintf("anonymized after cooldown wiped_passkeys=%d", wiped),
	}, nil)
	log.Printf("[user] account anonymized id=%s (cooldown expired, wiped %d passkey(s))", updated.ID, wiped)
	return true
}
