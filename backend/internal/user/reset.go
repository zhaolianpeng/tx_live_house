package user

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"strings"
	"time"

	"liveplatform/internal/shared"
)

// v3.8 忘记密码重置：短信验证码通道。
//
// 它同时解决限制清单里的两个缺口：
//   ① 忘记密码没有重置流程（此前只有「知道旧口令」的主动改密）；
//   ② 被恶意锁定（有人故意用错口令把别人的号锁住）的合法用户没有恢复通道。
//
// 设计边界（刻意为之）：
//   - 申领接口**恒返回 200**，账号不存在也走同一条路径（同样建记录、同样跑
//     冷却与日限额计算），否则「这个号能不能收到验证码」就是账号存在性探针；
//     短信投递走异步，响应耗时也不因账号是否存在而不同。
//   - 验证码只存 HMAC 校验值，不存明文；单条码 5 次校验机会，达上限即作废
//     （6 位码只有 10^6 种，没有次数限制的 5 分钟窗口就够枚举）。
//   - 重置成功即清零登录守卫（v3.4）——这是「被恶意锁定」的正规恢复通道。
//   - 新口令同样过 v3.6 五类弱口令检查；校验失败不消耗验证码（可重试）。
//   - 重置写审计 + 给本人发站内信（账户被接管时用户能第一时间发现）。

const resetScene = "reset_password"

// smsCode 是一条验证码记录：以 (手机号, 场景) 派生主键，同一号同一场景只保留最新一条。
type smsCode struct {
	ID        string    `json:"id"`
	PhoneMask string    `json:"phone_mask"`
	Scene     string    `json:"scene"`
	CodeHash  string    `json:"code_hash,omitempty"` // HMAC 校验值；空 = 无有效码
	Attempts  int       `json:"attempts"`
	SentAt    time.Time `json:"sent_at"`
	ExpiresAt time.Time `json:"expires_at"`
	UsedAt    time.Time `json:"used_at,omitempty"`
	DayStart  time.Time `json:"day_start"`
	DayCount  int       `json:"day_count"`
}

func (c smsCode) GetID() string { return c.ID }

// 可在测试中替换：投递函数与派发方式。
// 生产走异步派发（响应耗时与账号是否存在无关）；测试改成同步执行便于断言。
var (
	smsSend     = shared.SendSMS
	smsDispatch = func(f func()) { go f() }
	nowForReset = time.Now
)

func smsCodeID(phone, scene string) string {
	sum := sha256.Sum256([]byte("sms-code|" + scene + "|" + phone))
	return "vc_" + hex.EncodeToString(sum[:8])
}

// smsCodeHash 绑定 SMS_SECRET：拖库者没有密钥就无法离线比对验证码。
func smsCodeHash(id, code string) string {
	secret := shared.SMSSecret()
	if secret == "" {
		secret = shared.JWTSecret() // 未单独配置时回退，密钥轮换即旧码全部失效
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(id + "|" + code))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

func newSMSCode() string {
	max := big.NewInt(1000000)
	n, err := rand.Int(rand.Reader, max)
	if err != nil {
		return fmt.Sprintf("%06d", time.Now().UnixNano()%1000000)
	}
	return fmt.Sprintf("%06d", n.Int64())
}

// ---------------------------------------------------------------------------
// 验证码的公共流程。五个场景（重置口令 / 注销撤销 / 应急解冻 / 锁定解锁 /
// MFA 恢复）此前各自复制了一份「申领、投递、校验、失败计数」，规则一旦调整
// 就要改五处——下面把这些流程收成唯一实现，各场景只保留自己的前置条件与
// 响应字段。
// ---------------------------------------------------------------------------

// decodePhoneRequest 解析只含 phone 的请求体；格式不符时已写好 400。
func decodePhoneRequest(w http.ResponseWriter, r *http.Request) (string, bool) {
	var in struct {
		Phone string `json:"phone"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return "", false
	}
	return phoneOrNull(w, r, in.Phone)
}

// decodePhonePasswordRequest 解析含 phone 与 password 的请求体；格式不符时
// 已写好 400。
func decodePhonePasswordRequest(w http.ResponseWriter, r *http.Request) (phone, password string, ok bool) {
	var in struct {
		Phone    string `json:"phone"`
		Password string `json:"password"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return "", "", false
	}
	phone, ok = phoneOrNull(w, r, in.Phone)
	return phone, in.Password, ok
}

func phoneOrNull(w http.ResponseWriter, r *http.Request, raw string) (string, bool) {
	phone := strings.TrimSpace(raw)
	if len(phone) < 11 {
		shared.Fail(w, r, http.StatusBadRequest, "手机号格式不符合要求")
		return "", false
	}
	return phone, true
}

// smsConfirmInput 是「手机号 + 验证码（可选口令）」确认请求的公共部分。
type smsConfirmInput struct {
	Phone    string
	Code     string
	Password string
}

// decodeSMSConfirmRequest 解析验证码确认请求。手机号或验证码格式不符时按
// 「验证码无效」处理并返回 false——格式错误同样不透露账号信息。
func decodeSMSConfirmRequest(w http.ResponseWriter, r *http.Request) (smsConfirmInput, bool) {
	var in struct {
		Phone    string `json:"phone"`
		Code     string `json:"code"`
		Password string `json:"password"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return smsConfirmInput{}, false
	}
	out := smsConfirmInput{
		Phone:    strings.TrimSpace(in.Phone),
		Code:     strings.TrimSpace(in.Code),
		Password: in.Password,
	}
	if len(out.Phone) < 11 || len(out.Code) != 6 {
		rejectSMSCode(w, r)
		return smsConfirmInput{}, false
	}
	return out, true
}

// rejectSMSCode 是验证码未通过时的统一响应：不区分「没发过 / 已过期 / 已用 /
// 错误 / 次数用尽」，也不区分账号状态。
func rejectSMSCode(w http.ResponseWriter, r *http.Request) {
	shared.Fail(w, r, http.StatusUnauthorized, "验证码无效或已过期，请重新获取")
}

// issueSMSCode 按场景申领一条验证码：重发冷却、日限额、只存 HMAC 校验值都在
// 这里统一处理。返回本次生成的明文码；处于冷却时 code 为空、retryAfter > 0。
// 调用方决定是否真正投递（未注册的号码只建记录、不发短信）。
func (s *Service) issueSMSCode(phone, scene string, now time.Time) (code string, retryAfter time.Duration, err error) {
	id := smsCodeID(phone, scene)
	cooldown := shared.SMSResendCooldown()
	// Mutate → Create → Mutate：与登录守卫同构，并发首申不会丢计数。
	// 新建的空记录 DayStart 为零值，resetCooldown 判为「新窗口」直接放行，
	// 因此两条路径走的是同一段应用逻辑。
	apply := func(v *smsCode) error {
		retryAfter = resetCooldown(v, now, cooldown, shared.SMSDailyLimit())
		if retryAfter > 0 {
			return nil
		}
		code = newSMSCode()
		applyNewCode(v, phone, code, now, shared.SMSCodeTTL(), scene)
		return nil
	}
	s.sweepStaleCodes(now) // 匿名可达的写入点，顺手触发惰性清扫（v3.69）
	_, ok, err := s.codes.Mutate(id, apply)
	if err != nil {
		return "", 0, err
	}
	if !ok {
		// Create 是幂等创建（按主键不存在则插入、存在则原样返回），无 error 返回。
		s.codes.Create(smsCode{ID: id, Scene: scene})
		if _, ok2, err2 := s.codes.Mutate(id, apply); err2 != nil || !ok2 {
			retryAfter = cooldown
		}
	}
	return code, retryAfter, nil
}

// dispatchSMSCode 异步投递验证码（响应耗时与投递结果无关；失败只记日志）。
func dispatchSMSCode(phone, code, scene string) {
	smsDispatch(func() {
		ctx, cancel := context.WithTimeout(context.Background(), shared.SMSTimeout()+2*time.Second)
		defer cancel()
		if err := smsSend(ctx, phone, code, scene); err != nil {
			log.Printf("[user] sms send failed phone=%s scene=%s: %v",
				shared.MaskPhone(phone), scene, err)
		}
	})
}

// smsIssueResponse 是申领接口的响应体：恒 sent=true（存在性不可探测），
// 冷却中附带 retry_after。extra 是各场景自己的附加字段。
func smsIssueResponse(retryAfter time.Duration, extra map[string]any) map[string]any {
	out := map[string]any{"sent": true, "ttl_seconds": int(shared.SMSCodeTTL().Seconds())}
	for k, v := range extra {
		out[k] = v
	}
	if retryAfter > 0 {
		out["retry_after"] = int(retryAfter.Seconds()) + 1
	}
	return out
}

// smsCodeValid 取出某场景当前的验证码记录并校验。无效的统一表现为什么都
// 查不到——调用方只需处理「有效」与「无效」两种结果。
func (s *Service) smsCodeValid(phone, scene, code string, now time.Time) bool {
	id := smsCodeID(phone, scene)
	rec, ok := s.codes.Get(id)
	if !ok || rec.CodeHash == "" || !rec.UsedAt.IsZero() || now.After(rec.ExpiresAt) ||
		rec.Attempts >= shared.SMSMaxAttempts() {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(smsCodeHash(id, code)), []byte(rec.CodeHash)) == 1
}

// failSMSCode 记一次验证码校验失败：达上限即作废本条码，挡住 6 位码枚举。
func (s *Service) failSMSCode(phone, scene string, now time.Time) {
	id := smsCodeID(phone, scene)
	_, _, _ = s.codes.Mutate(id, func(v *smsCode) error {
		v.Attempts++
		if v.Attempts >= shared.SMSMaxAttempts() {
			v.CodeHash = ""
			v.ExpiresAt = now
		}
		return nil
	})
}

// consumeSMSCode 把一条已校验通过的验证码标记为已用（一次性）。
func (s *Service) consumeSMSCode(phone, scene string, now time.Time) {
	id := smsCodeID(phone, scene)
	_, _, _ = s.codes.Mutate(id, func(v *smsCode) error {
		v.UsedAt = now
		v.CodeHash = ""
		return nil
	})
}

// requestPasswordReset 申领验证码。恒 200（账号存在性不可探测）。
func (s *Service) requestPasswordReset(w http.ResponseWriter, r *http.Request) {
	phone, ok := decodePhoneRequest(w, r)
	if !ok {
		return
	}
	code, retryAfter, err := s.issueSMSCode(phone, resetScene, nowForReset())
	if err != nil {
		shared.Fail(w, r, http.StatusInternalServerError, "验证码发送失败，请稍后重试")
		return
	}

	// 只有账号存在才真正投递（不向未注册号码发短信），但响应与记录对所有号码一致。
	if retryAfter <= 0 && s.findByPhone(phone) != nil {
		dispatchSMSCode(phone, code, resetScene)
	}
	shared.OK(w, r, smsIssueResponse(retryAfter, nil))
}

// resetCooldown 计算还需等待多久才能重发；0 表示可以发。
func resetCooldown(v *smsCode, now time.Time, cooldown time.Duration, daily int) time.Duration {
	if v.DayStart.IsZero() || now.Sub(v.DayStart) >= 24*time.Hour {
		return 0 // 新窗口，计数重置（在 applyNewCode 里做）
	}
	if v.DayCount >= daily {
		return v.DayStart.Add(24 * time.Hour).Sub(now)
	}
	if !v.SentAt.IsZero() && now.Sub(v.SentAt) < cooldown {
		return cooldown - now.Sub(v.SentAt)
	}
	return 0
}

func applyNewCode(v *smsCode, phone, code string, now time.Time, ttl time.Duration, scene string) {
	if v.DayStart.IsZero() || now.Sub(v.DayStart) >= 24*time.Hour {
		v.DayStart, v.DayCount = now, 0
	}
	v.DayCount++
	v.PhoneMask = shared.MaskPhone(phone)
	v.Scene = scene
	v.CodeHash = smsCodeHash(v.ID, code)
	v.Attempts = 0
	v.SentAt = now
	v.ExpiresAt = now.Add(ttl)
	v.UsedAt = time.Time{}
}

// confirmPasswordReset 校验验证码并重置口令。
func (s *Service) confirmPasswordReset(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Phone       string `json:"phone"`
		Code        string `json:"code"`
		NewPassword string `json:"new_password"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	phone := strings.TrimSpace(in.Phone)
	code := strings.TrimSpace(in.Code)
	if len(phone) < 11 || len(code) != 6 {
		// 与「验证码错误」同文案：格式错误也不透露账号信息。
		rejectSMSCode(w, r)
		return
	}
	now := nowForReset()
	if !s.smsCodeValid(phone, resetScene, code, now) {
		s.failSMSCode(phone, resetScene, now)
		rejectSMSCode(w, r)
		return
	}

	// 验证码正确但账号不存在：同样返回 401（不暴露「这个号有没有注册」）。
	target := s.findByPhone(phone)
	if target == nil {
		rejectSMSCode(w, r)
		return
	}

	// 弱口令检查：失败不消耗验证码，用户可以换个强口令重试。
	if shared.PasswordWeakCheckEnabled() {
		if reason := shared.CheckPasswordStrength(in.NewPassword, phone); reason != "" {
			shared.Fail(w, r, http.StatusBadRequest, "口令强度不足："+reason)
			return
		}
	} else if len(in.NewPassword) < 8 {
		shared.Fail(w, r, http.StatusBadRequest, "新口令至少 8 位")
		return
	}

	next := shared.HashPassword(in.NewPassword)
	stored, err := sealHash(target.ID, next)
	if err != nil {
		log.Printf("[user] password sealing failed for %s: %v", target.ID, err)
		shared.Fail(w, r, http.StatusInternalServerError, "密码重置失败，请稍后重试")
		return
	}
	updated, mutOK, err := s.users.Mutate(target.ID, func(v *shared.User) error {
		v.PasswordHash, v.Salt = stored, ""
		// v3.10：重置等于「本人口令可能已泄露」的处置动作，旧 token 必须一起失效，
		// 否则改完口令、攻击者手里的 token 还能用满 24 小时。
		v.TokenVer++
		return nil
	})
	if err != nil || !mutOK {
		log.Printf("[user] password reset failed for %s: ok=%v err=%v", target.ID, mutOK, err)
		shared.Fail(w, r, http.StatusInternalServerError, "密码重置失败，请稍后重试")
		return
	}
	pushTokenVersion(r.Context(), updated.ID, updated.TokenVer)
	// v3.14：重置口令同样吊销全部会话（用户此刻最可能正在处置被盗号）。
	s.revokeAllSessions(r.Context(), updated.ID, "password_reset")
	// 标记验证码已用（一次性）。
	s.consumeSMSCode(phone, resetScene, now)
	// 重置成功即清零登录守卫：这是「被恶意锁定的合法用户」的正规恢复通道。
	s.loginCleared(phone)

	// v3.65：重置通道无法区分本人与攻击者（都只凭短信验证码 + 口令是新设的），
	// 安全默认是**清除全部通行密钥**——「换锁时全部锁芯一起换」。场景：
	// 攻击者曾借照抄 UA（v3.64 诚实边界承认的残余风险）绑定过自己的 passkey，
	// 口令重置后 passkey 本体不受 TokenVer 影响，不清场等于给攻击者留了一把
	// 免验证的万能钥匙。MFA 保留：动态码绑定在本人手机上，重置通道本身要求
	// 本人手机收码——MFA 在场反而是本人的护城河。
	wiped := 0
	for _, c := range s.waCreds.Find(func(v shared.WebAuthnCred) bool { return v.UserID == target.ID }) {
		if s.waCreds.Delete(c.ID) {
			wiped++
		}
	}
	if wiped > 0 {
		log.Printf("[user] password reset wiped %d passkey(s) for %s", wiped, target.ID)
	}
	// v3.67：重置是明确的入侵响应信号——撤销全部设备信任，让每一台设备
	// （含本人的）在下一次登录时重新登记首见、重新进入冷却窗。否则攻击者的
	// 设备只要撑过第一次冷却就是永久的「老设备」，第二次入侵导出无阻碍。
	dtWiped := s.wipeDeviceTrust(target.ID)

	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": target.ID, "action": "auth.password.reset", "target": target.ID,
		"payload": fmt.Sprintf("sms-code wiped_passkeys=%d wiped_devices=%d", wiped, dtWiped),
	}, nil)
	if err := shared.Post(r.Context(), "notify", "/internal/notifications", map[string]any{
		"user_id": target.ID, "title": "密码已重置",
		"body": "您的登录密码已通过短信验证码重置，所有失败锁定已解除" +
			map[bool]string{true: fmt.Sprintf("；同时已移除全部 %d 把通行密钥（passkey），重新登录后可在账户中心重新绑定", wiped),
				false: ""}[wiped > 0] +
			"；若非本人操作，请立即联系平台。",
	}, nil); err != nil {
		log.Printf("[user] password-reset notification failed: %v", err)
	}
	shared.OK(w, r, map[string]any{
		"reset":  true,
		"scheme": shared.PasswordSchemeOf(next),
		"sealed": shared.SecretBoxEnabled(),
		"token":  s.issueToken(updated, r),
	})
}

func (s *Service) findByPhone(phone string) *shared.User {
	for _, u := range s.users.List() {
		if u.Phone == phone {
			found := u
			return &found
		}
	}
	return nil
}
