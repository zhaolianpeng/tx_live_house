package user

import (
	"context"
	"crypto/subtle"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.60 账号应急冻结（自我熔断）与三因子解冻。
//
// 场景缺口：用户收到「新网段登录」或「移除设备」类通知，判断账号可能被盗。
// 此时的既有工具全部需要一个前提——登录态还在自己手里（改密、退出所有设备
// 都要 token）；v3.52 的提前解锁针对「锁太严」，而「太松」（被盗但还没触发
// 锁定）时没有任何快速止血手段。最坏情况是盗号者先把你踢下线、顺手改密——
// 你唯一能做的只剩走忘记密码重置（代价：强制换密 + 等验证码）。
//
// 应急冻结的立场：**熔断要快（口令即可），恢复要稳（三因子）**。
//   - freeze：手机号 + 口令，一步完成。冻结是保护性、可逆的操作——错冻结的
//     代价是服务暂时中断（可恢复），不冻结的代价是资金与数据损失（难挽回）；
//     且能提交正确口令本身就意味着账号已被接管，冻结只是把损失截断。
//   - unfreeze：手机号 + 口令 + 短信验证码三因子（与 v3.52/3.43/3.50/3.8
//     同构的第五次复用）。恢复通道不能比进攻通道更容易——否则冻结形同虚设。
//
// 冻结生效的三层：
//   1. TokenVer++ + 推送网关 + 全部会话吊销（复用 v3.10 三件套，即时踢线）；
//   2. 网关按 status=frozen 拦截全部 token 请求（403，回源字段 v3.10 就带着，
//      此前被丢弃——本版把它用起来）；
//   3. 登录三路径（口令 / passkey）403 带应急冻结标记，引导到解冻面板。
//
// 防滥用：freeze 24 小时窗口限 3 次（盗号者用它骚扰本人「冻住不让你用」
// 的收益被限制；本人解冻不受次数限制，但受验证码既有冷却/限次约束）。
// 防探测口径：手机号不存在 / 口令错误统一 401「手机号或口令不正确」，
// 且不存在时同样支付一次哈希成本；状态不允许冻结（封禁/注销流程中）
// 在口令正确后才 409 说明——对不知道口令的人没有信息增量。
//
// 审计与知情：freeze/unfreeze 都写审计链（auth.emergency.freeze / unfreeze，
// v3.51 时间线本人可见）+ 站内信告知本人——「有人冻结了我的账号」必须被看见。
// ---------------------------------------------------------------------------

const emergencyUnfreezeScene = "emergency_unfreeze"

// emergencyFreezeLimit / emergencyFreezeWindow 防滥用窗口：24h 最多 3 次。
const (
	emergencyFreezeLimit  = 3
	emergencyFreezeWindow = 24 * time.Hour
)

// freezeTooFrequent 判断该手机号在窗口内的冻结次数是否已达上限。
func (s *Service) freezeTooFrequent(phone string, now time.Time) bool {
	s.freezeMu.Lock()
	defer s.freezeMu.Unlock()
	times := s.freezeLog[phone][:0]
	n := 0
	for _, t := range s.freezeLog[phone] {
		if now.Sub(t) < emergencyFreezeWindow {
			times = append(times, t)
			n++
		}
	}
	// v3.68：窗口内的记录全部过期即回收 key——此前 key 永不删除，冻结过
	// 的每个手机号永久占一行（量小但同样是只增不减的登记表）。
	if len(times) == 0 {
		delete(s.freezeLog, phone)
	} else {
		s.freezeLog[phone] = times
	}
	return n >= emergencyFreezeLimit
}

func (s *Service) recordFreeze(phone string, now time.Time) {
	s.freezeMu.Lock()
	s.freezeLog[phone] = append(s.freezeLog[phone], now)
	s.freezeMu.Unlock()
}

// pushStatusToGateway 把账号状态推给网关缓存（frozen/unfreeze 即时生效，
// 不等 5 秒 TTL）。复用 token-version 推送端点的可选 status 字段。
func pushStatusToGateway(ctx context.Context, uid string, ver int64, status string) {
	if err := shared.Post(ctx, "gateway", "/internal/auth/token-version", map[string]any{
		"user_id": uid, "ver": ver, "status": status,
	}, nil); err != nil {
		log.Printf("[user] token status push failed for %s (ver=%d status=%s): %v", uid, ver, status, err)
	}
}

// verifyPhonePassword 是 freeze/unfreeze 共用的双因子第一步：
// 返回（用户，是否通过）。手机号不存在时支付一次等时哈希成本（防探测），
// 口令错误与不存在统一 401 文案。
func (s *Service) verifyPhonePassword(phone, password string) (*shared.User, bool) {
	target := s.findByPhone(phone)
	if target != nil {
		if good, unsealErr := verifyStored(target.ID, target.Salt, target.PasswordHash, password); unsealErr != nil {
			logUnsealFailure(target.ID, unsealErr)
		} else if good {
			return target, true
		}
	} else {
		shared.VerifyPassword(password, "", "")
	}
	return nil, false
}

// emergencyFreeze 一键熔断：手机号 + 口令，立即冻结账号并作废全部登录态。
func (s *Service) emergencyFreeze(w http.ResponseWriter, r *http.Request) {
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
	target, ok := s.verifyPhonePassword(phone, in.Password)
	if !ok {
		shared.Fail(w, r, http.StatusUnauthorized, "手机号或口令不正确")
		return
	}
	switch target.Status {
	case "frozen":
		// 已在冻结中：幂等成功——重复点击无害，不为「已经冻住了」制造错误码。
		shared.OK(w, r, map[string]any{"frozen": true, "already": true})
		return
	case "banned":
		shared.Fail(w, r, http.StatusConflict, "账号已被封禁，无需应急冻结；如有申诉请联系平台")
		return
	case "closing", "closed":
		shared.Fail(w, r, http.StatusConflict, "账号处于注销流程中，应急冻结不适用")
		return
	}
	if s.freezeTooFrequent(phone, now) {
		shared.Fail(w, r, http.StatusTooManyRequests, "冻结操作过于频繁，请稍后再试（24 小时内最多 3 次）")
		return
	}

	updated, _, err := s.users.Mutate(target.ID, func(v *shared.User) error {
		v.Status = "frozen"
		v.TokenVer++ // 冻结即吊销：全部旧 token 立即作废（双保险：网关另有 status 拦截）
		return nil
	})
	if err != nil {
		shared.Fail(w, r, http.StatusInternalServerError, "冻结失败，请稍后重试")
		return
	}
	pushStatusToGateway(r.Context(), updated.ID, updated.TokenVer, "frozen")
	s.revokeAllSessions(r.Context(), updated.ID, "emergency_freeze")
	s.recordFreeze(phone, now)
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": updated.ID, "action": "auth.emergency.freeze", "target": updated.ID,
		"payload": "owner-triggered emergency freeze",
	}, nil)
	_ = shared.Post(r.Context(), "notify", "/internal/notifications", map[string]any{
		"user_id": updated.ID,
		"title":   "账号已应急冻结",
		"body":    "你（或掌握口令的人）触发了应急冻结：全部登录态已作废，消费与接单已被拦截。确认为误操作时，可在登录页凭手机号、口令与短信验证码解冻。若这不是你的操作，请尽快通过忘记密码重置口令。",
	}, nil)
	log.Printf("[user] emergency freeze uid=%s", shared.MaskPhone(phone))
	shared.OK(w, r, map[string]any{
		"frozen":  true,
		"message": "账号已应急冻结：全部登录态立即失效；解冻请返回登录页，凭手机号、口令与短信验证码完成三因子验证",
	})
}

// requestEmergencyUnfreeze 解冻第一步：手机号 + 口令申领验证码。
// 未冻结时诚实告知且不投递（发给「没被冻结的自己」的解冻码只会变成
// 一条可以拿去误用的短信——与 v3.52 未锁定不投递同一立场）。
func (s *Service) requestEmergencyUnfreeze(w http.ResponseWriter, r *http.Request) {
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
	target, ok := s.verifyPhonePassword(phone, in.Password)
	if !ok {
		shared.Fail(w, r, http.StatusUnauthorized, "手机号或口令不正确")
		return
	}
	if target.Status != "frozen" {
		shared.OK(w, r, map[string]any{"sent": false, "frozen": false,
			"message": "账号当前未处于应急冻结状态，无需解冻"})
		return
	}

	ttl := shared.SMSCodeTTL()
	cooldown := shared.SMSResendCooldown()
	daily := shared.SMSDailyLimit()
	var retryAfter time.Duration
	id := smsCodeID(phone, emergencyUnfreezeScene)
	apply := func(v *smsCode) error {
		retryAfter = resetCooldown(v, now, cooldown, daily)
		if retryAfter > 0 {
			return nil
		}
		code := newSMSCode()
		applyNewCode(v, phone, code, now, ttl, emergencyUnfreezeScene)
		dispatchEmergencyCode(s, phone, code)
		return nil
	}
	s.sweepStaleCodes(now) // v3.69：匿名可达的写入点，顺手触发惰性清扫
	if _, ok, err := s.codes.Mutate(id, apply); err != nil {
		shared.Fail(w, r, http.StatusInternalServerError, "验证码发送失败，请稍后重试")
		return
	} else if !ok {
		s.codes.Create(smsCode{ID: id, Scene: emergencyUnfreezeScene})
		if _, ok2, err2 := s.codes.Mutate(id, apply); err2 != nil || !ok2 {
			retryAfter = cooldown
		}
	}
	out := map[string]any{"sent": true, "frozen": true, "ttl_seconds": int(ttl.Seconds())}
	if retryAfter > 0 {
		out["retry_after"] = int(retryAfter.Seconds()) + 1
	}
	shared.OK(w, r, out)
}

// dispatchEmergencyCode 异步投递解冻验证码（与既有 scene 同一发送骨架）。
func dispatchEmergencyCode(s *Service, phone, code string) {
	smsDispatch(func() {
		ctx, cancel := context.WithTimeout(context.Background(), shared.SMSTimeout()+2*time.Second)
		defer cancel()
		if err := smsSend(ctx, phone, code, emergencyUnfreezeScene); err != nil {
			log.Printf("[user] sms send failed phone=%s scene=%s: %v",
				shared.MaskPhone(phone), emergencyUnfreezeScene, err)
		}
	})
}

// confirmEmergencyUnfreeze 解冻第二步：手机号 + 口令 + 验证码三因子。
func (s *Service) confirmEmergencyUnfreeze(w http.ResponseWriter, r *http.Request) {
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
	id := smsCodeID(phone, emergencyUnfreezeScene)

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

	// 标记验证码已用（一次性）。
	_, _, _ = s.codes.Mutate(id, func(v *smsCode) error {
		v.UsedAt = now
		v.CodeHash = ""
		return nil
	})

	if target.Status != "frozen" {
		// 冻结已解除（或状态另变）：幂等成功，不重复审计。
		shared.OK(w, r, map[string]any{"unfrozen": false, "frozen": false,
			"message": "账号当前未处于应急冻结状态"})
		return
	}

	updated, _, err := s.users.Mutate(target.ID, func(v *shared.User) error {
		v.Status = "active"
		v.TokenVer++ // 冻结期间可能签发的任何凭证一并作废（纵深）
		return nil
	})
	if err != nil {
		shared.Fail(w, r, http.StatusInternalServerError, "解冻失败，请稍后重试")
		return
	}
	pushStatusToGateway(r.Context(), updated.ID, updated.TokenVer, "active")
	s.revokeAllSessions(r.Context(), updated.ID, "emergency_unfreeze")
	// v3.67：应急冻结正是「账号疑似被接管」的信号事件——解冻时撤销全部设备
	// 信任，所有设备下次登录重新冷却（v3.64 诚实边界声明「残余风险由应急冻结
	// 兜底」，兜底本身必须撤销攻击者已挣到的设备信任才成立）。
	dtWiped := s.wipeDeviceTrust(updated.ID)
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": updated.ID, "action": "auth.emergency.unfreeze", "target": updated.ID,
		"payload": fmt.Sprintf("three-factor sms emergency unfreeze wiped_devices=%d", dtWiped),
	}, nil)
	_ = shared.Post(r.Context(), "notify", "/internal/notifications", map[string]any{
		"user_id": updated.ID,
		"title":   "账号已解除应急冻结",
		"body":    "账号已通过三因子验证解除应急冻结，全部旧登录态保持作废，请重新登录。若这次冻结不是你的操作，说明确实有人尝试过接管账号——请立即修改密码。",
	}, nil)
	log.Printf("[user] emergency unfreeze uid=%s", shared.MaskPhone(phone))
	shared.OK(w, r, map[string]any{"unfrozen": true, "message": "应急冻结已解除，请重新登录"})
}

// userStatusInternal 是网关之外的第二类状态读口：供下游服务在**不经网关**
// 的内部链路（如即时匹配的自动接麦）上做 frozen 兜底检查。只暴露状态，
// 不暴露任何身份字段——与 token-version 同一最小暴露面立场。
func (s *Service) userStatusInternal(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "仅内部服务可调用")
		return
	}
	u, ok := s.users.Get(r.PathValue("id"))
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "用户不存在")
		return
	}
	shared.OK(w, r, map[string]any{"user_id": u.ID, "status": u.Status})
}
