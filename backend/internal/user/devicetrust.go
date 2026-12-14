package user

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.64 新设备冷却窗：账号被盗后的「数据外流」止损窗口。
//
// v3.44 的 step-up 闸门管住了「token 新鲜度」，但有一个维度漏掉了——设备年龄。
// 盗号的典型链路是：撞库/钓鱼拿到口令 → 在攻击者自己的设备上登录 → token
// 是刚签发的（新鲜）→ 立即导出全量数据、绑定攻击者自己的通行密钥固化访问。
// 每一步都通过了既有闸门：token 有效、口令正确、step-up 票据……因为所有
// 「证明」攻击者都能重放，唯独一件东西伪造不了——**这个设备从来没在这个
// 账号上出现过**。
//
// 冷却窗的立场：陌生设备首次出现后 24 小时内，禁止两类「数据外流」操作——
//   1. 导出副本（一次拿走全量数据的通道）；
//   2. 绑定新的通行密钥（把访问固化到攻击者设备上的动作）。
// 正常用户换手机的影响被压到最小：聊天、下单、消费全不受限（资金另有
// step-up 与预授权退款兜底）；被限的两项要么可以等 24 小时，要么在老设备上
// 完成。盗号者伪造 UA 伪装「老设备」不可行：服务端只见过本人真实 UA，
// 伪造值匹配不了已有记录，只会把自己标成新设备（自伤）。
//
// 豁免口径：已启用两步验证（MFA）的用户导出不受冷却限制——他们的导出已被
// step-up 票据闸门覆盖（动态码是攻击者拿不到的第二因子，强于设备年龄）；
// 绑定通行密钥不豁免（那是「固化访问」，对任何人都该冷却）。
//
// 配置：DEVICE_TRUST_COOLDOWN_HOURS 整数小时，默认 0（本地开发关闭，
// 不打扰演示流程）；生产守卫强制 >= 24。
// ---------------------------------------------------------------------------

// deviceTrust 是「某设备首次在某账号出现」的登记。确定性主键（uid|device
// 派生）保证 Create 幂等——同一设备反复登录不刷新首见时间，冷却窗不被重置。
type deviceTrust struct {
	ID        string    `json:"id"`
	UserID    string    `json:"user_id"`
	Device    string    `json:"device"`
	FirstSeen time.Time `json:"first_seen"`
}

func (d deviceTrust) GetID() string { return d.ID }

// DeviceTrustCooldown 读冷却时长；<=0 表示关闭。
func DeviceTrustCooldown() time.Duration {
	raw := strings.TrimSpace(os.Getenv("DEVICE_TRUST_COOLDOWN_HOURS"))
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 0
	}
	return time.Duration(n) * time.Hour
}

// deviceTrustID 派生确定性主键：uid|device 的 SHA-256 截断。
// 不用明文拼接作主键——device（UA）里有任意字符，可能破坏主键语义。
func deviceTrustID(uid, device string) string {
	sum := sha256.Sum256([]byte(uid + "|" + device))
	return "dvt_" + hex.EncodeToString(sum[:8])
}

// registerDeviceTrust 在签发 token 时登记设备首见时间（幂等：已有记录不动，
// 冷却窗不被重复登录重置——否则盗号者每天登录一次就能永远续期冷却）。
func (s *Service) registerDeviceTrust(uid, device string) {
	if DeviceTrustCooldown() <= 0 || uid == "" {
		return
	}
	id := deviceTrustID(uid, device)
	if _, exists := s.devTrust.Get(id); exists {
		return
	}
	s.devTrust.Create(deviceTrust{
		ID: id, UserID: uid, Device: device, FirstSeen: time.Now(),
	})
}

// deviceCooldownActive 判断该 (uid, device) 是否处于冷却窗内。
// 无记录视为可信（冷却关闭时不登记；登记在签发时先行发生，此处兜底）。
func (s *Service) deviceCooldownActive(uid, device string) bool {
	cooldown := DeviceTrustCooldown()
	if cooldown <= 0 {
		return false
	}
	rec, ok := s.devTrust.Get(deviceTrustID(uid, device))
	if !ok {
		return false
	}
	return time.Since(rec.FirstSeen) < cooldown
}

// wipeDeviceTrust 撤销某账号的全部设备信任（v3.67）：重置口令、应急解冻、
// 退出所有设备这类「账号可能被入侵」的信号事件发生时调用——冷却窗保护的
// 应当是「从最近一次入侵信号起 24 小时」，而不是「从设备首次出现起 24 小时」；
// 否则攻击者的设备只要撑过第一次冷却就永久是「老设备」，第二次入侵时
// 冷却窗形同虚设。撤销后所有设备重新登记首见（含本机——刚完成处置的
// 本机同样回到冷却窗，与 v3.64「冷却只看首见时间」口径一致）。
func (s *Service) wipeDeviceTrust(uid string) int {
	if uid == "" {
		return 0
	}
	wiped := 0
	for _, rec := range s.devTrust.Find(func(v deviceTrust) bool { return v.UserID == uid }) {
		if s.devTrust.Delete(rec.ID) {
			wiped++
		}
	}
	return wiped
}

// requireTrustedDevice 是导出/绑定通行密钥共用的冷却闸门：
// 冷却中返回 false 并已写好 403 响应（带 device_cooldown 标记供前端定制提示）。
func (s *Service) requireTrustedDevice(w http.ResponseWriter, r *http.Request, uid, feature string) bool {
	if !s.deviceCooldownActive(uid, uaHint(r.UserAgent())) {
		return true
	}
	hours := int(DeviceTrustCooldown().Hours())
	shared.WriteJSON(w, http.StatusForbidden, shared.Envelope{
		Code: http.StatusForbidden,
		Message: fmt.Sprintf(
			"该设备首次登录你的账号不足 %d 小时，暂不能%s。这是账号被盗后的止损窗口：攻击者拿到口令后最常见的动作就是立刻导出数据或绑定自己的通行密钥。正常换机请稍候，或在常用设备上操作。",
			hours, feature),
		Data:      map[string]any{"device_cooldown": true},
		RequestID: shared.RequestID(r),
	})
	return false
}
