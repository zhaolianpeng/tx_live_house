package user

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"sort"
	"time"

	"liveplatform/internal/shared"
)

// 异地登录告警（v3.13）
//
// v3.9 的网段告警面向**运营**（「有没有人在批量撞库」），v3.13 面向**用户本人**
// （「我的号是不是在别处被用了」）。两者判据不同、通知对象不同，但共享同一条
// 隐私口径：只记网段，不记完整 IP。
//
// 现状的盲区：v3.7 改密会发站内信，v3.12 两步验证的启用/停用也会发，
// 但「一个新网段登录成功」这件事本身是静默的 —— 而它恰恰是凭证泄露后
// 攻击者留下的第一个可见痕迹（口令泄露 → 异地登录 → 改密/导出/退款）。
//
// 四条设计取舍：
//   - **首次登录只建立基线**：每个新注册账号都收到一条「新网段登录」，
//     等于把真正的信号埋掉，而且新用户无从判断要不要慌。
//   - **同网段不重复通知**：主键由 (uid|net) 派生，同一账号同一网段只有一行，
//     第二次登录只累加次数与最近时间。
//   - **窗口内限流**：凭证泄露 + 代理池会让每个网段都触发一次通知，
//     不设上限等于送攻击者一个「把用户通知刷爆」的开关（用户会开始忽略通知，
//     那时告警等于没发）。
//   - **不记完整 IP**：与 login_attempts.last_ip / guard_alerts.net 同一口径，
//     「登录网段记录」不能变成又一份可定位到人的网络日志。

const (
	defLoginNetAlertLimit  = 5              // 每账号窗口内最多发几条新网段通知
	defLoginNetAlertWindow = 24 * time.Hour // 通知限流窗口
	loginNetRecentLimit    = 20             // 本人自查端点最多返回多少条
)

// loginNet 是「某个账号从某个网段登录过」的一条记录。
// 主键由 (uid, net) 派生：同一账号同一网段只有一行，天然去重，
// 也省掉一层「先查再写」的竞态（Create 的语义就是幂等创建）。
type loginNet struct {
	ID          string    `json:"id"`
	UserID      string    `json:"user_id"`
	Net         string    `json:"net"`
	FirstSeenAt time.Time `json:"first_seen_at"`
	LastSeenAt  time.Time `json:"last_seen_at"`
	LoginCount  int       `json:"login_count"`
	Alerted     bool      `json:"alerted"`
	AlertedAt   time.Time `json:"alerted_at,omitempty"`
}

func (n loginNet) GetID() string { return n.ID }

func loginNetID(uid, net string) string {
	sum := sha256.Sum256([]byte("login-net|" + uid + "|" + net))
	return "ln_" + hex.EncodeToString(sum[:])[:16]
}

// 限流参数刻意夹紧而不是允许 0 = 关闭：误配 0 让告警静默消失，
// 比多发几条通知危险得多（要关应该显式配，见 README 的开关说明）。
func loginNetAlertLimit() int {
	return envIntRange("LOGIN_NET_ALERT_MAX_PER_DAY", defLoginNetAlertLimit, 1, 50)
}

func loginNetAlertWindow() time.Duration {
	return envSeconds("LOGIN_NET_ALERT_WINDOW", defLoginNetAlertWindow, time.Hour, 7*24*time.Hour)
}

func (s *Service) netsOf(uid string) []loginNet {
	if uid == "" {
		return nil
	}
	return s.loginNets.Find(func(v loginNet) bool { return v.UserID == uid })
}

// recordLoginNet 在**登录成功之后**调用：登记本次网段，是新网段就通知本人。
//
// 只认成功登录：失败尝试已经被 v3.4/v3.9 覆盖（按账号计数、按网段告警运营），
// 在这里再记一次只会把噪声混进「本人可见的登录历史」。
func (s *Service) recordLoginNet(ctx context.Context, uid, net string) {
	if uid == "" || net == "" || net == "unknown" {
		// 网段无从判断时（非法 X-Forwarded-For、Unix socket 等）不记录也不通知，
		// 与 v3.9 的 unknown 不聚合同源：没有可信来源的信号不拿来打扰用户。
		return
	}
	now := nowForGuard()
	rec := loginNet{
		ID: loginNetID(uid, net), UserID: uid, Net: net,
		FirstSeenAt: now, LastSeenAt: now, LoginCount: 1,
	}
	got, created := s.loginNets.Create(rec)
	if !created {
		// 已知网段：只更新最近登录时间与次数。重复通知是骚扰 ——
		// 用户每天从公司网段登录，每天都收到一条「新网段登录」就会开始忽略它。
		_, _, _ = s.loginNets.Mutate(got.ID, func(v *loginNet) error {
			v.LastSeenAt, v.LoginCount = now, v.LoginCount+1
			return nil
		})
		return
	}
	// 该账号的第一条记录 = 基线：静默登记，不通知（见文件头说明）。
	if len(s.netsOf(uid)) <= 1 {
		return
	}
	s.alertNewNet(ctx, uid, got)
}

// netAlertsInWindow 统计窗口内已经通知过的新网段数（限流判据）。
func (s *Service) netAlertsInWindow(uid string, now time.Time, win time.Duration) int {
	n := 0
	for _, rec := range s.netsOf(uid) {
		if rec.Alerted && !rec.AlertedAt.IsZero() && now.Sub(rec.AlertedAt) < win {
			n++
		}
	}
	return n
}

// alertNewNet 给本人发一条「新网段登录」提醒，并写审计链。
//
// 审计与通知的载荷都只含网段与数量：这条记录的读者既包括审计系统，
// 也包括用户本人的通知中心，两边都不该出现完整 IP 或明文手机号。
func (s *Service) alertNewNet(ctx context.Context, uid string, rec loginNet) {
	limit, win := loginNetAlertLimit(), loginNetAlertWindow()
	now := nowForGuard()
	if s.netAlertsInWindow(uid, now, win) >= limit {
		log.Printf("[user] login net alert suppressed for %s (window %s, limit %d)", uid, win, limit)
		return
	}
	// Alerted 的置位放在 Mutate 内：两个并发请求同时命中同一个新网段时，
	// 只有第一个能把它标记为已通知（第二个看到 Alerted 已为真就跳过）。
	updated, ok, err := s.loginNets.Mutate(rec.ID, func(v *loginNet) error {
		if v.Alerted {
			return nil
		}
		v.Alerted, v.AlertedAt = true, now
		return nil
	})
	if err != nil || !ok || !updated.Alerted {
		return
	}
	_ = shared.Post(ctx, "risk", "/internal/audit", map[string]any{
		"actor": uid, "action": "auth.login.new_net", "target": rec.ID,
		"payload": fmt.Sprintf("net=%s known=%d", rec.Net, len(s.netsOf(uid))),
	}, nil)
	_ = shared.Post(ctx, "notify", "/internal/notifications", map[string]any{
		"user_id": uid, "title": "新网段登录提醒",
		"body": fmt.Sprintf("你的账号刚刚在一个新的网络网段登录（%s，%s）。如非本人操作，请立即修改密码并退出所有设备；已开启两步验证的用户，也请确认验证器 App 未被他人看到。",
			rec.Net, now.Format("2006-01-02 15:04")),
	}, nil)
}

// loginNetsMine 让用户自查「我的账号从哪些网段登录过」。
//
// 这是「在线设备列表」之前最小可用的一块：看不到设备，至少看得到来源网段，
// 出现一个自己没去过的网段就是明确的行动信号（改密 + 退出所有设备）。
// 响应里只有网段与时间，没有完整 IP —— 与写入侧同一口径。
func (s *Service) loginNetsMine(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "未登录")
		return
	}
	all := s.netsOf(uid)
	// v3.53 保存期限治理：读取前先清掉超过保存期的网段记录（惰性清理）。
	s.pruneLoginNets(uid)
	all = s.netsOf(uid)
	sort.Slice(all, func(i, j int) bool { return all[i].LastSeenAt.After(all[j].LastSeenAt) })
	if len(all) > loginNetRecentLimit {
		all = all[:loginNetRecentLimit]
	}
	nets := make([]map[string]any, 0, len(all))
	for _, n := range all {
		nets = append(nets, map[string]any{
			"net":           n.Net,
			"first_seen_at": n.FirstSeenAt.Format(time.RFC3339),
			"last_seen_at":  n.LastSeenAt.Format(time.RFC3339),
			"login_count":   n.LoginCount,
			"alerted":       n.Alerted,
		})
	}
	out := loginNetPolicy()
	// v3.53 口径自描述：保留期与展示说明出自同一配置源。
	out["retention_days"] = loginNetRetentionDays()
	out["nets"] = nets
	shared.OK(w, r, out)
}

// loginNetPolicy 供响应与冒烟共用：把口径显式暴露出来，
// 否则「为什么不通知了」只能靠读代码回答。
func loginNetPolicy() map[string]any {
	return map[string]any{
		"alert_limit":  loginNetAlertLimit(),
		"alert_window": loginNetAlertWindow().String(),
	}
}
