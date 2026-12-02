package user

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"liveplatform/internal/shared"
)

// 撞库告警（v3.9）
//
// v3.4 的按手机号计数能掐死「针对单个账号的撞库」，但它的盲区是**批量**：
// 攻击者拿 1 万个手机号各试 4 次（不到阈值），或每个号试到刚好被锁就换下一个。
// 单看每个账号都「只是失败了几次」，放在网段维度看就是一次撞库。
// 运营此前只能事后翻看板，没有任何主动信号。
//
// 判据刻意选「同一网段、窗口内**被锁定的不同账号数**」：
//   - 用锁定数而不是失败数：正常用户偶尔输错不会把多个账号锁掉，
//     而撞库脚本每试满一个号就会留下一个锁定记录，信噪比高得多；
//   - 按网段而不是完整 IP：攻击者换 IP 但常在同一个 /16（云主机、代理池段），
//     而完整 IP 既不聚合也更容易变成定位到人的网络日志（v3.4 已只留网段）；
//   - 同一网段同一窗口只告警一次（主键里带窗口桶）：否则一个脚本能刷出上万条告警，
//     把真正需要看的那条埋掉。
const (
	defAlertSubnetLocks = 5                // 同网段窗口内被锁账号数阈值
	defAlertWindow      = 10 * time.Minute // 聚合窗口
	alertPhoneSample    = 10               // 告警里最多列出多少个脱敏号
	alertRecentLimit    = 5                // 管理端展示的最近告警条数
)

type guardAlert struct {
	ID          string    `json:"id"`
	Net         string    `json:"net"`
	Locks       int       `json:"locks"`
	Phones      string    `json:"phones"` // 脱敏号，逗号分隔（最多 alertPhoneSample 个）
	WindowStart time.Time `json:"window_start"`
	CreatedAt   time.Time `json:"created_at"`
	Notified    int       `json:"notified"`
}

func (a guardAlert) GetID() string { return a.ID }

func alertSubnetThreshold() int {
	return envIntRange("LOGIN_ALERT_SUBNET_LOCKS", defAlertSubnetLocks, 2, 100)
}

func alertWindow() time.Duration {
	return envSeconds("LOGIN_ALERT_WINDOW", defAlertWindow, time.Minute, 24*time.Hour)
}

// alertID 由（网段 + 窗口桶）派生：同一网段在同一窗口内只可能有一条告警。
func alertID(net string, windowStart time.Time) string {
	sum := sha256.Sum256([]byte("guard-alert|" + net + "|" + windowStart.Format(time.RFC3339)))
	return "ga_" + hex.EncodeToString(sum[:8])
}

// maybeAlertSubnet 在每次「刚触发锁定」后调用：若该网段窗口内的被锁账号数达到阈值，
// 就建一条告警（幂等）、写审计、并主动通知所有管理员。
func (s *Service) maybeAlertSubnet(ctx context.Context, ipMask, phone string) {
	if ipMask == "" || ipMask == "unknown" {
		return
	}
	threshold := alertSubnetThreshold()
	if threshold <= 0 {
		return
	}
	now := nowForGuard()
	win := alertWindow()

	// 统计同网段当前仍被锁定的不同账号（记录本身按手机号派生，天然去重）。
	masked := []string{}
	seen := map[string]struct{}{}
	for _, a := range s.guard.attempts.List() {
		if a.LastIP != ipMask {
			continue
		}
		until, ok := parseStamp(a.LockedUntil)
		if !ok || !until.After(now) {
			continue
		}
		key := a.PhoneMask
		if key == "" {
			key = a.ID
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		masked = append(masked, key)
	}
	if len(masked) < threshold {
		return
	}
	sort.Strings(masked)
	if len(masked) > alertPhoneSample {
		masked = masked[:alertPhoneSample]
	}

	windowStart := now.Truncate(win)
	alert := guardAlert{
		ID: alertID(ipMask, windowStart), Net: ipMask, Locks: len(seen),
		Phones: strings.Join(masked, ","), WindowStart: windowStart,
		CreatedAt: now, Notified: 0,
	}
	got, created := s.guardAlerts.Create(alert)
	if !created {
		return // 同网段同窗口已告警过，不再刷屏
	}

	// 审计：只写网段、锁定数量与窗口，不含明文手机号。
	_ = shared.Post(ctx, "risk", "/internal/audit", map[string]any{
		"actor": "auth", "action": "auth.login.guard.alert", "target": got.ID,
		"payload": fmt.Sprintf("net=%s locks=%d window=%s threshold=%d",
			got.Net, got.Locks, win, threshold),
	}, nil)

	// 主动通知所有管理员：运营不必盯着看板才能发现撞库。
	notified := 0
	for _, u := range s.users.List() {
		if u.Role != "admin" || u.Status == "banned" {
			continue
		}
		if err := shared.Post(ctx, "notify", "/internal/notifications", map[string]any{
			"user_id": u.ID, "title": "疑似撞库告警",
			"body": fmt.Sprintf("网段 %s 在 %s 内锁定了 %d 个账号（样本：%s），请核查是否为撞库并考虑临时封禁该网段。",
				got.Net, win, got.Locks, got.Phones),
		}, nil); err != nil {
			log.Printf("[user] guard alert notify failed for %s: %v", u.ID, err)
			continue
		}
		notified++
	}
	if notified > 0 {
		_, _, _ = s.guardAlerts.Mutate(got.ID, func(v *guardAlert) error {
			v.Notified = notified
			return nil
		})
	}
}

// guardAlertsView 供管理端看板展示最近告警（网段 + 脱敏号，无完整 IP）。
func (s *Service) guardAlertsView() []map[string]any {
	all := s.guardAlerts.List()
	sort.Slice(all, func(i, j int) bool { return all[i].CreatedAt.After(all[j].CreatedAt) })
	if len(all) > alertRecentLimit {
		all = all[:alertRecentLimit]
	}
	out := make([]map[string]any, 0, len(all))
	for _, a := range all {
		out = append(out, map[string]any{
			"id": a.ID, "net": a.Net, "locks": a.Locks, "phones": a.Phones,
			"window_start": a.WindowStart.Format(time.RFC3339),
			"created_at":   a.CreatedAt.Format(time.RFC3339),
			"notified":     a.Notified,
		})
	}
	return out
}
