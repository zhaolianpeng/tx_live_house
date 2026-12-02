package notify

import (
	"os"
	"strconv"
	"strings"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.53 已读站内信的保存期限（个人数据保存期限治理，notify 侧）。
//
// 站内信是「提醒」不是「档案」：已读即送达目的达成，超过必要期限的
// 已读通知（含订单金额、网段、设备形态等个人上下文）不再有保存必要
// ——个保法第 19 条「最短必要保存期限」。未读通知**不清理**：删了
// 等于吞掉还没送达的告警（用户可能半年不登录，回来时该看到的
// 「密码已重置」告警必须还在）。
//
// 惰性清理挂在本人读取路径（与 user 侧网段/会话行同一立场）；
// 口径随响应自描述；下限夹紧防误配。
// ---------------------------------------------------------------------------

func readRetentionDays() int {
	raw := strings.TrimSpace(os.Getenv("NOTIFICATION_READ_RETENTION_DAYS"))
	if raw == "" {
		return 90
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return 90
	}
	if v < 7 {
		return 7
	}
	if v > 3650 {
		return 3650
	}
	return v
}

// pruneReadNotifications 删除本人已读且超过保存期的通知；返回清理条数。
// CreatedAt 为 RFC3339 字符串（shared.Now() 口径），解析失败的旧脏数据
// 保守保留——按最旧处理会误删，按最新处理只是晚一天清理。
func (s *Service) pruneReadNotifications(uid string) int {
	if uid == "" {
		return 0
	}
	cutoff := time.Now().AddDate(0, 0, -readRetentionDays())
	pruned := 0
	for _, n := range s.items.Find(func(v shared.Notification) bool {
		if v.UserID != uid || !v.Read {
			return false
		}
		at, err := time.Parse(time.RFC3339, v.CreatedAt)
		return err == nil && at.Before(cutoff)
	}) {
		if s.items.Delete(n.ID) {
			pruned++
		}
	}
	return pruned
}
