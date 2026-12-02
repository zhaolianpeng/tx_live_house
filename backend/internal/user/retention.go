package user

import "time"

// ---------------------------------------------------------------------------
// v3.53 个人数据保存期限治理（retention）。
//
// 个保法第 19 条：个人信息的保存期限应当为实现处理目的所必要的最短时间。
// v3.50 收口了「删除权」（注销匿名化），但生命周期还有一环没闭环——
// **还在使用中的个人数据**无限期保存：
//
//   - 登录网段记录（v3.13）：自查口径是「最近从哪些网段登录过」，
//     两年前的网段记录对安全判断毫无增量，纯粹是越存越多的个人足迹；
//   - 已吊销的设备会话行（v3.14）：revoked 行只用于「设备列表如实反映
//     历史」，而列表上限 50 行会自动淘汰最旧行——保存期只比行上限多提供
//     一层「按时间而非按条数」的确定性；
//   - （notify 服务同版收口：已读站内信，见 notify/retention.go。）
//
// 三条统一立场：
//   - **惰性清理**：挂在本人自查的读取路径上——「有人来看自己的数据」
//     的时刻正是执行清理最自然的时刻（与 v3.50 注销 purge、v3.47 SLA
//     惰性告警同一设计立场）；不为清理引入后台任务与新的失效模式；
//   - **口径自描述**：响应带 `retention_days`，让用户看到的说明与
//     服务端的真实行为出自同一个配置源（与 v3.16 密封视图同一立场）；
//   - **下限夹紧**：误配 0 天等于「看完就删」——网段告警的限流判据、
//     设备列表的「本机」标记都会被静默破坏，比不清理危险得多。
//
// 诚实边界：**活跃会话行无论多旧都不清理**——它们不是历史归档，
// 是网关 sid 校验与「本机」标记的数据源；未读通知不清理（还没送达
// 用户，删了等于吞掉告警）；业务记录（订单、会话、审计）的保存期限
// 由各自的合规义务决定，不适用「最短必要」原则，不在本版范围。
// ---------------------------------------------------------------------------

// loginNetRetentionDays 网段记录保存期（默认 180 天，可配 30~3650）。
func loginNetRetentionDays() int {
	return envIntRange("LOGIN_NET_RETENTION_DAYS", 180, 30, 3650)
}

// sessionRowRetentionDays 已吊销会话行保存期（默认 180 天，可配 30~3650）。
func sessionRowRetentionDays() int {
	return envIntRange("SESSION_ROW_RETENTION_DAYS", 180, 30, 3650)
}

// pruneLoginNets 删除本人超过保存期的网段记录。
func (s *Service) pruneLoginNets(uid string) {
	if uid == "" {
		return
	}
	cutoff := time.Now().AddDate(0, 0, -loginNetRetentionDays())
	for _, n := range s.netsOf(uid) {
		if n.LastSeenAt.Before(cutoff) {
			s.loginNets.Delete(n.ID)
		}
	}
}

// pruneSessionRows 删除本人已吊销且超过保存期的会话行。
// 活跃会话（Revoked=false）无论多旧都保留：网关逐请求校验 sid、
// 「本机」标记来自它，删了等于把在线用户踢下线。
func (s *Service) pruneSessionRows(uid string) {
	if uid == "" {
		return
	}
	cutoff := time.Now().AddDate(0, 0, -sessionRowRetentionDays())
	for _, row := range s.sessionsOf(uid) {
		if !row.Revoked {
			continue
		}
		at := row.RevokedAt
		if at.IsZero() {
			at = row.LastSeenAt
		}
		if !at.IsZero() && at.Before(cutoff) {
			s.sessions.Delete(row.ID)
		}
	}
}
