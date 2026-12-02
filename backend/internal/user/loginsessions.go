package user

import (
	"context"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"

	"liveplatform/internal/shared"
)

// v3.14 在线设备列表与精确吊销。
//
// v3.10 的 token 版本号是**全集操作**：改密 / 重置 / 退出所有设备会把该账号的
// 全部登录态一起作废。它是安全事件的兜底，但不是日常操作——用户真正想要的是
// 「看到有哪些设备登着，把可疑的那一台踢掉，自己这台别动」。没有这个能力，
// 「退出所有设备」就永远是一刀切：家里、公司、手机同时被踢。
//
// 做法：每次签发 token 生成一个会话 id（sid）写进 claims，并在 login_sessions
// 登记一行（设备形态 / 网段 / 登录时间）；网关在校验 token 时顺带校验 sid 是否
// 已被吊销。三条边界是刻意为之：
//   - **老 token 不受影响**：没有 sid 的 token 只受版本号控制（升级不踢人）；
//   - **sid 在签名载荷里**：客户端改 sid 过不了签名校验，伪造的 sid 只能指向
//     别人的会话——而吊销接口校验归属，查不到就 404；
//   - **精确吊销不替代版本号**：版本号仍然是改密 / 重置 / 封禁的即时生效机制，
//     这四个事件同时把全部会话标记为已退出，让「设备列表」如实反映事实，
//     而不是显示一堆实际已经失效的旧会话。

const (
	sessionRowsMax = 50 // 每个账号最多保留多少条会话记录（超限淘汰最旧的）
	sessionListMax = 20 // 列表端点最多返回多少条
)

// loginSession 是「一次签发 token」留下的会话记录：sid 即主键。
// 只存网段与设备形态，不存完整 IP 与完整 UA——完整 UA 本身就是一组
// 指纹特征，账户中心不该变成又一份可定位到人的日志。
type loginSession struct {
	ID         string    `json:"id"`
	UserID     string    `json:"user_id"`
	Device     string    `json:"device"`
	Net        string    `json:"net"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	Revoked    bool      `json:"revoked"`
	RevokedAt  time.Time `json:"revoked_at,omitempty"`
	Reason     string    `json:"reason,omitempty"`
}

func (s loginSession) GetID() string { return s.ID }

// uaHint 把 User-Agent 精简成「浏览器 · 系统」两段。
// 保留家族信息足以让用户认出「哪台是我的设备」，又不留存完整的指纹原料；
// 解析不出来就如实写「未知设备」，绝不编造。
func uaHint(ua string) string {
	ua = strings.TrimSpace(ua)
	if ua == "" {
		return "未知设备"
	}
	browser, os := "", ""
	switch {
	case strings.Contains(ua, "MicroMessenger"):
		browser = "微信内置"
	case strings.Contains(ua, "Edg/"):
		browser = "Edge"
	case strings.Contains(ua, "OPR/") || strings.Contains(ua, "Opera"):
		browser = "Opera"
	case strings.Contains(ua, "Firefox/"):
		browser = "Firefox"
	case strings.Contains(ua, "Chrome/"):
		browser = "Chrome"
	case strings.Contains(ua, "Safari/"):
		browser = "Safari"
	case strings.HasPrefix(ua, "curl/"), strings.HasPrefix(ua, "Wget/"):
		browser = "命令行客户端"
	case strings.Contains(ua, "okhttp"), strings.Contains(ua, "Dalvik"):
		browser = "安卓客户端"
	}
	switch {
	case strings.Contains(ua, "iPhone"), strings.Contains(ua, "iPad"):
		os = "iOS"
	case strings.Contains(ua, "Android"):
		os = "Android"
	case strings.Contains(ua, "Windows"):
		os = "Windows"
	case strings.Contains(ua, "Mac OS X"), strings.Contains(ua, "Macintosh"):
		os = "macOS"
	case strings.Contains(ua, "Linux"):
		os = "Linux"
	}
	if browser == "" && os == "" {
		return "未知设备"
	}
	if browser == "" {
		return os
	}
	if os == "" {
		return browser
	}
	return browser + " · " + os
}

// issueToken 现在是 Service 的方法：签发即登记会话。
// 所有签发路径（注册 / 登录 / 第二因子 / 改密 / 重置 / 退出所有设备）都
// 走这一个入口，漏一处就少登记一台设备——「设备列表」会谎报。
func (s *Service) issueToken(u shared.User, r *http.Request) string {
	sid := shared.NewID("dev")
	ipMask := clientIPMask(r)
	created := s.recordSession(sid, u.ID, uaHint(r.UserAgent()), ipMask)
	// v3.64：设备首见登记（幂等，冷却窗不被重复登录重置）。放在 issueToken——
	// 所有签发路径的唯一入口，漏一处就漏一台「新设备」。
	s.registerDeviceTrust(u.ID, uaHint(r.UserAgent()))
	if !created {
		// sid 是随机生成的，撞主键几乎不可能；真发生了说明存储层有问题，
		// 但 token 本身仍然有效（签名无关这张表），照常下发——
		// 少一行列表记录不应变成一次登录失败。
		log.Printf("[user] session row collision for %s", sid)
	}
	return shared.Sign(shared.Claims{
		Sub: u.ID, Role: u.Role, Name: u.Nickname, Ver: u.TokenVer, MFA: u.MFAEnabled, SID: sid,
	}, tokenTTL)
}

func (s *Service) recordSession(sid, uid, device, net string) bool {
	if sid == "" || uid == "" {
		return false
	}
	now := nowForGuard()
	_, created := s.sessions.Create(loginSession{
		ID: sid, UserID: uid, Device: device, Net: net,
		CreatedAt: now, LastSeenAt: now,
	})
	if !created {
		return false
	}
	s.trimSessions(uid)
	return true
}

// trimSessions 控制单账号的记录上限：淘汰「最旧的已退出会话」优先，
// 没有已退出的才动活跃会话——设备列表的生命力在于「还能认出哪台是自己的」，
// 把用户正在用的设备挤出去等于把列表变成谎言。
func (s *Service) trimSessions(uid string) {
	rows := s.sessionsOf(uid)
	if len(rows) <= sessionRowsMax {
		return
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].CreatedAt.Before(rows[j].CreatedAt) })
	for _, row := range rows[:len(rows)-sessionRowsMax] {
		if row.Revoked {
			s.sessions.Delete(row.ID)
		}
	}
}

func (s *Service) sessionsOf(uid string) []loginSession {
	if uid == "" {
		return nil
	}
	return s.sessions.Find(func(v loginSession) bool { return v.UserID == uid })
}

// revokeAllSessions 在四个全集吊销事件里把全部会话标记为已退出：
// 改密 / 重置 / 退出所有设备 / 封禁。列表若不跟随，就会显示一堆
// 实际已经失效的旧会话，用户会以为「踢了没生效」。
// 返回被标记的 sid 列表（推送网关让吊销即时生效）。
func (s *Service) revokeAllSessions(ctx context.Context, uid, reason string) []string {
	revoked := make([]string, 0, 4)
	for _, row := range s.sessionsOf(uid) {
		if row.Revoked {
			continue
		}
		updated, ok, err := s.sessions.Mutate(row.ID, func(v *loginSession) error {
			if v.Revoked {
				return nil
			}
			v.Revoked, v.RevokedAt, v.Reason = true, nowForGuard(), reason
			return nil
		})
		if err != nil || !ok || !updated.Revoked {
			continue
		}
		revoked = append(revoked, row.ID)
	}
	pushSessionsRevoked(ctx, revoked)
	return revoked
}

// sessionsList 让用户看到「有哪些设备登着」。
// current 标记来自 token 里的 sid（签名载荷，客户端伪造不了「我是本设备」）。
func (s *Service) sessionsList(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	var claims shared.Claims
	if tok := shared.BearerToken(r); tok != "" {
		claims, _ = shared.ParseToken(tok)
	}
	// v3.53 保存期限治理：读取前先清掉已吊销且超过保存期的会话行（惰性清理）。
	s.pruneSessionRows(uid)
	rows := s.sessionsOf(uid)
	sort.Slice(rows, func(i, j int) bool {
		return rows[i].CreatedAt.After(rows[j].CreatedAt)
	})
	if len(rows) > sessionListMax {
		rows = rows[:sessionListMax]
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, map[string]any{
			"sid":          row.ID,
			"device":       row.Device,
			"net":          row.Net,
			"created_at":   row.CreatedAt.Format(time.RFC3339),
			"last_seen_at": row.LastSeenAt.Format(time.RFC3339),
			"revoked":      row.Revoked,
			"current":      row.ID == claims.SID && claims.SID != "",
		})
	}
	shared.OK(w, r, map[string]any{
		"sessions": out, "total": len(s.sessionsOf(uid)),
		// v3.53 口径自描述：已吊销会话行的保存期。
		"retention_days": sessionRowRetentionDays(),
	})
}

// revokeSession 精确踢掉某一台设备：只动属于本人的会话，且不允许踢当前设备
// （要退出本机用「退出登录」即可——把「踢出」的语义留给其它设备，避免误伤）。
func (s *Service) revokeSession(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	sid := r.PathValue("sid")
	var claims shared.Claims
	if tok := shared.BearerToken(r); tok != "" {
		claims, _ = shared.ParseToken(tok)
	}
	if sid != "" && sid == claims.SID {
		shared.Fail(w, r, http.StatusBadRequest, "不能移除当前正在使用的设备；要退出本机请使用退出登录")
		return
	}
	row, ok := s.sessions.Get(sid)
	if !ok || row.UserID != uid {
		// 归属校验失败统一 404：不区分「不存在」与「不是你的」，否则
		// 猜 sid 就能探测别人的会话是否存在。
		shared.Fail(w, r, http.StatusNotFound, "会话不存在")
		return
	}
	if row.Revoked {
		shared.OK(w, r, map[string]any{"revoked": true, "already": true})
		return
	}
	updated, ok, err := s.sessions.Mutate(sid, func(v *loginSession) error {
		if v.Revoked {
			return nil
		}
		v.Revoked, v.RevokedAt, v.Reason = true, nowForGuard(), "user_revoke"
		return nil
	})
	if err != nil || !ok || !updated.Revoked {
		shared.Fail(w, r, http.StatusInternalServerError, "移除失败，请稍后重试")
		return
	}
	pushSessionsRevoked(r.Context(), []string{sid})
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": uid, "action": "auth.session.revoke", "target": sid,
		"payload": strings.Join([]string{updated.Device, updated.Net}, " "),
	}, nil)
	shared.OK(w, r, map[string]any{"revoked": true, "already": false})
}

// sessionStatus 是网关回源的内部端点：只回答「这个会话还算不算数」。
// 顺带把 last_seen_at 推进到当前时刻——网关带 5 秒缓存，每个活跃会话
// 至多每 5 秒写一次，「最近活跃」就是这个粒度（不是每一次请求）。
func (s *Service) sessionStatus(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "仅内部服务可调用")
		return
	}
	sid := r.PathValue("sid")
	row, ok := s.sessions.Get(sid)
	if !ok {
		// 记录不存在：可能是重启丢了内存快照，也可能本来就是旧 token。
		// 按「未吊销」返回，避免把正常用户挡在门外——版本号机制仍然兜底。
		shared.OK(w, r, map[string]any{"sid": sid, "revoked": false, "exists": false})
		return
	}
	if !row.Revoked {
		_, _, _ = s.sessions.Mutate(sid, func(v *loginSession) error {
			v.LastSeenAt = nowForGuard()
			return nil
		})
	}
	shared.OK(w, r, map[string]any{"sid": sid, "revoked": row.Revoked, "exists": true})
}

// pushSessionsRevoked 把被吊销的 sid 推给网关（模式与 pushTokenVersion 相同）：
// 推送到达即生效，推送丢失时最坏延迟一个缓存 TTL。
func pushSessionsRevoked(ctx context.Context, sids []string) {
	for _, sid := range sids {
		if err := shared.Post(ctx, "gateway", "/internal/auth/session-revoked", map[string]any{
			"sid": sid,
		}, nil); err != nil {
			log.Printf("[user] session revoke push failed for %s: %v", sid, err)
		}
	}
}
