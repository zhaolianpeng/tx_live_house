package user

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// 个人数据导出（v2.7）
//
// 两步式，避免「前端自己拉 7 个端点拼 JSON」带来的三个问题：
//   ① 无审计 —— 谁在什么时候导出了什么，事后无从追查；
//   ② 无频次 —— 可无限次批量拉取，等于给账号被盗后开了后门；
//   ③ 边界靠前端自觉 —— 前端少拉一个端点就得到残缺副本，多拉一个就越权。
//
//   ① POST /api/v1/account/export        申领凭据（短期、一次性、绑定本人）
//   ② GET  /api/v1/account/export/{token} 用凭据换取数据副本（服务端聚合）
//
// 凭据本身只证明「是谁在什么时候申领的」，不携带任何业务数据。
// ---------------------------------------------------------------------------

const exportNote = "本导出仅包含平台内与你本人相关的业务数据，不含密码、密码盐、证件号码、会话音视频内容或任何第三方信息。平台不保存可回放的私密录屏，因此导出中没有媒体文件。"

// exportScope 是导出包含的域，同时作为响应里的清单供用户核对完整性。
// v3.55 补齐登录网段、设备列表、站内信——v3.13/3.14 之后平台持有的
// 个人数据不再游离在可携带权之外。
var exportScope = []string{"profile", "orders", "ledger", "sessions", "reviews", "bookings", "favorites", "appeals", "login_nets", "devices", "notifications", "messages"}

var (
	errExportUsed  = errors.New("export ticket already used")
	errExportOwner = errors.New("export ticket not owned by caller")
)

// 各域列表端点的最小响应结构。只声明导出用得到的字段，避免把内部结构耦合进导出。
type (
	exportBills struct {
		Orders []shared.Order       `json:"orders"`
		Ledger []shared.LedgerEntry `json:"ledger"`
	}
	exportSessions struct {
		Items []shared.Session `json:"items"`
	}
	exportReviews struct {
		Items []shared.Review `json:"items"`
	}
	exportBookings struct {
		Items []shared.Booking `json:"items"`
	}
	exportFavorites struct {
		Items []shared.Favorite `json:"items"`
	}
	exportAppeals struct {
		Items []shared.Appeal `json:"items"`
	}
	exportNotifications struct {
		Items []shared.Notification `json:"items"`
	}
	exportMessages struct {
		Items []shared.Message `json:"items"`
	}
)

// requestExport 申领导出凭据：做频次闸门 → 建工单 → 签 token → 写审计。
//
// v3.5 起可选携带 passphrase（≥8 位）：申领时刻即固定「本次导出口令保护」，
// 换取得到的是加密信封而不是明文 JSON——导出文件会离开服务器（本地 / 网盘 /
// 邮件附件），口令保护让文件本体不再明文裸奔。服务端只存口令的 HMAC 校验值，
// 不存口令本身。
func (s *Service) requestExport(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	u, ok := s.users.Get(uid)
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "用户不存在")
		return
	}

	// v3.44 MFA 新鲜度闸门（step-up authentication）：已启用两步验证的用户，
	// 导出申领必须携带有效的 step-up 票据（POST /auth/mfa/step-up 刚验过
	// 动态码签发的短时票据）。token 在 TTL 内都有效，而导出是一次拿走
	// 全量数据的操作——「今天登录过」不等于「此刻本人同意」，NIST SP 800-63B
	// 的 re-authentication 正是给这类操作准备的。MFA 未开启的用户不受影响：
	// 他们没有第二因子可验，强求只会把功能锁死（诚实边界，见 docs/compliance.md）。
	if u.MFAEnabled && !requireStepUp(r, uid) {
		shared.WriteJSON(w, http.StatusForbidden, shared.Envelope{
			Code:      http.StatusForbidden,
			Message:   "该账号已启用两步验证：导出前请先调用 POST /api/v1/auth/mfa/step-up 验证动态码，并在请求头 X-MFA-StepUp 携带返回的票据",
			Data:      map[string]any{"mfa_stepup_required": true},
			RequestID: shared.RequestID(r),
		})
		return
	}

	// v3.64 新设备冷却：未启用 MFA 的用户在陌生设备上不能立即导出全量数据。
	// MFA 用户豁免——他们的导出已被上面的 step-up 票据闸门覆盖（动态码是
	// 攻击者拿不到的第二因子，强于设备年龄信号），叠加只会惩罚正常换机用户。
	if !u.MFAEnabled && !s.requireTrustedDevice(w, r, uid, "申领数据导出副本") {
		return
	}

	var in struct {
		Passphrase string `json:"passphrase"`
	}
	_ = shared.Decode(r, &in)
	in.Passphrase = strings.TrimSpace(in.Passphrase)
	if in.Passphrase != "" && len(in.Passphrase) < shared.ExportPassMinLen() {
		shared.Fail(w, r, http.StatusBadRequest,
			fmt.Sprintf("导出口令至少 %d 位：这份文件会离开服务器，太短的口令形同虚设", shared.ExportPassMinLen()))
		return
	}

	// 频次闸门：窗口内已申领数量达到上限即拒绝，防止把导出当成批量拉取通道。
	limit := shared.ExportDailyLimit()
	window := shared.ExportLimitWindow()
	now := time.Now()
	issued := len(s.tickets.Find(func(t shared.ExportTicket) bool {
		if t.UserID != uid {
			return false
		}
		at, err := time.Parse(time.RFC3339, t.CreatedAt)
		return err == nil && now.Sub(at) < window
	}))
	if issued >= limit {
		shared.Fail(w, r, http.StatusTooManyRequests,
			fmt.Sprintf("导出申领过于频繁：%d 小时内最多 %d 次，请稍后再试", int(window.Hours()), limit))
		return
	}

	ttl := shared.ExportTicketTTL()
	exp := now.Add(ttl)
	ticket := shared.ExportTicket{
		ID: shared.NewID("exp"), UserID: uid, ExpiresAt: exp.Format(time.RFC3339),
		CreatedAt: now.Format(time.RFC3339), RequestIP: clientIP(r),
	}
	sealNote := "明文副本"
	if in.Passphrase != "" {
		ticket.Encrypted = true
		ticket.PassCheck = shared.ExportPassphraseCheck(in.Passphrase)
		sealNote = "口令保护副本"
	}
	s.tickets.Put(ticket)
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": uid, "action": "account.export.issue", "target": ticket.ID,
		"payload": fmt.Sprintf("申领数据导出凭据（%s），有效期 %s，窗口内第 %d/%d 次",
			sealNote, ttl, issued+1, limit),
	}, nil)

	shared.Created(w, r, map[string]any{
		"ticket_id": ticket.ID, "token": shared.SignExportTicket(ticket.ID, uid, exp),
		"expires_at": ticket.ExpiresAt, "ttl_seconds": int(ttl.Seconds()),
		"scope": exportScope, "note": exportNote,
		"encrypted":   ticket.Encrypted,
		"daily_limit": limit, "issued_in_window": issued + 1, "remaining": limit - issued - 1,
		"user_id": u.ID,
	})
}

// downloadExport 用凭据换取数据副本。凭据一次性：换取成功后即作废。
func (s *Service) downloadExport(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	tid, exp, err := shared.VerifyExportTicket(r.PathValue("token"), uid)
	if err != nil {
		shared.Fail(w, r, http.StatusUnauthorized, "导出凭据无效、已过期或不属于当前账号")
		return
	}

	// v3.5 口令校验：必须在消耗一次性凭据**之前**完成。输错口令不该吃掉一次
	// 申领配额（GCM 认证失败再回滚的话存在并发竞口，先验校验值则没有窗口）。
	// 校验值是 HMAC(EXPORT_SECRET, 口令)，拖库者没有密钥就无法离线试口令。
	pass := strings.TrimSpace(r.Header.Get("X-Export-Passphrase"))
	if len(pass) > 128 {
		shared.Fail(w, r, http.StatusBadRequest, "导出口令过长")
		return
	}
	if current, exists := s.tickets.Get(tid); exists {
		if current.Encrypted {
			if pass == "" {
				shared.Fail(w, r, http.StatusBadRequest,
					"本凭据申领时设置了口令保护，请在下载请求头 X-Export-Passphrase 中携带同一口令")
				return
			}
			if !shared.ExportPassphraseMatches(current.PassCheck, pass) {
				shared.Fail(w, r, http.StatusUnauthorized, "导出口令不正确")
				return
			}
		} else if pass != "" {
			shared.Fail(w, r, http.StatusBadRequest, "该凭据未申领口令保护，无需携带口令")
			return
		}
	}

	// 先原子抢占（标记已用），保证并发下同一凭据只能成功换取一次。
	ticket, ok, mutErr := s.tickets.Mutate(tid, func(v *shared.ExportTicket) error {
		if v.UserID != uid {
			return errExportOwner
		}
		if v.UsedAt != "" {
			return errExportUsed
		}
		if ate, perr := time.Parse(time.RFC3339, v.ExpiresAt); perr == nil && !time.Now().Before(ate) {
			return shared.ErrBadRequest
		}
		v.UsedAt = shared.Now()
		return nil
	})
	if mutErr != nil {
		switch {
		case errors.Is(mutErr, errExportUsed):
			shared.Fail(w, r, http.StatusConflict, "该导出凭据已使用，请重新申领")
		case errors.Is(mutErr, errExportOwner):
			shared.Fail(w, r, http.StatusForbidden, "该导出凭据不属于当前账号")
		case errors.Is(mutErr, shared.ErrBadRequest):
			shared.Fail(w, r, http.StatusUnauthorized, "导出凭据已过期，请重新申领")
		default:
			shared.Fail(w, r, http.StatusInternalServerError, "导出凭据状态写入失败："+mutErr.Error())
		}
		return
	}
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "导出凭据不存在")
		return
	}

	u, ok := s.users.Get(uid)
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "用户不存在")
		return
	}

	data, counts, aggErr := s.aggregate(r.Context(), u)
	if aggErr != nil {
		// 聚合失败就把凭据放回去：数据可携带要的是「完整副本」，
		// 不能给用户一份残缺却已作废的导出，也不能让一次故障吃掉申领配额。
		_, _, _ = s.tickets.Mutate(tid, func(v *shared.ExportTicket) error {
			v.UsedAt = ""
			return nil
		})
		shared.Fail(w, r, http.StatusBadGateway, "数据聚合失败，凭据未消耗，请稍后重试："+aggErr.Error())
		return
	}

	digest := digestOf(data)
	// 回写条目数（只计数不留内容），供事后核对「导出了多少」。
	_, _, _ = s.tickets.Mutate(tid, func(v *shared.ExportTicket) error {
		v.Counts = counts
		return nil
	})

	// v3.5：口令保护的导出返回加密信封。加密的明文是 data 段的序列化字节，
	// 元数据（条数、工单信息、解密说明）留在信封外——它们不含个人敏感字段，
	// 且用户需要靠它们知道「这份文件怎么打开」。
	if ticket.Encrypted {
		plaintext, err := json.Marshal(data)
		if err != nil {
			shared.Fail(w, r, http.StatusInternalServerError, "导出数据序列化失败："+err.Error())
			return
		}
		envelope, sealErr := shared.SealExport(pass, plaintext)
		if sealErr != nil {
			// 加密失败与聚合失败同样处理：凭据放回去，不消耗配额。
			_, _, _ = s.tickets.Mutate(tid, func(v *shared.ExportTicket) error {
				v.UsedAt = ""
				return nil
			})
			shared.Fail(w, r, http.StatusInternalServerError, "导出加密失败，凭据未消耗，请稍后重试")
			return
		}
		_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
			"actor": uid, "action": "account.export.download", "target": tid,
			"payload": fmt.Sprintf("换取个人数据副本（口令保护，aes-256-gcm + pbkdf2 600k）：订单 %d / 会话 %d / 评价 %d / 预约 %d / 收藏 %d / 申诉 %d",
				counts["orders"], counts["sessions"], counts["reviews"], counts["bookings"],
				counts["favorites"], counts["appeals"]),
		}, nil)
		shared.OK(w, r, map[string]any{
			"generated_at": shared.Now(),
			"subject":      map[string]any{"user_id": u.ID, "role": u.Role},
			"scope":        exportScope, "counts": counts, "note": exportNote,
			"envelope": envelope,
			"how_to_decrypt": "在账户中心输入申领时的口令即可解密预览与下载明文；" +
				"或使用任意支持 PBKDF2-HMAC-SHA256 + AES-256-GCM 的工具，AAD 为 \"liveplatform-export\"。" +
				"解密后可对明文整体重算 sha256 与信封内的 plaintext_sha256 比对。",
			"ticket": map[string]any{
				"id": ticket.ID, "issued_at": ticket.CreatedAt,
				"expires_at": exp.Format(time.RFC3339), "used_at": ticket.UsedAt,
			},
		})
		return
	}

	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": uid, "action": "account.export.download", "target": tid,
		"payload": fmt.Sprintf("换取个人数据副本：订单 %d / 会话 %d / 评价 %d / 预约 %d / 收藏 %d / 申诉 %d，digest=%s",
			counts["orders"], counts["sessions"], counts["reviews"], counts["bookings"],
			counts["favorites"], counts["appeals"], digest[:16]),
	}, nil)

	shared.OK(w, r, map[string]any{
		"generated_at": shared.Now(),
		"subject":      map[string]any{"user_id": u.ID, "role": u.Role},
		"scope":        exportScope, "counts": counts, "note": exportNote,
		"data": data,
		"integrity": map[string]any{
			"algorithm": "sha256", "digest": digest,
			"covers": "data 字段的规范化 JSON（map key 升序），可离线重算校验未被改动",
		},
		"ticket": map[string]any{
			"id": ticket.ID, "issued_at": ticket.CreatedAt,
			"expires_at": exp.Format(time.RFC3339), "used_at": ticket.UsedAt,
		},
	})
}

// aggregate 以「本人视角」聚合各域数据。
//
// 关键约束：调用各域列表接口时 role 一律传 "user"，绝不透传 admin /
// provider。多个域的列表接口对 admin 返回全平台数据（sessions、bills、
// bookings 都是），透传会让「个人数据副本」变成「平台数据导出」，是实打实的越权。
func (s *Service) aggregate(ctx context.Context, u shared.User) (map[string]any, map[string]int, error) {
	const asRole = "user"
	uid := u.ID

	var bills exportBills
	if err := shared.GetAs(ctx, "billing", "/api/v1/bills", uid, asRole, &bills); err != nil {
		return nil, nil, fmt.Errorf("订单与流水：%w", err)
	}
	// 流水接口返回的是全量复式记账条目，必须按本人订单裁剪，否则会把别家流水带出去。
	mine := make(map[string]bool, len(bills.Orders))
	for _, o := range bills.Orders {
		mine[o.ID] = true
	}
	ledger := make([]shared.LedgerEntry, 0, len(bills.Ledger))
	for _, e := range bills.Ledger {
		if mine[e.OrderID] {
			ledger = append(ledger, e)
		}
	}

	var sessions exportSessions
	if err := shared.GetAs(ctx, "session", "/api/v1/sessions", uid, asRole, &sessions); err != nil {
		return nil, nil, fmt.Errorf("会话：%w", err)
	}
	var reviews exportReviews
	if err := shared.GetAs(ctx, "provider", "/api/v1/reviews/mine", uid, asRole, &reviews); err != nil {
		return nil, nil, fmt.Errorf("评价：%w", err)
	}
	var bookings exportBookings
	if err := shared.GetAs(ctx, "session", "/api/v1/bookings?scope=mine", uid, asRole, &bookings); err != nil {
		return nil, nil, fmt.Errorf("预约：%w", err)
	}
	var favorites exportFavorites
	if err := shared.GetAs(ctx, "provider", "/api/v1/favorites", uid, asRole, &favorites); err != nil {
		return nil, nil, fmt.Errorf("收藏：%w", err)
	}
	var appeals exportAppeals
	if err := shared.GetAs(ctx, "safety", "/api/v1/appeals", uid, asRole, &appeals); err != nil {
		return nil, nil, fmt.Errorf("申诉：%w", err)
	}

	// v3.55 导出覆盖面收口：登录网段、设备列表（sid 打码）、站内信。
	// 网段与设备是本服务存储，直接读（v3.53 的保存期清理已先行，
	// 导出的就是当前真实持有量——「平台有什么就带走什么」的诚实口径）。
	nets := s.netsOf(uid)
	loginNets := make([]map[string]any, 0, len(nets))
	for _, n := range nets {
		loginNets = append(loginNets, map[string]any{
			"net": n.Net, "first_seen_at": n.FirstSeenAt.Format(time.RFC3339),
			"last_seen_at": n.LastSeenAt.Format(time.RFC3339), "login_count": n.LoginCount,
		})
	}
	rows := s.sessionsOf(uid)
	devices := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		devices = append(devices, map[string]any{
			// sid 打码：副本文件会离开服务器（本地 / 网盘 / 邮件），会话
			// 标识符不给完整值——它不是登录凭证，但没必要跟着副本出门。
			"sid": maskSid(row.ID), "device": row.Device, "net": row.Net,
			"created_at":   row.CreatedAt.Format(time.RFC3339),
			"last_seen_at": row.LastSeenAt.Format(time.RFC3339),
			"revoked":      row.Revoked,
		})
	}
	var notifs exportNotifications
	if err := shared.GetAs(ctx, "notify", "/internal/notifications?uid="+url.QueryEscape(uid), uid, asRole, &notifs); err != nil {
		return nil, nil, fmt.Errorf("站内信：%w", err)
	}
	// v3.56 会话消息：对话也是数据主体的话，可见性口径由 session 侧与
	// listMessages 同源（blocked 对端只见拦截提示，导出不成为旁门）。
	var msgs exportMessages
	if err := shared.GetAs(ctx, "session", "/internal/messages?uid="+url.QueryEscape(uid), uid, asRole, &msgs); err != nil {
		return nil, nil, fmt.Errorf("会话消息：%w", err)
	}

	data := map[string]any{
		"profile":       u.ExportView(),
		"orders":        bills.Orders,
		"ledger":        ledger,
		"sessions":      sessions.Items,
		"reviews":       reviews.Items,
		"bookings":      bookings.Items,
		"favorites":     favorites.Items,
		"appeals":       appeals.Items,
		"login_nets":    loginNets,
		"devices":       devices,
		"notifications": notifs.Items,
		"messages":      msgs.Items,
	}
	counts := map[string]int{
		"orders": len(bills.Orders), "ledger": len(ledger), "sessions": len(sessions.Items),
		"reviews": len(reviews.Items), "bookings": len(bookings.Items),
		"favorites": len(favorites.Items), "appeals": len(appeals.Items),
		"login_nets": len(loginNets), "devices": len(devices), "notifications": len(notifs.Items),
		"messages": len(msgs.Items),
	}
	return data, counts, nil
}

// maskSid 会话标识打码：保留前 6 位足够用户对上设备列表，不外带完整值。
func maskSid(id string) string {
	if len(id) <= 6 {
		return id + "***"
	}
	return id[:6] + "***"
}

// digestOf 对导出数据段求摘要，供用户离线校验副本未被改动。
func digestOf(data map[string]any) string {
	raw, err := json.Marshal(data)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		if i := strings.IndexByte(xff, ','); i > 0 {
			return strings.TrimSpace(xff[:i])
		}
		return strings.TrimSpace(xff)
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
