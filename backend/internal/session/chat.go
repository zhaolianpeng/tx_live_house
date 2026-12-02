package session

import (
	"sort"

	"fmt"
	"net/http"
	"strings"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// 会话内文字消息、内部查询与运营巡查支撑。
// 文字消息与音视频一样属于内容安全范围：发送即过规则，命中不投递并生成人工复核工单。
// ---------------------------------------------------------------------------

func (s *Service) postMessage(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	id := r.PathValue("id")
	sess, ok := s.sessions.Get(id)
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "会话不存在")
		return
	}
	if !canAccess(sess, uid, role) {
		shared.Fail(w, r, http.StatusForbidden, "非本会话参与者")
		return
	}
	if sess.State != "active" {
		shared.Fail(w, r, http.StatusConflict, "仅连麦进行中可发送消息")
		return
	}
	var in struct {
		Content string `json:"content"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	content := strings.TrimSpace(in.Content)
	if content == "" || len([]rune(content)) > 500 {
		shared.Fail(w, r, http.StatusBadRequest, "消息长度需在 1~500 字之间")
		return
	}
	allowed, reason := shared.ModerateText(content, shared.SceneMessage)
	crisis, crisisReason := shared.CrisisText(content)
	m := shared.Message{
		ID: shared.NewID("msg"), SessionID: id, FromUserID: uid, FromRole: role,
		Content: content, State: "approved", CreatedAt: shared.Now(),
	}
	if !allowed {
		m.State, m.ModerationReason = "blocked", reason
		m.SafetyCaseID = s.raiseTextCase(r, id, uid, content, reason)
	} else if crisis {
		// 危机表达必须送达：不做拦截、不断流，走危机工单 + 热线 + 人工介入。
		m.Crisis, m.CrisisReason = true, crisisReason
		m.SafetyCaseID = s.raiseCrisisCase(r, id, uid, content, crisisReason)
		s.pushCrisisSupport(r, sess, uid)
	}
	s.messages.Put(m)
	if !allowed {
		s.audit(r, uid, "message.blocked", m.ID, reason)
	} else if crisis {
		s.audit(r, uid, "message.crisis", m.ID, crisisReason)
	} else {
		s.audit(r, uid, "message.send", m.ID, fmt.Sprintf("len=%d", len([]rune(content))))
	}
	shared.Created(w, r, map[string]any{
		"message": m, "blocked": !allowed, "crisis": crisis,
		"hint": func() string {
			if !allowed {
				return "消息未投递，已拦截并生成人工复核工单"
			}
			if crisis {
				return "消息已投递；检测到危机信号，已创建人工介入工单并向双方推送援助热线"
			}
			return "消息已投递"
		}(),
	})
}

// 危机支持文案：用户侧给援助渠道，顾问侧给陪伴式应对指引。两端都要送达。
const (
	crisisUserNoticeTitle = "危机支持：你并不孤单"
	crisisUserNoticeBody  = "如果你正处在强烈的痛苦或自伤念头中，请立即拨打全国统一心理援助热线 12356（24 小时免费）；紧急情况请直接拨打 110 / 120。平台已为本次会话开启人工关怀，服务者会优先倾听与陪伴。"
	crisisHostNoticeTitle = "危机信号提示：请优先陪伴"
	crisisHostNoticeBody  = "对端消息出现危机信号。请放缓节奏、优先倾听，不做评判或刺激性回应，不给出医疗建议；如对方处境危急，请提醒其拨打心理援助热线 12356 或 110 / 120。平台已介入人工复核。"
)

// raiseCrisisCase 为危机消息建立人工介入工单（不触发自动断流）。
func (s *Service) raiseCrisisCase(r *http.Request, sessionID, uid, content, reason string) string {
	digest := shared.HashChain("", uid+sessionID+content)
	var out struct {
		Case struct {
			ID string `json:"id"`
		} `json:"case"`
	}
	if err := shared.Post(r.Context(), "safety", "/internal/safety/crisis", map[string]any{
		"session_id": sessionID, "user_id": uid, "reason": reason,
		"evidence_sha256": digest,
	}, &out); err != nil {
		return ""
	}
	return out.Case.ID
}

// pushCrisisSupport 向会话双方推送援助热线与应对指引；通知失败不阻断消息投递。
func (s *Service) pushCrisisSupport(r *http.Request, sess shared.Session, senderID string) {
	s.notify(r, sess.UserID, crisisUserNoticeTitle, crisisUserNoticeBody)
	if sess.ProviderUserID != "" {
		s.notify(r, sess.ProviderUserID, crisisHostNoticeTitle, crisisHostNoticeBody)
	}
	_ = senderID
}

// raiseTextCase 命中规则时只留哈希摘要与最小必要片段，不生成可回放内容。
func (s *Service) raiseTextCase(r *http.Request, sessionID, uid, content, reason string) string {
	digest := shared.HashChain("", uid+sessionID+content)
	var out struct {
		Case struct {
			ID string `json:"id"`
		} `json:"case"`
	}
	if err := shared.Post(r.Context(), "safety", "/internal/safety/scan-callback", map[string]any{
		"session_id": sessionID, "category": "其他违规", "severity": "medium",
		"detail":          "文字消息命中前置规则：" + reason + "（内容仅存哈希摘要）",
		"evidence_sha256": digest, "user_id": uid,
	}, &out); err != nil {
		return ""
	}
	return out.Case.ID
}

func (s *Service) listMessages(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	id := r.PathValue("id")
	sess, ok := s.sessions.Get(id)
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "会话不存在")
		return
	}
	if !canAccess(sess, uid, role) {
		shared.Fail(w, r, http.StatusForbidden, "非本会话参与者")
		return
	}
	after := r.URL.Query().Get("after")
	items := s.messages.Find(func(v shared.Message) bool { return v.SessionID == id && v.ID > after })
	// 被拦截的消息仅对发送者可见原因，对端不展示原文。
	for i := range items {
		if items[i].State == "blocked" && items[i].FromUserID != uid && role != "admin" {
			items[i].Content = "[消息已被内容安全策略拦截]"
		}
	}
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}

// v3.56 会话消息入导出副本：对话也是数据主体的话。
// 可携带权（v3.55 收口到 11 域）遗留的一块：消息文本一直不在副本里，
// 但它是用户发表的内容——用户应当可以带走自己参与的对话。
// 可见性口径与 listMessages 完全一致：被拦截的消息仅发送者可见原文，
// 对端（含导出副本）只见拦截提示——导出不成为绕过内容安全口径的旁门。
func (s *Service) internalMessagesByUser(w http.ResponseWriter, r *http.Request) {
	uid := strings.TrimSpace(r.URL.Query().Get("uid"))
	if uid == "" {
		shared.Fail(w, r, http.StatusBadRequest, "缺少 uid 参数")
		return
	}
	// 本人参与的会话（用户端或主播端视角都算参与者）。
	// 注意 ProviderID 是服务者档案 ID（prv_*），参与者用户 ID 是 ProviderUserID。
	mine := make(map[string]bool)
	for _, sess := range s.sessions.List() {
		if sess.UserID == uid || sess.ProviderUserID == uid {
			mine[sess.ID] = true
		}
	}
	items := s.messages.Find(func(v shared.Message) bool { return mine[v.SessionID] })
	for i := range items {
		if items[i].State == "blocked" && items[i].FromUserID != uid {
			items[i].Content = "[消息已被内容安全策略拦截]"
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].SessionID != items[j].SessionID {
			return items[i].SessionID < items[j].SessionID
		}
		return items[i].CreatedAt < items[j].CreatedAt
	})
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}

// internalGet 供 provider-svc 在评价时核验会话归属与状态。
func (s *Service) internalGet(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.sessions.Get(r.PathValue("id"))
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "会话不存在")
		return
	}
	shared.OK(w, r, sess)
}

// liveDashboard 供 admin-svc 聚合开播 / 邀请 / 会话巡查视图。
func (s *Service) liveDashboard(w http.ResponseWriter, r *http.Request) {
	bs := s.broadcasts.List()
	views := make([]map[string]any, 0, len(bs))
	for _, b := range bs {
		invites := s.invitations.Find(func(v shared.Invitation) bool { return v.BroadcastID == b.ID })
		views = append(views, map[string]any{
			"broadcast": b, "invitation_total": len(invites),
			"invitation_pending": len(filterInvites(invites, "pending")),
		})
	}
	shared.OK(w, r, map[string]any{
		"broadcasts": views, "broadcast_total": len(bs),
		"invitations": s.invitations.List(), "invitation_total": s.invitations.Count(),
		"session_active": len(s.sessions.Find(func(v shared.Session) bool { return v.State == "active" })),
	})
}

func filterInvites(list []shared.Invitation, state string) []shared.Invitation {
	out := []shared.Invitation{}
	for _, v := range list {
		if v.State == state {
			out = append(out, v)
		}
	}
	return out
}

// forceCloseBroadcast 由管理后台调用：强制关播，若正在连线则同步断流与退款。
func (s *Service) forceCloseBroadcast(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	b, ok := s.broadcasts.Get(id)
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "开播记录不存在")
		return
	}
	var in struct {
		Reason string `json:"reason"`
	}
	_ = shared.Decode(r, &in)
	if in.Reason == "" {
		in.Reason = "管理端巡查强制关播"
	}
	if b.State == "busy" && b.SessionID != "" {
		_ = shared.Post(r.Context(), "session", "/internal/sessions/"+b.SessionID+"/terminate",
			map[string]any{"reason": in.Reason}, nil)
	}
	updated, _, _ := s.broadcasts.Mutate(id, func(v *shared.Broadcast) error {
		v.State, v.ClosedAt, v.RoomID, v.SessionID = "closed", shared.Now(), "", ""
		return nil
	})
	s.audit(r, "admin-gate", "broadcast.force_close", id, in.Reason)
	s.notify(r, b.UserID, "开播已被管理端终止", in.Reason)
	shared.OK(w, r, map[string]any{"broadcast": updated, "force_closed": true})
}
