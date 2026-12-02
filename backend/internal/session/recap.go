package session

import (
	"net/http"
	"sort"
	"strings"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// 服务回顾（v3.24）
//
// 这是「可回放的私密录屏」的合规替代。原功能是：把一对一直播录下来，
// 事后可以回放——那是隐私与淫秽内容留存扩散的典型路径（一旦有库，就有泄漏、
// 二次传播与敲诈的可能），所以永久删除。
//
// 替代方案不是「什么都不给」，而是把**用户真正需要的东西**留下：
//   · 我买过什么服务、什么时候、多久、花了多少（对账与维权要用）；
//   · 主播当时给的小结与后续建议（服务的价值在这里，不在视频里）；
//   · 我自己填的情绪自评（前后对比，看得到变化）；
//   · 我提交的课前资料标题（回顾上下文，不含正文以外的媒体）。
//
// 因此本文件只读，返回结构里**没有 media 字段**、没有可下载链接、
// 也没有「回放」按钮对应的后端能力。`recording:false` 是承诺，也是现状。
// 违规证据只存在于 safety-svc 的哈希摘要里，且只有管理员能看。
// ---------------------------------------------------------------------------

const serviceRecordLimit = 50

// recordOf 把一个会话整理成「服务回顾」条目。
// 只输出元数据与文本；任何音视频、消息原文、证据片段都不在这里。
func (s *Service) recordOf(sess shared.Session, viewer string) map[string]any {
	role := "user"
	if sess.ProviderUserID == viewer {
		role = "provider"
	}
	summaryAvailable := false
	for _, x := range s.summaries.Find(func(x shared.SessionSummary) bool {
		return x.SessionID == sess.ID && x.State == "approved"
	}) {
		_ = x
		summaryAvailable = true
		break
	}
	return map[string]any{
		"session_id":        sess.ID,
		"role":              role,
		"provider_id":       sess.ProviderID,
		"state":             sess.State,
		"started_at":        sess.StartedAt,
		"ended_at":          sess.EndedAt,
		"billed_minutes":    sess.BilledMinutes,
		"planned_minutes":   sess.PlannedMinutes,
		"amount_fen":        sess.AmountFen,
		"summary_available": summaryAvailable,
		"recording":         false,
		"replay_available":  false,
	}
}

// serviceRecords 是「我的服务回顾」列表：用户看买过的服务，主播看提供过的服务。
func (s *Service) serviceRecords(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	mine := s.sessions.Find(func(x shared.Session) bool {
		return x.UserID == uid || x.ProviderUserID == uid
	})
	sort.SliceStable(mine, func(i, j int) bool {
		return recordTime(mine[i]) > recordTime(mine[j])
	})
	if len(mine) > serviceRecordLimit {
		mine = mine[:serviceRecordLimit]
	}
	items := make([]map[string]any, 0, len(mine))
	totalFen, totalMinutes := 0, 0
	for _, sess := range mine {
		items = append(items, s.recordOf(sess, uid))
		if sess.State == "ended" || sess.State == "settled" {
			totalFen += sess.AmountFen
			totalMinutes += sess.BilledMinutes
		}
	}
	shared.OK(w, r, map[string]any{
		"items": items, "total": len(items),
		"summary":   map[string]any{"sessions": len(items), "amount_fen": totalFen, "billed_minutes": totalMinutes},
		"recording": false, "replay_available": false,
		"note": "平台不录制、不存储可回放的一对一音视频；服务回顾只保留元数据与文字小结，" +
			"违规证据仅有哈希摘要且仅管理员可查",
	})
}

func recordTime(x shared.Session) string {
	if x.EndedAt != "" {
		return x.EndedAt
	}
	if x.StartedAt != "" {
		return x.StartedAt
	}
	return x.CreatedAt
}

// sessionRecap 是单次服务的回顾详情：元数据 + 已审核小结 + 本人的情绪自评 + 资料标题。
func (s *Service) sessionRecap(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	id := r.PathValue("id")
	sess, ok := s.sessions.Get(id)
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "会话不存在")
		return
	}
	// 只有参与者本人可看：这是「我的服务回顾」，不是巡查工具。
	if sess.UserID != uid && sess.ProviderUserID != uid {
		shared.Fail(w, r, http.StatusForbidden, "只能查看本人参与的服务回顾")
		return
	}
	materials := []map[string]any{}
	for _, m := range s.materials.Find(func(m shared.SessionMaterial) bool { return m.SessionID == id }) {
		// 只回标题与提交时间；正文可能含个人状况描述，回顾页不展示。
		materials = append(materials, map[string]any{"title": m.Title, "created_at": m.CreatedAt})
	}
	sort.SliceStable(materials, func(i, j int) bool {
		return materials[i]["created_at"].(string) < materials[j]["created_at"].(string)
	})
	summaries := []map[string]any{}
	for _, x := range s.summaries.Find(func(x shared.SessionSummary) bool {
		return x.SessionID == id && x.State == "approved"
	}) {
		summaries = append(summaries, map[string]any{
			"content": x.Content, "follow_up": x.FollowUp, "updated_at": x.UpdatedAt,
		})
	}
	moods := []map[string]any{}
	for _, m := range s.moods.Find(func(m shared.MoodCheck) bool {
		return m.SessionID == id && m.UserID == uid && m.State == "approved"
	}) {
		moods = append(moods, map[string]any{
			"phase": m.Phase, "mood": m.Mood, "stress": m.Stress, "created_at": m.CreatedAt,
		})
	}
	sort.SliceStable(moods, func(i, j int) bool {
		return moods[i]["created_at"].(string) < moods[j]["created_at"].(string)
	})
	shared.OK(w, r, map[string]any{
		"record":     s.recordOf(sess, uid),
		"summaries":  summaries,
		"moods":      moods,
		"materials":  materials,
		"recording":  false,
		"media":      []any{},
		"replay":     "unavailable",
		"evidence":   "违规证据仅有 sha256 摘要，保留期最短化，仅管理员可查且访问写审计",
		"terminated": strings.TrimSpace(sess.TerminateReason) != "",
	})
}
