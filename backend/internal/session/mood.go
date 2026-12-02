package session

import (
	"net/http"
	"strings"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// 服务前后情绪自评（v2.1 情感垂类）
//
// 用户在连线开始前（pre）与服务结束后（post）各填一次 1~5 分的自评。
// 设计要点：
//   - 仅用户本人可填（服务对象才是评量主体），pre 限 created、post 限 ended/terminated；
//   - 分数只作为服务效果记录随小结向会话双方展示，不用于推荐、排序或任何自动化决策；
//   - pre 自评 mood ≤ 2 时返回关怀提示与 12356 援助热线（低分 ≠ 危机，但值得提前看见）；
//   - 备注过内容安全：命中即整条拒绝，量表数据保持可信。
// ---------------------------------------------------------------------------

func validPhase(p string) bool { return p == "pre" || p == "post" }

func (s *Service) postMood(w http.ResponseWriter, r *http.Request) {
	uid, ok := requireRole(w, r, "user")
	if !ok {
		return
	}
	id := r.PathValue("id")
	sess, exists := s.sessions.Get(id)
	if !exists {
		shared.Fail(w, r, http.StatusNotFound, "会话不存在")
		return
	}
	if sess.UserID != uid {
		shared.Fail(w, r, http.StatusForbidden, "只能填写本人的情绪自评")
		return
	}
	var in struct {
		Phase  string `json:"phase"`
		Mood   int    `json:"mood"`
		Stress int    `json:"stress"`
		Note   string `json:"note"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if !validPhase(in.Phase) {
		shared.Fail(w, r, http.StatusBadRequest, "phase 仅支持 pre / post")
		return
	}
	if in.Mood < 1 || in.Mood > 5 || in.Stress < 1 || in.Stress > 5 {
		shared.Fail(w, r, http.StatusBadRequest, "自评分数需在 1~5 之间")
		return
	}
	note := strings.TrimSpace(in.Note)
	if len([]rune(note)) > 120 {
		shared.Fail(w, r, http.StatusBadRequest, "备注不超过 120 字")
		return
	}
	if in.Phase == "pre" && sess.State != "created" {
		shared.Fail(w, r, http.StatusConflict, "服务前自评需在连线开始前填写")
		return
	}
	if in.Phase == "post" && sess.State != "ended" && sess.State != "terminated" {
		shared.Fail(w, r, http.StatusConflict, "服务后自评需在服务结束后填写")
		return
	}
	// 覆盖写：同阶段只保留最新一次，避免反复试填污染效果记录。
	for _, old := range s.moods.Find(func(v shared.MoodCheck) bool {
		return v.SessionID == id && v.UserID == uid && v.Phase == in.Phase
	}) {
		s.moods.Delete(old.ID)
	}
	mc := shared.MoodCheck{
		ID: shared.NewID("mod"), SessionID: id, UserID: uid, Phase: in.Phase,
		Mood: in.Mood, Stress: in.Stress, Note: note,
		State: "approved", CreatedAt: shared.Now(),
	}
	if note != "" {
		if allowed, reason := shared.ModerateText(note, shared.SceneMood); !allowed {
			shared.Fail(w, r, http.StatusBadRequest, "备注命中内容安全规则："+reason)
			return
		}
	}
	s.moods.Put(mc)
	s.audit(r, uid, "mood."+in.Phase, mc.ID, "mood/stress")
	// 低分关怀：提前让热线出现在用户眼前，但不打断、不告警、不自动断流。
	care := ""
	if in.Phase == "pre" && in.Mood <= 2 {
		care = "注意到你此刻状态偏低。如需要随时倾诉，顾问已准备就绪；若出现伤害自己的念头，请立即拨打心理援助热线 12356（24 小时）或 110/120。"
	}
	shared.Created(w, r, map[string]any{"mood": mc, "care": care})
}

func (s *Service) getMood(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	id := r.PathValue("id")
	sess, exists := s.sessions.Get(id)
	if !exists {
		shared.Fail(w, r, http.StatusNotFound, "会话不存在")
		return
	}
	if !canAccess(sess, uid, role) {
		shared.Fail(w, r, http.StatusForbidden, "非本会话参与者")
		return
	}
	items := s.moods.Find(func(v shared.MoodCheck) bool {
		return v.SessionID == id && v.UserID == sess.UserID
	})
	var pre, post any
	for _, m := range items {
		if m.Phase == "pre" {
			pre = m
		}
		if m.Phase == "post" {
			post = m
		}
	}
	// 量表说明随数据返回：非诊断、仅服务效果记录。
	shared.OK(w, r, map[string]any{
		"pre": pre, "post": post,
		"scale": "mood：1(很低)~5(很好)；stress：1(很轻)~5(很重)",
		"note":  "情绪自评为服务效果记录，不构成诊断，不用于推荐或排序",
	})
}

// moodView 供 getSummary 聚合前后自评与变化量。
func (s *Service) moodView(sessionID string) map[string]any {
	items := s.moods.Find(func(v shared.MoodCheck) bool {
		return v.SessionID == sessionID
	})
	var pre, post *shared.MoodCheck
	for i := range items {
		if items[i].Phase == "pre" {
			pre = &items[i]
		}
		if items[i].Phase == "post" {
			post = &items[i]
		}
	}
	if pre == nil && post == nil {
		return nil
	}
	out := map[string]any{"pre": pre, "post": post}
	if pre != nil && post != nil {
		out["mood_delta"] = post.Mood - pre.Mood
		out["stress_delta"] = post.Stress - pre.Stress
	}
	return out
}
