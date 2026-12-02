package safety

import (
	"errors"
	"net/http"
	"strings"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// 申诉工单（v1.3）：处置结果必须可申诉、必须经人工复核。
// 申诉只针对本人参与的会话，重复待处理申诉会被拦截，避免刷单。
// ---------------------------------------------------------------------------

func (s *Service) createAppeal(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	var in struct {
		SessionID string `json:"session_id"`
		CaseID    string `json:"case_id"`
		Reason    string `json:"reason"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	reason := strings.TrimSpace(in.Reason)
	if len([]rune(reason)) < 5 || len([]rune(reason)) > 500 {
		shared.Fail(w, r, http.StatusBadRequest, "申诉说明需在 5~500 字之间")
		return
	}
	if allowed, _ := shared.ModerateText(reason, shared.SceneAppeal); !allowed {
		shared.Fail(w, r, http.StatusBadRequest, "申诉说明包含不合规内容")
		return
	}
	// 归属校验：只能对本人作为用户或服务者参与的会话发起申诉。
	var sess shared.Session
	if err := shared.Get(r.Context(), "session", "/internal/sessions/"+in.SessionID, &sess); err != nil {
		shared.Fail(w, r, http.StatusNotFound, "会话不存在或暂不可申诉")
		return
	}
	if role != "admin" && sess.UserID != uid && sess.ProviderUserID != uid {
		shared.Fail(w, r, http.StatusForbidden, "只能对本人参与的会话申诉")
		return
	}
	for _, a := range s.appeals.List() {
		if a.SessionID == in.SessionID && a.UserID == uid && a.State == "pending" {
			shared.Fail(w, r, http.StatusConflict, "该会话已有待复核的申诉")
			return
		}
	}
	a := shared.Appeal{
		ID: shared.NewID("apl"), SessionID: in.SessionID, CaseID: in.CaseID,
		UserID: uid, Reason: reason, State: "pending", CreatedAt: shared.Now(),
	}
	s.appeals.Put(a)
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": uid, "action": "appeal.create", "target": a.ID,
		"payload": "session=" + in.SessionID,
	}, nil)
	_ = shared.Post(r.Context(), "notify", "/internal/notifications", map[string]any{
		"user_id": uid, "title": "申诉已受理",
		"body": "你的申诉已进入人工复核队列，管理员复核后会在站内信告知结果。",
	}, nil)
	shared.Created(w, r, a)
}

func (s *Service) listAppeals(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	scope, state := r.URL.Query().Get("scope"), r.URL.Query().Get("state")
	items := s.appeals.Find(func(a shared.Appeal) bool {
		if state != "" && a.State != state {
			return false
		}
		if role == "admin" && scope == "all" {
			return true
		}
		return a.UserID == uid
	})
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}

func (s *Service) internalAppeals(w http.ResponseWriter, r *http.Request) {
	items := s.appeals.List()
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}

func (s *Service) decideAppeal(w http.ResponseWriter, r *http.Request) {
	actor, role, _ := shared.Identity(r)
	if role != "admin" && !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "申诉复核需要管理员权限")
		return
	}
	var in struct {
		Decision string `json:"decision"`
		Note     string `json:"note"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	state := map[string]string{
		"uphold":     "upheld",     // 维持原处置
		"overturn":   "overturned", // 撤销原处置
		"dismiss":    "rejected",   // 不予受理
		"upheld":     "upheld",
		"overturned": "overturned",
		"rejected":   "rejected",
	}[in.Decision]
	if state == "" {
		shared.Fail(w, r, http.StatusBadRequest, "复核结论需为 uphold / overturn / dismiss")
		return
	}
	a, ok, err := s.appeals.Mutate(r.PathValue("id"), func(v *shared.Appeal) error {
		if v.State != "pending" {
			return shared.ErrBadRequest
		}
		v.State, v.Reviewer, v.ReviewedAt = state, actor, shared.Now()
		v.ReviewNote = strings.TrimSpace(in.Note)
		return nil
	})
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "申诉不存在")
		return
	}
	if err != nil {
		if errors.Is(err, shared.ErrBadRequest) {
			shared.Fail(w, r, http.StatusConflict, "该申诉已复核，不可重复处理")
			return
		}
		shared.Fail(w, r, http.StatusInternalServerError, "申诉状态写入失败："+err.Error())
		return
	}
	if a.State != state {
		shared.Fail(w, r, http.StatusConflict, "该申诉已复核，不可重复处理")
		return
	}
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": actor, "action": "appeal.decide", "target": a.ID,
		"payload": state + ":" + a.ReviewNote,
	}, nil)
	_ = shared.Post(r.Context(), "notify", "/internal/notifications", map[string]any{
		"user_id": a.UserID, "title": "申诉复核结果",
		"body": "你的申诉复核结论为「" + appealStateCN(state) + "」。" + a.ReviewNote,
	}, nil)
	shared.OK(w, r, a)
}

func appealStateCN(state string) string {
	switch state {
	case "upheld":
		return "维持原处置"
	case "overturned":
		return "撤销原处置"
	case "rejected":
		return "不予受理"
	default:
		return "待复核"
	}
}
