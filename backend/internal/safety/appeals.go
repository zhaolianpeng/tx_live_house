package safety

import (
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// 申诉工单（v1.3）：处置结果必须可申诉、必须经人工复核。
// 申诉只针对本人参与的会话，重复待处理申诉会被拦截，避免刷单。
//
// v3.47 补两个缺口：① **SLA**——受理只是起点，「进入队列」不等于「会被处理」，
// 等保与个保都要求申诉「及时处置」，没有时限的复核可以被无限搁置；
// ② **双人复核**——撤销原处置推翻的是已生效的安全处置（断流、风控升级），
// 单个管理员账号被盗或被施压就能让安全处置形同虚设，
// 撤销必须两名不同管理员都提交才生效（维持/不予受理是保守方向，单人生效）。
// ---------------------------------------------------------------------------

// AppealSLAHours 是申诉复核的承诺时限（小时），默认 72。
func AppealSLAHours() int {
	n, err := strconv.Atoi(shared.Env("APPEAL_SLA_HOURS", "72"))
	if err != nil || n <= 0 {
		return 72
	}
	return n
}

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
	sla := AppealSLAHours()
	a := shared.Appeal{
		ID: shared.NewID("apl"), SessionID: in.SessionID, CaseID: in.CaseID,
		UserID: uid, Reason: reason, State: "pending", CreatedAt: shared.Now(),
		SLADueAt: time.Now().Add(time.Duration(sla) * time.Hour).Format(time.RFC3339),
	}
	s.appeals.Put(a)
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": uid, "action": "appeal.create", "target": a.ID,
		"payload": "session=" + in.SessionID,
	}, nil)
	_ = shared.Post(r.Context(), "notify", "/internal/notifications", map[string]any{
		"user_id": uid, "title": "申诉已受理",
		"body": "你的申诉已进入人工复核队列，平台会在 " + strconv.Itoa(sla) + " 小时内给出复核结论，届时通过站内信告知。",
	}, nil)
	shared.Created(w, r, a)
}

func (s *Service) listAppeals(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	scope, state := r.URL.Query().Get("scope"), r.URL.Query().Get("state")
	if role == "admin" {
		// 管理员拉取申诉列表时惰性检查 SLA：超时未复核的主动告警（每单只告一次）。
		s.checkSLABreaches(r)
	}
	items := s.appeals.Find(func(a shared.Appeal) bool {
		if state != "" && a.State != state {
			return false
		}
		if role == "admin" && scope == "all" {
			return true
		}
		return a.UserID == uid
	})
	shared.OK(w, r, map[string]any{
		"items": items, "total": len(items), "sla_hours": AppealSLAHours(),
	})
}

func (s *Service) internalAppeals(w http.ResponseWriter, r *http.Request) {
	items := s.appeals.List()
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}

// checkSLABreaches 把超时未复核的申诉主动推给全部管理员。
//
// 刻意做成惰性触发（挂在管理员的申诉列表 / 巡查看板上）而不是常驻 sweep：
// 没人看板的时候告警送出去也没人读，管理员来查的那一刻正是告警最有用的时刻；
// 每单只告一次（AlertedAt 幂等），不会把站内信变成噪声。
func (s *Service) checkSLABreaches(r *http.Request) {
	breached := s.appeals.Find(func(a shared.Appeal) bool {
		if a.State != "pending" || a.AlertedAt != "" || a.SLADueAt == "" {
			return false
		}
		// 按时间比较而不是字符串比较：RFC3339 字符串带不同时区偏移时字典序
		// 不等于时间先后。
		due, err := time.Parse(time.RFC3339, a.SLADueAt)
		return err == nil && due.Before(time.Now())
	})
	for _, a := range breached {
		updated, ok, _ := s.appeals.Mutate(a.ID, func(v *shared.Appeal) error {
			if v.AlertedAt != "" || v.State != "pending" {
				return errors.New("already alerted or decided")
			}
			v.AlertedAt = shared.Now()
			return nil
		})
		if !ok || updated.AlertedAt == "" {
			continue // 并发下另一路已告警
		}
		var admins struct {
			Items []struct {
				ID string `json:"id"`
			} `json:"items"`
		}
		if err := shared.Get(r.Context(), "user", "/internal/users/admins", &admins); err != nil {
			log.Printf("[safety] SLA 告警：取管理员列表失败：%v", err)
			continue
		}
		// 实际超时 = 现在 − 到期时刻（此前多加了一个完整的 SLA 时长）。
		overdue := time.Since(mustParseTime(a.SLADueAt))
		for _, adm := range admins.Items {
			_ = shared.Post(r.Context(), "notify", "/internal/notifications", map[string]any{
				"user_id": adm.ID, "title": "申诉复核超时",
				"body": "申诉 " + a.ID + " 已超过 " + strconv.Itoa(AppealSLAHours()) +
					" 小时复核时限（超时 " + overdue.Truncate(time.Minute).String() + "），请尽快人工复核。",
			}, nil)
		}
		_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
			"actor": "safety-svc", "action": "appeal.sla_breach", "target": a.ID,
			"payload": "sla_hours=" + strconv.Itoa(AppealSLAHours()),
		}, nil)
	}
}

func mustParseTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Now()
	}
	return t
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
	note := strings.TrimSpace(in.Note)
	id := r.PathValue("id")

	// v3.47 双人复核：撤销原处置推翻的是已生效的安全处置，必须两名**不同**
	// 管理员都提交 overturn 才生效。第一人提交只登记意见不生效；
	// 第二人提交任意结论即终局（overturn 生效，其余结论 = 拒绝撤销）——
	// 双人复核要防的是「一个人推翻安全处置」，不是拖慢保守方向的结论。
	if in.Decision == "overturn" {
		if role != "admin" {
			shared.Fail(w, r, http.StatusForbidden, "撤销原处置必须由管理员账号提交，内网服务无权参与双人复核")
			return
		}
		if actor == "" {
			shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
			return
		}
		cur, ok := s.appeals.Get(id)
		if !ok {
			shared.Fail(w, r, http.StatusNotFound, "申诉不存在")
			return
		}
		if cur.State != "pending" {
			shared.Fail(w, r, http.StatusConflict, "该申诉已复核，不可重复处理")
			return
		}
		if cur.FirstReviewer == "" {
			first, ok, mErr := s.appeals.Mutate(id, func(v *shared.Appeal) error {
				if v.State != "pending" || v.FirstReviewer != "" {
					return errors.New("state changed concurrently")
				}
				v.FirstReviewer, v.FirstDecision, v.FirstNote, v.FirstAt = actor, "overturn", note, shared.Now()
				return nil
			})
			if mErr != nil || !ok {
				shared.Fail(w, r, http.StatusConflict, "申诉状态已变化，请刷新后重试")
				return
			}
			_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
				"actor": actor, "action": "appeal.overturn_first", "target": first.ID,
				"payload": "first overturn recorded, awaiting second admin: " + note,
			}, nil)
			shared.OK(w, r, map[string]any{
				"appeal": first, "second_review_required": true,
				"message": "撤销类结论需要第二名管理员确认后才会生效，你的意见已登记",
			})
			return
		}
		if actor == cur.FirstReviewer {
			shared.Fail(w, r, http.StatusConflict,
				"撤销原处置需要第二名不同管理员确认，不能由同一人重复提交")
			return
		}
		// 第二人确认 overturn：生效，审计里留两人的意见。
		a, ok, err := s.appeals.Mutate(id, func(v *shared.Appeal) error {
			if v.State != "pending" || v.FirstReviewer == "" {
				return shared.ErrBadRequest
			}
			v.State, v.Reviewer, v.ReviewedAt = "overturned", actor+" (2nd of "+v.FirstReviewer+")", shared.Now()
			v.ReviewNote = note
			return nil
		})
		if err != nil || !ok || a.State != "overturned" {
			shared.Fail(w, r, http.StatusConflict, "该申诉已复核，不可重复处理")
			return
		}
		_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
			"actor": actor, "action": "appeal.decide", "target": a.ID,
			"payload": "overturned (two-person: 1st=" + cur.FirstReviewer + " 2nd=" + actor + "):" + note,
		}, nil)
		_ = shared.Post(r.Context(), "notify", "/internal/notifications", map[string]any{
			"user_id": a.UserID, "title": "申诉复核结果",
			"body": "你的申诉复核结论为「撤销原处置」（两名管理员分别确认）。" + note,
		}, nil)
		shared.OK(w, r, a)
		return
	}

	a, ok, err := s.appeals.Mutate(id, func(v *shared.Appeal) error {
		if v.State != "pending" {
			return shared.ErrBadRequest
		}
		v.State, v.Reviewer, v.ReviewedAt = state, actor, shared.Now()
		v.ReviewNote = note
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
