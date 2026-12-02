package provider

import (
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// 主播自助资质管理 + 服务评价闭环。
// 评价默认 pending，管理员审核通过后才计入 provider.rating 并对外展示，
// 避免未审核文本直接出现在服务大厅。
// ---------------------------------------------------------------------------

func (s *Service) mine(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	items := s.providers.Find(func(p shared.Provider) bool { return p.UserID == uid })
	shared.OK(w, r, map[string]any{"items": items, "total": len(items), "categories": Categories})
}

func (s *Service) createReview(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	if role != "user" {
		shared.Fail(w, r, http.StatusForbidden, "仅用户端可评价服务")
		return
	}
	var in struct {
		SessionID string `json:"session_id"`
		Rating    int    `json:"rating"`
		Comment   string `json:"comment"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if in.Rating < 1 || in.Rating > 5 {
		shared.Fail(w, r, http.StatusBadRequest, "评分需为 1~5 星")
		return
	}
	comment := strings.TrimSpace(in.Comment)
	if len([]rune(comment)) > 300 {
		shared.Fail(w, r, http.StatusBadRequest, "评价内容不得超过 300 字")
		return
	}
	var sess shared.Session
	if err := shared.Get(r.Context(), "session", "/internal/sessions/"+in.SessionID, &sess); err != nil {
		shared.Fail(w, r, http.StatusNotFound, "会话不存在")
		return
	}
	if sess.UserID != uid {
		shared.Fail(w, r, http.StatusForbidden, "只能评价本人的会话")
		return
	}
	if sess.State != "ended" {
		shared.Fail(w, r, http.StatusConflict, "仅正常结束的会话可评价")
		return
	}
	if _, ok := s.providers.Get(sess.ProviderID); !ok {
		shared.Fail(w, r, http.StatusNotFound, "服务者不存在")
		return
	}
	for _, v := range s.reviews.Find(func(x shared.Review) bool { return x.SessionID == in.SessionID }) {
		_ = v
		shared.Fail(w, r, http.StatusConflict, "该会话已评价，请勿重复提交")
		return
	}

	state := "pending"
	reason := ""
	if comment != "" {
		if allowed, why := shared.ModerateText(comment, shared.SceneReview); !allowed {
			state, reason = "rejected", why
		}
	}
	// v3.46 刷分嫌疑识别：命中信号只打标不拦截——评价本来就要过人工审核，
	// 嫌疑标记的作用是让审核员优先看、带着上下文看。判据没有因果
	// （短会话可能是真实体验极好），自动处置会把误伤变成事故。
	suspect, suspectWhy := s.reviewSuspectSignals(uid, sess, in.Rating)
	rv := shared.Review{
		ID: shared.NewID("rev"), SessionID: in.SessionID, UserID: uid,
		ProviderID: sess.ProviderID, Rating: in.Rating, Comment: comment,
		State: state, CreatedAt: shared.Now(),
		Suspect: suspect, SuspectReason: suspectWhy,
	}
	s.reviews.Put(rv)
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": uid, "action": "review.create", "target": rv.ID,
		"payload": "session=" + in.SessionID + " rating=" + string(rune('0'+in.Rating)) + " state=" + state + " " + reason + " " + suspectWhy,
	}, nil)
	shared.Created(w, r, map[string]any{
		"review": rv, "state": state, "moderation_reason": reason,
		"hint": func() string {
			if state == "rejected" {
				return "评价未通过内容安全前置规则，不进入人工审核队列"
			}
			return "评价已提交，审核通过后将计入服务者评分"
		}(),
	})
}

func (s *Service) listReviews(w http.ResponseWriter, r *http.Request) {
	pid := r.URL.Query().Get("provider_id")
	items := s.reviews.Find(func(v shared.Review) bool {
		return v.State == "approved" && (pid == "" || v.ProviderID == pid)
	})
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}

func (s *Service) myReviews(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	items := s.reviews.Find(func(v shared.Review) bool { return v.UserID == uid })
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}

func (s *Service) pendingReviews(w http.ResponseWriter, r *http.Request) {
	_, role, _ := shared.Identity(r)
	if role != "admin" && !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "需要管理员权限")
		return
	}
	items := s.reviews.Find(func(v shared.Review) bool { return v.State == "pending" })
	// v3.46：刷分嫌疑排在队列前面——审核员的时间有限，风险高的先看。
	sort.SliceStable(items, func(i, j int) bool { return items[i].Suspect && !items[j].Suspect })
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}

func (s *Service) moderateReview(w http.ResponseWriter, r *http.Request) {
	actor, role, _ := shared.Identity(r)
	if role != "admin" && !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "需要管理员权限")
		return
	}
	var in struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	state := "rejected"
	if in.Decision == "approve" {
		state = "approved"
	}
	rv, ok, err := s.reviews.Mutate(r.PathValue("id"), func(v *shared.Review) error {
		if v.State != "pending" {
			return shared.ErrBadRequest
		}
		v.State, v.Moderator, v.ModeratedAt = state, actor, shared.Now()
		return nil
	})
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "评价不存在")
		return
	}
	// 无论重复通过还是重复驳回，都不允许再次改写状态或重复计入评分。
	if err != nil {
		if errors.Is(err, shared.ErrBadRequest) {
			shared.Fail(w, r, http.StatusConflict, "评价已审核，不可重复处理")
			return
		}
		shared.Fail(w, r, http.StatusInternalServerError, "评价状态写入失败："+err.Error())
		return
	}
	if rv.State != state {
		shared.Fail(w, r, http.StatusConflict, "评价已审核，不可重复处理")
		return
	}
	s.recomputeRating(rv.ProviderID)
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": actor, "action": "review.moderate", "target": rv.ID,
		"payload": state + ":" + in.Reason,
	}, nil)
	shared.OK(w, r, rv)
}

// reviewSuspectSignals 识别刷分评价的典型形态。两条信号都要求本次评分为满分，
// 都是**高成本低效**的：
//  1. 短会话满分：评价必须绑定真实 ended 会话，而刷分的最廉价形态就是
//     花一两分钟开个会话打 5 星——几块钱换一颗星，还能无限重复；
//  2. 密集满分：同一用户 7 天内对同一服务者第 3 次及以上打 5 星，
//     真实用户极少连续高频给出满分（再满意也有波动）。
func (s *Service) reviewSuspectSignals(uid string, sess shared.Session, rating int) (bool, string) {
	if rating != 5 {
		return false, ""
	}
	if sess.BilledMinutes > 0 && sess.BilledMinutes < 3 {
		return true, "suspect:short-session-top-rating"
	}
	cutoff := time.Now().AddDate(0, 0, -7).Format(time.RFC3339)
	recent := s.reviews.Find(func(v shared.Review) bool {
		return v.UserID == uid && v.ProviderID == sess.ProviderID &&
			v.Rating == 5 && v.State != "rejected" && v.CreatedAt >= cutoff
	})
	if len(recent) >= 2 {
		return true, "suspect:recent-top-rating-burst"
	}
	return false, ""
}

// ratingPriorN 是贝叶斯平滑的先验样本数：评价少于这个数时，
// 展示评分向全站均值收缩。m 越大收缩越强——取 5 是「两三条刷分
// 撑不起一个虚高 5.0，但十条真实评价足够确立自己的真实水平」的平衡点。
const ratingPriorN = 5.0

// recomputeRating 只用已审核通过的评价计算均值，未审核内容不影响展示。
//
// v3.46 从朴素均值改为贝叶斯平滑：WR = (v/(v+m))·R + (m/(v+m))·C。
// 朴素均值的缺陷在样本少时致命——刷 2 条 5 星就能把评分顶到 5.0，
// 而评分直接驱动大厅默认排序、min_rating 过滤与推荐加权，
// 少量成本极低的刷分就能改写整排竞争位次。平滑后 2 条刷分
// 只能贡献 2/7 的权重，其余被全站均值拉回；评价越多越接近真实均值，
// 正常服务者不受影响。
func (s *Service) recomputeRating(providerID string) {
	items := s.reviews.Find(func(v shared.Review) bool {
		return v.ProviderID == providerID && v.State == "approved"
	})
	if len(items) == 0 {
		return
	}
	sum := 0
	for _, v := range items {
		sum += v.Rating
	}
	raw := float64(sum) / float64(len(items))
	// 全站均值 C：所有已审核评价的均值。providerID 有评价则全站必非空。
	all := s.reviews.Find(func(v shared.Review) bool { return v.State == "approved" })
	allSum := 0
	for _, v := range all {
		allSum += v.Rating
	}
	site := float64(allSum) / float64(len(all))
	v := float64(len(items))
	bayes := (v/(v+ratingPriorN))*raw + (ratingPriorN/(v+ratingPriorN))*site
	_, _, _ = s.providers.Mutate(providerID, func(pv *shared.Provider) error {
		pv.Rating = float64(int(bayes*100+0.5)) / 100
		pv.RatingCount = len(items)
		return nil
	})
}
