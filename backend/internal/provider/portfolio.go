package provider

import (
	"errors"
	"net/http"
	"sort"
	"strings"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// 作品集（v2.2）：服务者公开主页的案例展示。
//
// 设计要点：
//   - 只存文字（标题 / 案例描述 / 标签），不做图片或文件托管；
//   - 案例必须去标识化 —— 不得包含姓名、手机号、账号等可识别信息；
//   - 逐条过内容安全，命中即拒绝；默认 pending，管理员审核通过后才公开；
//   - 数量上限 20 条，防止刷屏式铺量。
// ---------------------------------------------------------------------------

var portfolioTagLimit = 5

func (s *Service) createPortfolio(w http.ResponseWriter, r *http.Request) {
	uid, ok := providerUID(w, r)
	if !ok {
		return
	}
	var in struct {
		ProviderID string   `json:"provider_id"`
		Title      string   `json:"title"`
		Summary    string   `json:"summary"`
		Tags       []string `json:"tags"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	// 必须挂在本人 approved 的资质档案下；未指定 provider_id 时取第一份 approved 档案。
	mine := s.providers.Find(func(p shared.Provider) bool {
		return p.UserID == uid && p.ReviewStatus == "approved"
	})
	profile := shared.Provider{}
	if in.ProviderID != "" {
		for _, p := range mine {
			if p.ID == in.ProviderID {
				profile = p
				break
			}
		}
	} else if len(mine) > 0 {
		profile = mine[0]
	}
	if profile.ID == "" {
		shared.Fail(w, r, http.StatusForbidden, "资质档案审核通过后才能发布案例")
		return
	}
	if len(s.portfolios.Find(func(v shared.Portfolio) bool { return v.ProviderID == profile.ID })) >= 20 {
		shared.Fail(w, r, http.StatusConflict, "案例数量已达上限（20 条）")
		return
	}
	title := strings.TrimSpace(in.Title)
	summary := strings.TrimSpace(in.Summary)
	if title == "" || len([]rune(title)) > 40 || summary == "" || len([]rune(summary)) > 600 {
		shared.Fail(w, r, http.StatusBadRequest, "标题需 1~40 字，案例描述需 1~600 字")
		return
	}
	tags := make([]string, 0, len(in.Tags))
	for _, t := range in.Tags {
		t = strings.TrimSpace(t)
		if t == "" || len([]rune(t)) > 12 {
			shared.Fail(w, r, http.StatusBadRequest, "标签需 1~12 字")
			return
		}
		tags = append(tags, t)
	}
	if len(tags) > portfolioTagLimit {
		shared.Fail(w, r, http.StatusBadRequest, "标签最多 5 个")
		return
	}
	allowed, reason := shared.ModerateText(title+"\n"+summary+"\n"+strings.Join(tags, "\n"), shared.ScenePortfolio)
	if !allowed {
		shared.Fail(w, r, http.StatusBadRequest, "案例命中内容安全规则："+reason)
		return
	}
	// 去标识化粗检：手机号 / 微信号 / 身份证引导信息不得进入公开案例。
	if looksIdentifiable(title + " " + summary) {
		shared.Fail(w, r, http.StatusBadRequest, "案例必须去标识化：不得包含手机号、微信号或可识别到具体个人的信息")
		return
	}
	p := shared.Portfolio{
		ID: shared.NewID("pfo"), ProviderID: profile.ID,
		Title: title, Summary: summary, Tags: tags,
		State: "pending", CreatedAt: shared.Now(), UpdatedAt: shared.Now(),
	}
	s.portfolios.Put(p)
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": uid, "action": "portfolio.submit", "target": p.ID, "payload": "tags=" + strings.Join(tags, ","),
	}, nil)
	shared.Created(w, r, map[string]any{
		"portfolio": p,
		"hint":      "案例已提交，管理员审核通过后将在公开主页展示",
	})
}

// looksIdentifiable 做去标识化粗检：11 位大陆手机号形态 / 微信号引导词。
func looksIdentifiable(text string) bool {
	runes := []rune(text)
	digits := 0
	for i, c := range runes {
		if c >= '0' && c <= '9' {
			digits++
			if digits == 11 && (runes[i-10] == '1') {
				// 连续 11 位数字且以 1 开头 —— 手机号形态。
				return true
			}
		} else {
			digits = 0
		}
	}
	for _, kw := range []string{"微信号", "vx:", "VX:", "手机号"} {
		if strings.Contains(text, kw) {
			return true
		}
	}
	return false
}

func (s *Service) myPortfolios(w http.ResponseWriter, r *http.Request) {
	uid, ok := providerUID(w, r)
	if !ok {
		return
	}
	mine := s.providers.Find(func(p shared.Provider) bool { return p.UserID == uid })
	ids := map[string]bool{}
	for _, p := range mine {
		ids[p.ID] = true
	}
	items := s.portfolios.Find(func(v shared.Portfolio) bool { return ids[v.ProviderID] })
	sort.Slice(items, func(i, j int) bool { return items[i].CreatedAt > items[j].CreatedAt })
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}

func (s *Service) removePortfolio(w http.ResponseWriter, r *http.Request) {
	uid, ok := providerUID(w, r)
	if !ok {
		return
	}
	p, exists := s.portfolios.Get(r.PathValue("id"))
	if !exists {
		shared.Fail(w, r, http.StatusNotFound, "案例不存在")
		return
	}
	owner, ok := s.providers.Get(p.ProviderID)
	if !ok || owner.UserID != uid {
		shared.Fail(w, r, http.StatusForbidden, "只能删除本人发布的案例")
		return
	}
	s.portfolios.Delete(p.ID)
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": uid, "action": "portfolio.remove", "target": p.ID, "payload": p.State,
	}, nil)
	shared.OK(w, r, map[string]any{"removed": true, "id": p.ID})
}

// publicPortfolio 服务者公开主页的案例列表：仅 approved。
func (s *Service) publicPortfolio(w http.ResponseWriter, r *http.Request) {
	providerID := r.PathValue("id")
	if _, exists := s.providers.Get(providerID); !exists {
		shared.Fail(w, r, http.StatusNotFound, "服务者不存在")
		return
	}
	items := s.portfolios.Find(func(v shared.Portfolio) bool {
		return v.ProviderID == providerID && v.State == "approved"
	})
	sort.Slice(items, func(i, j int) bool { return items[i].CreatedAt > items[j].CreatedAt })
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}

// internalPortfolioReview 供 admin-svc 审核转发：approve / reject。
func (s *Service) internalPortfolioReview(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "仅内部服务可调用")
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
	if in.Decision != "approve" && in.Decision != "reject" {
		shared.Fail(w, r, http.StatusBadRequest, "decision 仅支持 approve / reject")
		return
	}
	id := r.PathValue("id")
	updated, _, err := s.portfolios.Mutate(id, func(v *shared.Portfolio) error {
		if v.State != "pending" {
			return shared.ErrBadRequest
		}
		if in.Decision == "approve" {
			v.State = "approved"
		} else {
			v.State, v.ModerationReason = "rejected", in.Reason
		}
		v.Moderator, v.UpdatedAt = "admin", shared.Now()
		return nil
	})
	if err != nil {
		if errors.Is(err, shared.ErrBadRequest) {
			shared.Fail(w, r, http.StatusConflict, "案例已审核，不可重复处理")
			return
		}
		shared.Fail(w, r, http.StatusInternalServerError, "案例状态写入失败："+err.Error())
		return
	}
	if updated.State == "pending" {
		shared.Fail(w, r, http.StatusConflict, "案例已审核，不可重复处理")
		return
	}
	shared.OK(w, r, updated)
}

// internalPendingPortfolios 供 admin-svc 审核队列拉取。
func (s *Service) internalPendingPortfolios(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "仅内部服务可调用")
		return
	}
	items := s.portfolios.Find(func(v shared.Portfolio) bool { return v.State == "pending" })
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}

func providerUID(w http.ResponseWriter, r *http.Request) (string, bool) {
	uid, role, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return "", false
	}
	if role != "provider" {
		shared.Fail(w, r, http.StatusForbidden, "仅服务者可管理作品集")
		return "", false
	}
	return uid, true
}
