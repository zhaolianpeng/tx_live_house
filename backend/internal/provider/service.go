package provider

import (
	"net/http"
	"sort"
	"strconv"
	"strings"

	"liveplatform/internal/shared"
)

// Categories 仅开放专业服务类目，聚焦「穿搭顾问」与「情感倾听 / 关系咨询」两个垂类。
// 不含任何陪伴 / 外貌导向类目；情感类目一律非医疗定位，不做诊断与治疗。
var Categories = []map[string]any{
	{"code": "styling", "name": "穿搭顾问", "require_credential": true,
		"note":  "形象顾问 / 服饰搭配从业证明",
		"scope": "外穿服饰的搭配建议与试穿反馈；仅限外穿服饰，不含贴身 / 内衣 / 泳装类画面"},
	{"code": "emotion", "name": "情感倾听", "require_credential": true,
		"note":  "倾听服务培训或心理学相关背景证明",
		"scope": "倾诉陪伴与情绪支持；非医疗定位，不提供心理诊断或治疗，危机情况转介援助热线"},
	{"code": "relation", "name": "关系咨询", "require_credential": true,
		"note":  "婚姻家庭咨询师或心理咨询相关资质",
		"scope": "恋爱 / 婚姻 / 家庭关系建议；非医疗定位，不提供心理诊断或治疗"},
}

type Service struct {
	providers  shared.Storer[shared.Provider]
	reviews    shared.Storer[shared.Review]
	favorites  shared.Storer[shared.Favorite]
	portfolios shared.Storer[shared.Portfolio]
}

func New() *Service {
	s := &Service{
		providers:  shared.NewTable[shared.Provider]("providers"),
		reviews:    shared.NewTable[shared.Review]("reviews"),
		favorites:  shared.NewTable[shared.Favorite]("favorites"),
		portfolios: shared.NewTable[shared.Portfolio]("portfolios"),
	}
	s.seed()
	return s
}

func (s *Service) seed() {
	if s.providers.Count() > 0 {
		return
	}
	items := []shared.Provider{
		{ID: "prv_001", UserID: "usr_provider_demo", DisplayName: "林蕙 · 穿搭顾问", Category: "styling",
			Bio: "通勤 / 约会 / 场合着装搭配，视频试穿反馈与衣橱规划", Credential: "形象顾问-已核验", ReviewStatus: "approved",
			Online: true, Rating: 4.9, RatePerMinFen: 600, TotalSessions: 286, CreatedAt: shared.Now()},
		{ID: "prv_002", UserID: "usr_provider_demo", DisplayName: "苏航 · 男士穿搭", Category: "styling",
			Bio: "体型修饰与基础款组合，镜头前上身效果即时点评", Credential: "服饰搭配从业证明-已核验", ReviewStatus: "approved",
			Online: true, Rating: 4.8, RatePerMinFen: 500, TotalSessions: 154, CreatedAt: shared.Now()},
		{ID: "prv_003", UserID: "usr_demo", DisplayName: "沈知 · 情感倾听", Category: "emotion",
			Bio: "倾诉陪伴与情绪梳理（非医疗，不提供诊断治疗）", Credential: "待核验", ReviewStatus: "pending",
			Online: false, Rating: 0, RatePerMinFen: 400, TotalSessions: 0, CreatedAt: shared.Now()},
		{ID: "prv_004", UserID: "usr_provider_demo", DisplayName: "顾一宁 · 关系咨询", Category: "relation",
			Bio: "恋爱与婚姻沟通模式分析，冲突化解建议", Credential: "婚姻家庭咨询师-已核验", ReviewStatus: "approved",
			Online: false, Rating: 4.7, RatePerMinFen: 800, TotalSessions: 91, CreatedAt: shared.Now()},
	}
	for _, p := range items {
		s.providers.Put(p)
	}
}

func (s *Service) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/categories", func(w http.ResponseWriter, r *http.Request) {
		shared.OK(w, r, map[string]any{"items": Categories})
	})
	mux.HandleFunc("GET /api/v1/providers", s.list)
	mux.HandleFunc("POST /api/v1/providers/recommend", s.recommend)
	mux.HandleFunc("GET /api/v1/providers/mine", s.mine)
	mux.HandleFunc("POST /api/v1/providers", s.apply)
	mux.HandleFunc("GET /api/v1/providers/{id}", s.get)
	mux.HandleFunc("POST /api/v1/providers/{id}/review", s.review)
	mux.HandleFunc("POST /api/v1/providers/{id}/online", s.setOnline)
	mux.HandleFunc("POST /api/v1/reviews", s.createReview)
	mux.HandleFunc("GET /api/v1/reviews", s.listReviews)
	mux.HandleFunc("GET /api/v1/reviews/mine", s.myReviews)
	mux.HandleFunc("GET /api/v1/reviews/pending", s.pendingReviews)
	mux.HandleFunc("POST /api/v1/reviews/{id}/moderate", s.moderateReview)
	// v3.54 评价的撤回与删除：本人终态操作，approved 撤回后评分即时重算。
	mux.HandleFunc("POST /api/v1/reviews/{id}/withdraw", s.withdrawReview)
	mux.HandleFunc("GET /api/v1/favorites", s.listFavorites)
	mux.HandleFunc("POST /api/v1/favorites", s.addFavorite)
	mux.HandleFunc("POST /api/v1/favorites/{id}/remove", s.removeFavorite)
	mux.HandleFunc("GET /internal/favorites", s.internalFavorites)
	mux.HandleFunc("GET /internal/providers", s.internalList)
	mux.HandleFunc("GET /internal/providers/{id}", s.internalGet)

	// 作品集（v2.2）
	mux.HandleFunc("POST /api/v1/portfolios", s.createPortfolio)
	mux.HandleFunc("GET /api/v1/portfolios/mine", s.myPortfolios)
	mux.HandleFunc("POST /api/v1/portfolios/{id}/remove", s.removePortfolio)
	mux.HandleFunc("GET /api/v1/providers/{id}/portfolio", s.publicPortfolio)
	mux.HandleFunc("POST /internal/portfolios/{id}/review", s.internalPortfolioReview)
	mux.HandleFunc("GET /internal/portfolios/pending", s.internalPendingPortfolios)
}

func (s *Service) internalList(w http.ResponseWriter, r *http.Request) {
	items := s.providers.List()
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}

// list 只返回资质已审核通过的服务者；支持关键词、类目、评分下限与排序。
// 搜索仅覆盖展示名称与专业简介，不引入外貌/性别等导向字段。
func (s *Service) list(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	category := r.URL.Query().Get("category")
	sortBy := r.URL.Query().Get("sort")
	minRating, _ := strconv.ParseFloat(r.URL.Query().Get("min_rating"), 64)
	items := s.providers.Find(func(p shared.Provider) bool {
		if p.ReviewStatus != "approved" || (category != "" && p.Category != category) {
			return false
		}
		if p.Rating < minRating {
			return false
		}
		if q != "" && !strings.Contains(strings.ToLower(p.DisplayName+" "+p.Bio+" "+p.Category), q) {
			return false
		}
		return true
	})
	sort.SliceStable(items, func(i, j int) bool {
		switch sortBy {
		case "price_asc":
			return items[i].RatePerMinFen < items[j].RatePerMinFen
		case "price_desc":
			return items[i].RatePerMinFen > items[j].RatePerMinFen
		case "sessions":
			return items[i].TotalSessions > items[j].TotalSessions
		default: // rating
			return items[i].Rating > items[j].Rating
		}
	})
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}

func (s *Service) apply(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	var in struct {
		DisplayName   string `json:"display_name"`
		Category      string `json:"category"`
		Bio           string `json:"bio"`
		Credential    string `json:"credential"`
		RatePerMinFen int    `json:"rate_per_min_fen"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	valid := false
	for _, c := range Categories {
		if c["code"] == in.Category {
			valid = true
		}
	}
	if !valid || in.Credential == "" || in.DisplayName == "" {
		shared.Fail(w, r, http.StatusBadRequest, "请选择合规服务类目并上传资质证明")
		return
	}
	if in.RatePerMinFen <= 0 || in.RatePerMinFen > 5000 {
		shared.Fail(w, r, http.StatusBadRequest, "每分钟定价需在 1~5000 分之间")
		return
	}
	p := shared.Provider{
		ID: shared.NewID("prv"), UserID: uid, DisplayName: in.DisplayName, Category: in.Category,
		Bio: in.Bio, Credential: in.Credential, ReviewStatus: "pending", Online: false,
		RatePerMinFen: in.RatePerMinFen, CreatedAt: shared.Now(),
	}
	s.providers.Put(p)
	shared.Created(w, r, p)
}

func (s *Service) get(w http.ResponseWriter, r *http.Request) {
	p, ok := s.providers.Get(r.PathValue("id"))
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "服务者不存在")
		return
	}
	shared.OK(w, r, p)
}

func (s *Service) internalGet(w http.ResponseWriter, r *http.Request) {
	p, ok := s.providers.Get(r.PathValue("id"))
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "服务者不存在")
		return
	}
	shared.OK(w, r, p)
}

func (s *Service) review(w http.ResponseWriter, r *http.Request) {
	_, role, _ := shared.Identity(r)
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
	status := "rejected"
	if in.Decision == "approve" {
		status = "approved"
	}
	p, ok, _ := s.providers.Mutate(r.PathValue("id"), func(v *shared.Provider) error {
		v.ReviewStatus = status
		return nil
	})
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "服务者不存在")
		return
	}
	actor, _, _ := shared.Identity(r)
	if actor == "" {
		actor = "system"
	}
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": actor, "action": "provider.review", "target": p.ID, "payload": status + ":" + in.Reason,
	}, nil)
	if status == "approved" {
		// 资质审核通过即完成入驻闭环：升级账号角色并提示重新登录换取新令牌。
		_ = shared.Post(r.Context(), "user", "/internal/users/"+p.UserID+"/role",
			map[string]any{"role": "provider"}, nil)
		_ = shared.Post(r.Context(), "notify", "/internal/notifications", map[string]any{
			"user_id": p.UserID, "title": "资质审核已通过",
			"body": "你的服务者资质已通过审核，请重新登录以进入主播端工作台并主动开播。",
		}, nil)
	}
	shared.OK(w, r, p)
}

func (s *Service) setOnline(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Online bool `json:"online"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	p, ok, _ := s.providers.Mutate(r.PathValue("id"), func(v *shared.Provider) error {
		if in.Online && v.ReviewStatus != "approved" {
			return shared.ErrBadRequest
		}
		v.Online = in.Online
		return nil
	})
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "服务者不存在")
		return
	}
	shared.OK(w, r, p)
}
