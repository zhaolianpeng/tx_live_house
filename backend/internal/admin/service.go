package admin

import (
	"net/http"
	"sync"

	"liveplatform/internal/shared"
)

// admin-svc 是管理端 BFF：聚合各域数据并统一收敛处置动作，保证所有操作留痕。
type Service struct{}

func New() *Service { return &Service{} }

// Register 挂载管理端路由。v3.71 起全部 /api/v1/admin/* 由 shared.AdminOnly
// 整体包住：此前这些处理函数自身没有任何身份判断，安全边界完全取决于
// 「路由挂在哪、网关有没有拦」这一层；网关的角色闸门仍在，这里是第二层。
// 只读合规说明（/api/v1/compliance）对所有角色开放，不经过闸门。
func (s *Service) Register(mux *http.ServeMux) {
	inner := http.NewServeMux()
	s.register(inner)
	mux.Handle("/api/v1/admin/", shared.AdminOnly(inner))
	mux.HandleFunc("GET /api/v1/compliance", s.compliance)
}

func (s *Service) register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/admin/dashboard", s.dashboard)
	mux.HandleFunc("GET /api/v1/admin/reviews", s.reviews)
	mux.HandleFunc("POST /api/v1/admin/reviews/{id}", s.decideReview)
	mux.HandleFunc("GET /api/v1/admin/patrol", s.patrol)
	mux.HandleFunc("GET /api/v1/admin/live", s.live)
	mux.HandleFunc("POST /api/v1/admin/broadcasts/{id}/force-close", s.forceClose)
	mux.HandleFunc("GET /api/v1/admin/audit", s.audit)
	mux.HandleFunc("GET /api/v1/admin/compliance", s.compliance)
	mux.HandleFunc("POST /api/v1/admin/ban", s.ban)
	mux.HandleFunc("POST /api/v1/admin/terminate", s.terminate)
	// v3.30 下线 POST /api/v1/admin/simulate-scan（演示用机审回调模拟）：
	// 「命中即断流」链路的验证改由冒烟直连 safety-svc 的
	// /internal/safety/scan-callback（内网令牌），管理端不再暴露测试触发器。
	mux.HandleFunc("POST /api/v1/admin/blacklist", s.blacklist)
	// 作品集审核（v2.2）
	mux.HandleFunc("GET /api/v1/admin/portfolios", s.pendingPortfolios)
	mux.HandleFunc("POST /api/v1/admin/portfolios/{id}/review", s.reviewPortfolio)
	// 登录防护（v3.4）：查看被锁账号、人工解除锁定
	mux.HandleFunc("GET /api/v1/admin/login-guard", s.loginGuard)
	mux.HandleFunc("POST /api/v1/admin/login-guard/unlock", s.unlockLoginGuard)
	// v3.15 摘要重封批处理：把 plain/stale 主动收敛为当前活跃密钥（转发 user-svc）。
	mux.HandleFunc("POST /api/v1/admin/password-reseal", s.resealPasswords)
	// v3.43 管理员兜底：恢复码用尽 + 设备丢失的用户，核实身份后停用 MFA。
	mux.HandleFunc("POST /api/v1/admin/users/{id}/mfa-disable", s.disableUserMFA)
	// v3.16 重封进度观测：三个维度（口令 / 已绑定 MFA / 未确认绑定）的计数
	// 与 old_key_removable。运营在控制台就能看到「现在能不能删旧钥匙」，
	// 不用登录服务器去读内部端点。
	mux.HandleFunc("GET /api/v1/admin/password-sealing", s.passwordSealing)
	// v3.22 履约质量：把 v3.20/v3.21 记录下来的取消与改期按服务者聚合，
	// 让「谁在反复放鸽子」从翻审计变成一张可排序的表。
	mux.HandleFunc("GET /api/v1/admin/fulfillment", s.fulfillment)
	// v3.23 金币与连线榜：只读聚合，不写审计（不改状态）。
	mux.HandleFunc("GET /api/v1/admin/coins", s.coins)
	// v3.24：权益券口径与「红线 → 替代方案 → 实现位置」对照表。
	// 对照表以代码为准，评审时可直接按表上的接口逐条验证。
	mux.HandleFunc("GET /api/v1/admin/coupons", s.coupons)
	mux.HandleFunc("GET /api/v1/admin/redline", s.redline)
	// v3.25：资金对账自检（订单↔流水、金币账户↔流水、券↔订单、充值↔入账）。
	mux.HandleFunc("GET /api/v1/admin/reconcile", s.reconcile)
	// v3.26：渠道对账（T+1）。本地自洽 ≠ 与渠道一致，必须拿持牌机构的对账单核销。
	// 导入是「记录结论」——只写对账批次，不动订单与流水。
	mux.HandleFunc("GET /api/v1/admin/reconcile/channel", s.reconcileChannelList)
	mux.HandleFunc("GET /api/v1/admin/reconcile/channel/{id}", s.reconcileChannelDetail)
	mux.HandleFunc("POST /api/v1/admin/reconcile/channel/import", s.reconcileChannelImport)
	// v3.28：差异处置台账。同步是显式动作（保持「查看纯读」）；处置必须署名 + 依据。
	mux.HandleFunc("GET /api/v1/admin/reconcile/findings", s.reconcileFindings)
	mux.HandleFunc("POST /api/v1/admin/reconcile/sync", s.reconcileSync)
	mux.HandleFunc("POST /api/v1/admin/reconcile/findings/{id}/resolve", s.resolveFinding)
	// v3.29：告警台账（资金域告警事件流 + webhook 外推结果，失败可见）。
	mux.HandleFunc("GET /api/v1/admin/alerts", s.alertsList)
	// v3.33：私有衣橱照片的人工审核（会话内可见，不进公开域）。
	mux.HandleFunc("GET /api/v1/admin/wardrobe-images/pending", s.pendingWardrobeImages)
	mux.HandleFunc("POST /api/v1/admin/wardrobe-images/{id}/review", s.reviewWardrobeImage)
	mux.HandleFunc("GET /api/v1/admin/wardrobe-images/{id}/file", s.wardrobeImageFile)
}

type aggregate struct {
	mu   sync.Mutex
	data map[string]any
}

func (a *aggregate) set(k string, v any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.data[k] = v
}

func (s *Service) dashboard(w http.ResponseWriter, r *http.Request) {
	agg := &aggregate{data: map[string]any{}}
	var wg sync.WaitGroup
	fetch := func(key, service, path string) {
		defer wg.Done()
		var out any
		if err := shared.Get(r.Context(), service, path, &out); err != nil {
			agg.set(key, map[string]any{"error": err.Error()})
			return
		}
		agg.set(key, out)
	}
	targets := [][3]string{
		{"sessions", "session", "/internal/dashboard"},
		{"safety", "safety", "/internal/dashboard"},
		{"billing", "billing", "/internal/dashboard"},
		{"signaling", "signaling", "/internal/dashboard"},
		{"providers", "provider", "/internal/providers"},
		{"audit", "risk", "/api/v1/risk/audit-log"},
	}
	for _, t := range targets {
		wg.Add(1)
		go fetch(t[0], t[1], t[2])
	}
	wg.Wait()
	shared.OK(w, r, agg.data)
}

func (s *Service) reviews(w http.ResponseWriter, r *http.Request) {
	var out map[string]any
	if err := shared.Get(r.Context(), "provider", "/internal/providers", &out); err != nil {
		shared.Fail(w, r, http.StatusBadGateway, err.Error())
		return
	}
	shared.OK(w, r, out)
}

func (s *Service) decideReview(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	var out any
	if err := shared.Post(r.Context(), "provider", "/api/v1/providers/"+r.PathValue("id")+"/review", in, &out); err != nil {
		shared.Fail(w, r, http.StatusBadGateway, err.Error())
		return
	}
	actor, _, _ := shared.Identity(r)
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": actor, "action": "admin.provider.review", "target": r.PathValue("id"), "payload": in.Decision + ":" + in.Reason,
	}, nil)
	shared.OK(w, r, out)
}

func (s *Service) patrol(w http.ResponseWriter, r *http.Request) {
	agg := &aggregate{data: map[string]any{}}
	var wg sync.WaitGroup
	for _, t := range [][3]string{
		{"sessions", "session", "/internal/sessions"},
		{"cases", "safety", "/api/v1/safety/cases"},
		{"tasks", "safety", "/api/v1/safety/tasks"},
		{"evidence", "safety", "/api/v1/safety/evidence"},
		{"rules", "risk", "/api/v1/risk/rules"},
	} {
		wg.Add(1)
		go func(key, service, path string) {
			defer wg.Done()
			var out any
			if err := shared.Get(r.Context(), service, path, &out); err != nil {
				agg.set(key, map[string]any{"error": err.Error()})
				return
			}
			agg.set(key, out)
		}(t[0], t[1], t[2])
	}
	wg.Wait()
	shared.OK(w, r, agg.data)
}

func (s *Service) audit(w http.ResponseWriter, r *http.Request) {
	var out any
	if err := shared.Get(r.Context(), "risk", "/api/v1/risk/audit-log", &out); err != nil {
		shared.Fail(w, r, http.StatusBadGateway, err.Error())
		return
	}
	shared.OK(w, r, out)
}

func (s *Service) compliance(w http.ResponseWriter, r *http.Request) {
	shared.OK(w, r, map[string]any{
		"inspection_mode":  "full_scan",
		"terminate_policy": "命中涉黄低俗 / 赌博引流 / high 及以上等级立即断流并留证",
		// v3.23：金币以「单用途预付」形态存在（1 元 = 10 金币，不可提现/转让，
		// 余额可原路退现），因此 fund_model 不能再写「无虚拟币」——那是假的。
		// 但提现、转让、返利、用户侧排行仍然一条都不做。
		"fund_model":  "单用途预付金币（1 元 = 10 金币，仅用于一对一连线；不可提现/转让/赠送，未消费余额可原路退现）+ 人民币直付订单",
		"media_model": "公开作品集仅文字；私有衣橱照片仅在会话内、重编码剥离元数据、默认 pending、人工审核通过后仅本会话双方可见，不进公开主页、不跨会话画像、不做机审承诺",
		"removed_features": []string{
			"私密陪伴与挑逗类目", "赌博与抽奖玩法", "虚拟币提现/转让/赠送", "用户侧充值与消费排行榜",
			"邀请返现与多级佣金", "充值返利与赠送金币", "可回放的私密录屏", "检测但不封禁的巡查策略",
		},
		"controls": []string{
			"实名与成年人准入", "服务者资质人工审核", "建会话前置风控", "单笔与单日消费上限",
			"全量内容抽检", "机审+人审双通道", "证据哈希链与最短保留期", "管理员操作 append-only 审计",
			"网关+领域双重角色隔离（仅主播端可开播）", "用户端摄像头显式选择并留痕",
			"付费邀请拒麦/超时/撤回原路退款", "开播不公开推流，接麦后才创建媒体房间",
			"私有衣橱照片人工审核前置（pending 不可下载，通过后仅会话双方）", "需求推荐不按消费/收藏/外貌/性别排序",
		},
		"role_model": map[string]any{
			"user":        []string{"浏览开播场次", "付费邀请连麦", "撤回邀请", "连麦后自选本地摄像头", "提交/删除本人会话内衣橱照片"},
			"provider":    []string{"主动开播", "关播", "接麦", "拒麦", "查看本会话已审衣橱照片"},
			"admin":       []string{"看图复核私有衣橱照片", "资质与作品集审核", "强制断流与审计校验"},
			"enforced_by": []string{"gateway.requiredRole", "session.requireRole"},
		},
	})
}

func (s *Service) ban(w http.ResponseWriter, r *http.Request) {
	var in struct {
		UserID string `json:"user_id"`
		Reason string `json:"reason"`
		Unban  bool   `json:"unban"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	action := "ban"
	if in.Unban {
		action = "unban"
	}
	var out any
	if err := shared.Post(r.Context(), "user", "/api/v1/users/"+in.UserID+"/"+action, map[string]any{"reason": in.Reason}, &out); err != nil {
		shared.Fail(w, r, http.StatusBadGateway, err.Error())
		return
	}
	shared.OK(w, r, out)
}

func (s *Service) terminate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		SessionID string `json:"session_id"`
		Reason    string `json:"reason"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	var out any
	if err := shared.Post(r.Context(), "session", "/internal/sessions/"+in.SessionID+"/terminate", map[string]any{"reason": in.Reason}, &out); err != nil {
		shared.Fail(w, r, http.StatusBadGateway, err.Error())
		return
	}
	shared.OK(w, r, out)
}

func (s *Service) blacklist(w http.ResponseWriter, r *http.Request) {
	var in struct {
		UserID string `json:"user_id"`
		Reason string `json:"reason"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	var out any
	if err := shared.Post(r.Context(), "risk", "/api/v1/risk/blacklist", in, &out); err != nil {
		shared.Fail(w, r, http.StatusBadGateway, err.Error())
		return
	}
	shared.OK(w, r, out)
}
