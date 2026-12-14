package admin

import (
	"net/http"

	"liveplatform/internal/shared"
)

// coupons 是权益券的管理端口径（v3.24）。
//
// 券是平台营销成本：发出去多少、真正抵掉多少、未核销面额还有多少，
// 必须能算清楚，否则补贴失控也没人发现。口径与券表同源（billing-svc），
// 不在管理端二次计算。
func (s *Service) coupons(w http.ResponseWriter, r *http.Request) {
	var out map[string]any
	if err := shared.Get(r.Context(), "billing", "/internal/coupons/overview", &out); err != nil {
		shared.Fail(w, r, http.StatusBadGateway, err.Error())
		return
	}
	shared.OK(w, r, out)
}

// redlineRow 是红线对照表的一行：原要素 → 本工程处理 → 替代实现 → 实现位置。
//
// 这张表与 docs/compliance.md §2 同源，但**以代码为准**：文档会过期，
// 而接口不会。每一步「替代实现」都指向一个可调用的接口或一条控制点，
// 这样评审时不必相信文档，直接点着看即可。
type redlineRow struct {
	Item        string   `json:"item"`
	Handling    string   `json:"handling"`
	Replacement string   `json:"replacement"`
	Endpoints   []string `json:"endpoints"`
	Controls    []string `json:"controls"`
	Verified    string   `json:"verified"`
}

// redline 返回 14 条红线及其替代方案（只读，不写审计）。
func (s *Service) redline(w http.ResponseWriter, r *http.Request) {
	rows := []redlineRow{
		{
			Item: "私密视频挑逗、外貌导向选人", Handling: "删除",
			Replacement: "服务者按专业类目、资质、评分展示；无性别/外貌/陪伴类筛选字段",
			Endpoints:   []string{"GET /api/v1/providers?q=&category=", "GET /api/v1/providers/{id}", "POST /api/v1/providers/recommend"},
			Controls:    []string{"控制点 28（类目收敛为穿搭/情感/关系）", "控制点 21（搜索与收藏不引入违规导向）"},
			Verified:    "大厅与主页只按评分/单价/服务次数排序；需求推荐按受控主题而非外貌/消费，类目为受控清单",
		},
		{
			Item: "赌博类游戏、抽奖", Handling: "删除",
			Replacement: "无下注、无概率、无开箱；改为**确定性权益券**（新客券注册即得、邀请券好友首单后发、关怀券按工单发）",
			Endpoints:   []string{"GET /api/v1/coupons", "POST /api/v1/coupons/welcome", "GET /api/v1/admin/coupons"},
			Controls:    []string{"控制点 73（券面额固定、发放确定性、无随机）"},
			Verified:    "券面额与发放条件写死在服务端常量，前端无法传入随机结果或面额",
		},
		{
			Item: "1:10 虚拟币充值", Handling: "受限回归（v3.23）",
			Replacement: "单用途预付金币：仅用于一对一连线，不可提现/转让/赠送/兑换现金，未消费余额可原路退现，单笔 ≤500 元、余额 ≤1 万金币，严格 1:10 无返利",
			Endpoints:   []string{"GET /api/v1/coins", "POST /api/v1/coins/recharge", "POST /api/v1/coins/refund"},
			Controls:    []string{"控制点 72（单用途预付 + 余额可退 + 上限）"},
			Verified:    "全部档位 coins×10 == fen 有单测断言；无任何「金币→人民币」的代码路径",
		},
		{
			Item: "用户/主播双向提现、资金池", Handling: "删除",
			Replacement: "用户侧只有**余额原路退回**（退给原支付渠道，不是提现到钱包）；主播侧只做**对公结算单 + 开票申请**，平台内不留可提现余额",
			Endpoints:   []string{"POST /api/v1/coins/refund", "GET /api/v1/provider/settlements", "POST /api/v1/provider/settlements/{period}/invoice"},
			Controls:    []string{"控制点 74（无提现接口、对公结算）"},
			Verified:    "GET /api/v1/provider/withdraw 不存在（404）；结算单只能读，金额不可由前端传入",
		},
		{
			Item: "邀请返现 / 多级佣金", Handling: "删除",
			Replacement: "单层邀请 + **券奖励**：好友完成首次付费服务后双方各得 1 张邀请答谢券（10 元面额、满 30 元可用），每人每月最多 2 张；券不可提现/转让，无二级及其以上",
			Endpoints:   []string{"POST /api/v1/coupons/referral/bind", "GET /api/v1/coupons"},
			Controls:    []string{"控制点 75（单层关系 + 券而非现金 + 月度上限）"},
			Verified:    "referrals 表以被邀请人为主键（天然单层）；奖励对象只有券，无任何现金/金币入账",
		},
		{
			Item: "充值/收入排行榜", Handling: "部分保留（v3.23）",
			Replacement: "用户侧充值/消费排行永久删除（用户端调榜单 403）；只保留**供给侧**聚合（主播被连线人数、累计消费金币），公开主页只显示活跃度、不显示收入",
			Endpoints:   []string{"GET /api/v1/coins/leaderboard", "GET /api/v1/coins/providers/{id}", "GET /api/v1/admin/coins"},
			Controls:    []string{"控制点 72（榜单只对 provider/admin 开放）"},
			Verified:    "用户端读榜 403 有单测与冒烟断言；公开活跃度响应不含 income_fen",
		},
		{
			Item: "可回放的私密录屏", Handling: "删除",
			Replacement: "**服务回顾**：只保留会话元数据（时间/时长/类目/金额/评分）、话题标签与主播填写的文字小结；`recording=false`、`media=[]`，任何角色都没有回放接口；违规证据只有哈希摘要",
			Endpoints:   []string{"GET /api/v1/me/service-records", "GET /api/v1/sessions/{id}/recap"},
			Controls:    []string{"控制点 76（元数据回顾，无音视频留痕）"},
			Verified:    "recap 响应结构里没有媒体字段；证据侧只存 sha256 与最短保留期",
		},
		{
			Item: "\"检测但不完全封禁\"", Handling: "反转",
			Replacement: "全量抽检 + 命中即强制断流 + 风险升级 + 人审复核；管理端可强制关播并同步断流退款",
			Endpoints:   []string{"POST /api/v1/admin/terminate（内部转发 /internal/sessions/{id}/terminate）", "POST /api/v1/admin/broadcasts/{id}/force-close"},
			Controls:    []string{"控制点 5、18（机审+人审双通道，命中即断流）"},
			Verified:    "抽检任务在接麦时强制注册（full_scan），不允许关闭",
		},
		{
			Item: "主播身份证件裸存", Handling: "重构",
			Replacement: "实名信息脱敏存储、单独加密域、访问审计",
			Endpoints:   []string{"GET /api/v1/providers/{id}"},
			Controls:    []string{"控制点 7、8（最小必要 + 可审计）"},
			Verified:    "公开档案不含证件号；导出接口剔除实名证件字段",
		},
		{
			Item: "管理员操作日志", Handling: "强化",
			Replacement: "append-only 哈希链（seq + prev_hash/hash），可整链重算校验",
			Endpoints:   []string{"GET /api/v1/risk/audit-verify"},
			Controls:    []string{"控制点 7"},
			Verified:    "冒烟每次收口都校验整条哈希链完整性",
		},
		{
			Item: "主播随时开播、任意观众围观", Handling: "重构",
			Replacement: "开播只声明「可受邀」，不推流、不建房间、无直播广场；只有付费邀请且主播接麦后才创建一对一媒体房间",
			Endpoints:   []string{"POST /api/v1/broadcasts", "GET /api/v1/broadcasts"},
			Controls:    []string{"控制点 12"},
			Verified:    "Broadcast(live) 不含 room_id/session_id；房间在接麦后创建",
		},
		{
			Item: "预约/排队先充值、锁定余额", Handling: "重构",
			Replacement: "预约只是时间占位，不预收费、不冻结金额、不设定金；拒绝/撤回/过期自动释放时段",
			Endpoints:   []string{"POST /api/v1/bookings", "GET /api/v1/availabilities"},
			Controls:    []string{"控制点 19"},
			Verified:    "bookings 表无金额字段、不关联订单",
		},
		{
			Item: "热度榜单、收藏数驱动的推荐", Handling: "重构",
			Replacement: "收藏为用户私有数据，不参与公开排序与推荐；排序仅按评分、单价、服务次数；v3.32 需求推荐只按受控主题 + 评分 + 已审案例，不按消费额/收藏数/外貌/性别",
			Endpoints:   []string{"POST /api/v1/favorites", "GET /api/v1/providers?sort=", "POST /api/v1/providers/recommend"},
			Controls:    []string{"控制点 21", "v3.32 需求推荐合规口径"},
			Verified:    "收藏数不出现在列表响应里；排序参数只有评分/单价/次数；推荐响应带 no_consumption_ranking/no_favorites_in_ranking/no_appearance_or_gender",
		},
		{
			Item: "未审核图片进入公开域", Handling: "重构（v3.33，经确认修订控制点 32/34）",
			Replacement: "公开作品集仍只支持文字；私有衣橱照片只存会话内，重编码剥离 EXIF、默认 pending、管理员人工审核后才对本会话双方可见，不进公开主页、不跨会话复用",
			Endpoints:   []string{"POST /api/v1/sessions/{id}/wardrobe/images", "GET /api/v1/sessions/{id}/wardrobe/images/{image}/file", "GET /api/v1/admin/wardrobe-images/pending", "POST /api/v1/admin/wardrobe-images/{id}/review"},
			Controls:    []string{"控制点 32（受控类目 + 私有照片）", "控制点 34（公开主页纯文字）"},
			Verified:    "pending 下载 404 且列表清空 object_key；通过后仅会话双方可下载（private, no-store）；生产守卫禁止 UPLOAD_DIR 位于 WEB_DIST 内",
		},
	}
	shared.OK(w, r, map[string]any{
		"rows":  rows,
		"total": len(rows),
		"note": "本表由代码维护（admin-svc），与 docs/compliance.md §2 一一对应；" +
			"「实现位置」都可直接调用验证，不必以文档为准",
	})
}
