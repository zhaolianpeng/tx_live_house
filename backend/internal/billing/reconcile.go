package billing

import (
	"net/http"
	"sort"
	"strings"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// 资金对账自检（v3.25）
//
// 前面的版本一直在「把账记对」：复式流水只追加、金币账本确定性主键幂等、
// 券与订单原子绑定、结算与退款各走自己的幂等分支。但**记对不等于证明对**——
// 一旦某次改动漏了一条流水、某次重试多加了一笔、某个并发分支写坏了余额，
// 现有的接口都会「看起来正常」：余额还在、订单还在、页面照常渲染。
// 这类错误只有在被人发现时才会暴露，而那时通常已经错了很久。
//
// 因此本文件把「账对不对」变成一次可执行的机器判断，四组不变量：
//
//  ① **订单 ↔ 资金流水**：一笔订单的流水合计必须与订单状态和金额自洽
//     （冻结 = 到期收款 = 分账 + 手续费 + 未消耗退回；退款单 = 退款额）；
//  ② **金币账户 ↔ 金币流水**：余额是流水累加的物化视图，四个累计计数器
//     必须等于对应类型的加总；
//  ③ **券 ↔ 订单**：已核销的券必须挂在真实订单上、金额不超过面额；
//     订单用了券则券必须存在且已被核销；未核销的券不得残留订单号；
//  ④ **充值单 ↔ 金币入账**：已支付的充值单必须有且只有一笔对应入账。
//
// 输出不是「通过/不通过」两个字节，而是**可定位到单号的差异列表**：
// 知道错了但不知道错在哪，等于还是要人肉翻库。
//
// 立场：本接口只读，不修数据。对账发现差异时的正确动作是人工核账，
// 自动「修正」会把证据擦掉——那比差异本身更危险。
// ---------------------------------------------------------------------------

const reconcileIssueLimit = 200

// channelGapLookbackDays 是「缺对账单」的回看窗口：
// 只查最近 30 天——系统上线前的历史数据本来就没有核销批次，全量回看只会刷屏。
const channelGapLookbackDays = 30

type reconcileIssue struct {
	Code   string `json:"code"`
	Ref    string `json:"ref"`
	Detail string `json:"detail"`
}

// reconState 是一笔订单的流水聚合，避免在规则里反复求和。
type reconOrderLedger struct {
	freeze    int
	collected int // in + coin_redeem
	coupon    int
	platform  int
	payout    int
	refund    int
}

func (s *Service) reconcile(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "资金对账只对内网服务开放")
		return
	}
	shared.OK(w, r, s.reconcileReport(r))
}

// reconcileReport 计算对账报告。GET /internal/reconcile 只读返回；
// POST /internal/reconcile（v3.28）在返回前把差异同步进处置台账——
// 分成两个动词是因为「只读」是本文件写进文档的立场：GET 必须保持纯读，
// 写台账的动作必须由显式的 POST 触发，否则一次查看就是一次写库。
func (s *Service) reconcileReport(r *http.Request) map[string]any {
	var issues []reconcileIssue
	add := func(code, ref, detail string) {
		if len(issues) < reconcileIssueLimit {
			issues = append(issues, reconcileIssue{Code: code, Ref: ref, Detail: detail})
		}
	}

	// v3.26 分片：since/until 按自然日过滤（含端点），不传即全量。
	// 日对账只回答「当日新增的订单与流水是否自洽」——余额是全时点视图，
	// 按日切片无法与流水累加比较，所以窗口模式下主动跳过账户聚合校验，
	// 而不是给出一个必然对不上的数字（假告警比不检查更糟）。
	since, until := strings.TrimSpace(r.URL.Query().Get("since")), strings.TrimSpace(r.URL.Query().Get("until"))
	windowed := since != "" || until != ""
	inWindow := func(createdAt string) bool {
		if !windowed {
			return true
		}
		day := createdAt
		if len(day) > 10 {
			day = day[:10]
		}
		if day == "" {
			return false
		}
		if since != "" && day < since {
			return false
		}
		if until != "" && day > until {
			return false
		}
		return true
	}

	allOrders := s.orders.List()
	orders := make([]shared.Order, 0, len(allOrders))
	for _, o := range allOrders {
		if inWindow(o.CreatedAt) {
			orders = append(orders, o)
		}
	}
	orderByID := make(map[string]shared.Order, len(orders))
	for _, o := range orders {
		orderByID[o.ID] = o
	}

	// ---- ① 订单 ↔ 资金流水 ----
	ledgerSum := map[string]*reconOrderLedger{}
	refundsByOrder := map[string]int{}
	allEntries := s.ledger.List()
	entries := make([]shared.LedgerEntry, 0, len(allEntries))
	for _, e := range allEntries {
		// 流水按订单归属裁剪：窗口模式下只保留窗口内订单的流水，
		// 否则「昨天的单 + 今天的流水」会互相冒充孤儿。
		if _, ok := orderByID[e.OrderID]; ok || !windowed {
			entries = append(entries, e)
		}
	}
	for _, e := range entries {
		agg := ledgerSum[e.OrderID]
		if agg == nil {
			agg = &reconOrderLedger{}
			ledgerSum[e.OrderID] = agg
		}
		switch e.Direction {
		case "freeze":
			agg.freeze += e.AmountFen
		case "in", "coin_redeem":
			agg.collected += e.AmountFen
		case "coupon_discount":
			agg.coupon += e.AmountFen
		case "platform_fee":
			agg.platform += e.AmountFen
		case "payout":
			agg.payout += e.AmountFen
		case "refund":
			agg.refund += e.AmountFen
			refundsByOrder[e.OrderID] += e.AmountFen
		}
	}

	for _, o := range orders {
		agg := ledgerSum[o.ID]
		if agg == nil {
			agg = &reconOrderLedger{}
		}
		switch o.Kind {
		case "coin_recharge":
			// 充值单由 coinRecharge 直接建单，**没有冻结流水**（钱还没收），
			// 只有支付确认时的一笔现金流入。若这里出现冻结流水，说明存在
			// 第二条建单路径——那属于需要人工确认的结构性变化，先报出来。
			if agg.freeze != 0 {
				add("recharge_unexpected_freeze", o.ID,
					"充值单出现冻结流水 "+itoa(agg.freeze)+"（充值不应走冻结）")
			}
			if o.State == "paid" || o.State == "settled" {
				if agg.collected != o.AmountFen {
					add("recharge_not_collected", o.ID, "现金流入 "+itoa(agg.collected)+" ≠ 充值额 "+itoa(o.AmountFen))
				}
			}
		case "coin_refund":
			// 余额退现单：只有一笔退款流水，没有冻结（钱不是新收的）。
			if o.State == "refunded" && agg.refund != o.AmountFen {
				add("coin_refund_mismatch", o.ID, "退款流水 "+itoa(agg.refund)+" ≠ 退现额 "+itoa(o.AmountFen))
			}
		default:
			// 注意「订单额 + 退款 = 冻结额」只在**部分消耗结算**时成立：
			// settle 会改写 AmountFen 为实耗，差额记退款。全额退款时 AmountFen
			// 并未被改写，若仍套这个等式就成了「5500 + 5500 ≠ 5500」——
			// 对账规则写错会制造假告警，而假告警会训练人忽略真告警。
			switch o.State {
			case "settled":
				if agg.freeze != 0 && o.AmountFen+agg.refund != agg.freeze {
					add("order_balance_mismatch", o.ID,
						"结算额 "+itoa(o.AmountFen)+" + 未消耗退回 "+itoa(agg.refund)+" ≠ 冻结 "+itoa(agg.freeze))
				}
			case "refunded":
				if agg.freeze != 0 && o.AmountFen != agg.freeze {
					add("order_amount_mismatch", o.ID,
						"订单额 "+itoa(o.AmountFen)+" ≠ 冻结 "+itoa(agg.freeze))
				}
			case "paid":
				if agg.freeze != 0 && o.AmountFen != agg.freeze {
					add("order_amount_mismatch", o.ID,
						"订单额 "+itoa(o.AmountFen)+" ≠ 冻结 "+itoa(agg.freeze))
				}
			}
			switch o.State {
			case "frozen":
				if agg.collected != 0 || agg.refund != 0 {
					add("frozen_order_has_money", o.ID,
						"未支付订单出现收款/退款流水："+itoa(agg.collected)+"/"+itoa(agg.refund))
				}
			case "paid":
				if agg.collected != agg.freeze {
					add("paid_order_not_collected", o.ID,
						"已支付订单收款 "+itoa(agg.collected)+" ≠ 冻结 "+itoa(agg.freeze))
				}
			case "settled":
				if agg.platform+agg.payout != o.AmountFen {
					add("settled_order_split_mismatch", o.ID,
						"分账 "+itoa(agg.platform)+"+"+itoa(agg.payout)+" ≠ 结算额 "+itoa(o.AmountFen))
				}
				if agg.collected != agg.freeze {
					add("settled_order_not_collected", o.ID,
						"已结算订单收款 "+itoa(agg.collected)+" ≠ 冻结 "+itoa(agg.freeze))
				}
			case "refunded":
				if agg.refund != agg.freeze {
					add("refunded_order_mismatch", o.ID,
						"退款 "+itoa(agg.refund)+" ≠ 冻结 "+itoa(agg.freeze))
				}
			}
			if agg.coupon != o.DiscountFen {
				add("order_coupon_mismatch", o.ID,
					"券抵扣流水 "+itoa(agg.coupon)+" ≠ 订单抵扣 "+itoa(o.DiscountFen))
			}
		}
	}
	// 反向：有流水但订单不存在（订单被删或流水串号），资金线索断裂。
	// 窗口模式下不做这个判断：窗口外的订单本来就不在集合里，会全是假孤儿。
	if !windowed {
		for orderID := range ledgerSum {
			if _, ok := orderByID[orderID]; !ok {
				add("orphan_ledger", orderID, "流水挂在不存在订单上")
			}
		}
	}

	// ---- ② 金币账户 ↔ 金币流水 ----
	type coinAgg struct {
		balance   int
		recharged int
		spent     int
		refunded  int
		entries   int
	}
	coinByUser := map[string]*coinAgg{}
	allCoinEntries := s.coinLedger.List()
	coinEntries := make([]shared.CoinEntry, 0, len(allCoinEntries))
	for _, e := range allCoinEntries {
		if inWindow(e.CreatedAt) {
			coinEntries = append(coinEntries, e)
		}
	}
	for _, e := range coinEntries {
		agg := coinByUser[e.UserID]
		if agg == nil {
			agg = &coinAgg{}
			coinByUser[e.UserID] = agg
		}
		agg.entries++
		if e.Direction == "in" {
			agg.balance += e.Coins
		} else {
			agg.balance -= e.Coins
		}
		switch e.Kind {
		case "recharge":
			if e.Direction == "in" {
				agg.recharged += e.Coins
			}
		case "spend":
			if e.Direction == "out" {
				agg.spent += e.Coins
			}
		case "balance_refund":
			if e.Direction == "out" {
				agg.refunded += e.Coins
			}
		}
	}
	if !windowed {
		for _, acc := range s.accounts.List() {
			agg := coinByUser[acc.UserID]
			if agg == nil {
				agg = &coinAgg{}
			}
			if acc.Balance != agg.balance {
				add("coin_balance_mismatch", acc.UserID,
					"账户余额 "+itoa(acc.Balance)+" ≠ 流水累加 "+itoa(agg.balance)+"（"+itoa(agg.entries)+" 条）")
			}
			if acc.TotalRecharged != agg.recharged {
				add("coin_recharged_mismatch", acc.UserID,
					"累计充值 "+itoa(acc.TotalRecharged)+" ≠ 充值流水 "+itoa(agg.recharged))
			}
			if acc.TotalSpent != agg.spent {
				add("coin_spent_mismatch", acc.UserID,
					"累计消费 "+itoa(acc.TotalSpent)+" ≠ 消费流水 "+itoa(agg.spent))
			}
			if acc.TotalRefunded != agg.refunded {
				add("coin_refunded_mismatch", acc.UserID,
					"累计退现 "+itoa(acc.TotalRefunded)+" ≠ 退现流水 "+itoa(agg.refunded))
			}
			// 余额必须非负：负数意味着扣减绕过了余额校验。
			if acc.Balance < 0 {
				add("coin_negative_balance", acc.UserID, "余额为负："+itoa(acc.Balance))
			}
		}
		for uid := range coinByUser {
			if _, ok := s.accounts.Get(uid); !ok {
				add("orphan_coin_ledger", uid, "金币流水存在但账户不存在")
			}
		}
	}

	// ---- ③ 券 ↔ 订单 ----
	for _, c := range s.coupons.Find(func(c shared.Coupon) bool { return inWindow(c.CreatedAt) }) {
		switch c.Status {
		case "used":
			o, ok := orderByID[c.UsedOrderID]
			if c.UsedOrderID == "" || c.UsedOrderID == "pending" || !ok {
				add("coupon_used_without_order", c.ID,
					"已核销券未挂到真实订单："+c.UsedOrderID)
				continue
			}
			if o.CouponID != c.ID {
				add("coupon_order_link_mismatch", c.ID,
					"券记录订单 "+c.UsedOrderID+"，但该订单记的券是 "+o.CouponID)
			}
			if o.DiscountFen <= 0 || o.DiscountFen > c.AmountFen {
				add("coupon_discount_out_of_range", c.ID,
					"订单抵扣 "+itoa(o.DiscountFen)+" 不在 (0, 面额 "+itoa(c.AmountFen)+"] 内")
			}
		case "active":
			if c.UsedOrderID != "" {
				add("coupon_active_has_order", c.ID, "可用券残留订单号："+c.UsedOrderID)
			}
		}
	}
	for _, o := range orders {
		if o.CouponID == "" {
			continue
		}
		c, ok := s.coupons.Get(o.CouponID)
		if !ok {
			add("order_coupon_missing", o.ID, "订单引用的券不存在："+o.CouponID)
			continue
		}
		if o.State == "refunded" {
			// 服务没有发生 → 券退回可用。订单仍保留 coupon_id 作为审计线索
			//（「这单本来用了券」是事实），券回到 active 是**设计**而不是不一致。
			if c.Status == "used" && c.UsedOrderID == o.ID {
				add("refunded_order_coupon_still_used", o.ID,
					"已退款订单的券未退回：券 "+c.ID+" 仍为 used")
			}
			continue
		}
		if c.Status != "used" || c.UsedOrderID != o.ID {
			add("order_coupon_not_consumed", o.ID,
				"订单用了券 "+o.CouponID+"，但券状态为 "+c.Status+"、挂单 "+c.UsedOrderID)
		}
	}

	// ---- ④ 充值单 ↔ 金币入账 ----
	creditByRef := map[string]int{}
	for _, e := range allCoinEntries {
		if e.Kind == "recharge" {
			creditByRef[e.Ref]++
		}
	}
	for _, o := range orders {
		if o.Kind != "coin_recharge" || (o.State != "paid" && o.State != "settled") {
			continue
		}
		if creditByRef[o.ID] != 1 {
			add("recharge_credit_missing", o.ID,
				"已支付充值单的金币入账笔数 "+itoa(creditByRef[o.ID])+"（应为 1）")
		}
	}

	// ---- ⑤ 资金任务队列（session 侧，v3.27 并入）----
	//
	// v3.25 的诚实边界之一：对账只覆盖 billing 域，session 侧「结算 / 退款」
	// 幂等任务队列的死信没有并入——而 **dead 意味着资金动作永久失败**
	// （退款没退出去、结算没结出去），只看订单流水是发现不了的：
	// 流水在投递失败的那一刻根本没写。这里跨服务拉一次队列快照；
	// session 不可达时**降级为覆盖面说明**，不伪造差异也不假装检查过。
	coverage := map[string]any{"session_money_jobs": "skipped_window"}
	var advisories []reconcileIssue
	addAdvisory := func(code, ref, detail string) {
		// advisory 与 issue 的区别：issue = 账本不一致（ok=false）；
		// advisory = 流程缺口（账可能是平的，但该做的检查没做）。
		// 不翻转 ok，避免周末 / 节假日把值班人员全部叫醒——但脚本 --strict 时算失败。
		if len(advisories) < reconcileIssueLimit {
			advisories = append(advisories, reconcileIssue{Code: code, Ref: ref, Detail: detail})
		}
	}
	if !windowed {
		coverage["session_money_jobs"] = "unreachable"
		var mj struct {
			Total   int               `json:"total"`
			Pending int               `json:"pending"`
			Done    int               `json:"done"`
			Dead    int               `json:"dead"`
			Items   []shared.MoneyJob `json:"items"`
		}
		if err := shared.Call(r.Context(), "session", http.MethodGet, "/internal/money-jobs", nil, &mj); err == nil {
			coverage["session_money_jobs"] = "ok"
			coverage["money_jobs"] = map[string]int{
				"total": mj.Total, "pending": mj.Pending, "done": mj.Done, "dead": mj.Dead,
			}
			for _, j := range mj.Items {
				switch j.State {
				case "dead":
					// 死信不是「稍后重试」，是「资金动作丢失」：必须翻 ok。
					add("money_job_dead", j.ID,
						jobName(j)+" 已死信（尝试 "+itoa(j.Attempts)+" 次）："+j.LastError+
							" —— 结算/退款永久失败，需人工重放或冲正")
				case "pending":
					if moneyJobStale(j) {
						addAdvisory("money_job_backlog", j.ID,
							jobName(j)+" 滞留未投递（创建于 "+j.CreatedAt+"，下次投递 "+j.NextAt+
								"）—— 投递器（sweep）可能未运行")
					}
				}
			}
		}

		// ---- ⑥ 渠道对账时效（v3.27）----
		//
		// v3.26 的诚实边界之二：「没导入对账单」本身不会产生任何告警——
		// 对账流程悄悄停了，四组不变量依然每天全绿。这里按「本地有渠道收款的日期」
		// 反查核销批次：有收款但没核销 → T+1 文件漏导或流程中断。
		// 用收款日期而不是日历日判断：周末没收款就不该报「缺对账单」。
		batchDays := map[string]bool{}
		for _, b := range s.channelBatches.List() {
			batchDays[b.Date] = true
		}
		paidDays := map[string]int{}
		today := todayDate()
		cutoff := time.Now().AddDate(0, 0, -channelGapLookbackDays).Format("2006-01-02")
		for _, o := range s.orders.List() {
			if o.TradeNo == "" || o.Channel == "" || o.Channel == "pending" || o.Channel == "coins" {
				continue
			}
			if o.State != "paid" && o.State != "settled" {
				continue
			}
			day := o.PaidAt
			if len(day) > 10 {
				day = day[:10]
			}
			// 当天的 T+1 文件本来就没到，不算缺口；只看窗口内的历史日期。
			if day == "" || day == today || day < cutoff {
				continue
			}
			paidDays[day]++
		}
		gapDays := make([]string, 0, len(paidDays))
		for d := range paidDays {
			if !batchDays[d] {
				gapDays = append(gapDays, d)
			}
		}
		sort.Strings(gapDays)
		for _, d := range gapDays {
			addAdvisory("channel_statement_gap", d,
				itoa(paidDays[d])+" 笔本地收款发生在 "+d+"，但没有任何该日期的渠道核销批次"+
					" —— T+1 对账单漏导或对账流程中断，账平不代表查过")
		}
	}

	// ---- 汇总 ----
	byCode := map[string]int{}
	for _, is := range issues {
		byCode[is.Code]++
	}
	codes := make([]string, 0, len(byCode))
	for c := range byCode {
		codes = append(codes, c)
	}
	sort.Strings(codes)
	return map[string]any{
		"ok":          len(issues) == 0,
		"issues":      issues,
		"issue_count": len(issues),
		"truncated":   len(issues) >= reconcileIssueLimit,
		"by_code":     byCode,
		"codes":       codes,
		// advisory = 流程缺口（如 T+1 对账单漏导、任务滞留）：账可能仍是平的，
		// 但「该做的检查没做」。不并入 ok，避免把「账错了」和「没去查」混成一档。
		"advisories":     advisories,
		"advisory_count": len(advisories),
		"coverage":       coverage,
		"window":         map[string]any{"since": since, "until": until, "windowed": windowed},
		"checked": map[string]int{
			"orders": len(orders), "ledger": len(entries),
			"coin_accounts": s.accounts.Count(), "coin_entries": len(coinEntries),
			"coupons": s.coupons.Count(),
		},
		"invariants": []string{
			"订单金额 + 已退款 = 冻结额（结算改额后仍成立）",
			"已支付订单的收款流水 = 冻结额（in 与 coin_redeem 都算收款）",
			"已结算订单的分账 + 平台服务费 = 结算额",
			"已退款订单的退款流水 = 冻结额",
			"券抵扣流水 = 订单 discount_fen",
			"金币账户余额 = 流水 in − out；三个累计计数器 = 对应类型加总",
			"已核销券必须挂在真实订单上，且抵扣额不超过面额",
			"已支付充值单有且只有一笔金币入账",
		},
		"note": "issues = 账本不一致（ok=false）；advisories = 流程缺口（--strict 时算失败）。" +
			"只读校验，不修数据：发现差异应人工核账，自动「修正」会把证据擦掉。" +
			"POST 本端点可把差异同步进处置台账（见 v3.28）",
	}
}

// jobName 是资金任务的简述，给差异明细用（人先看到是什么钱，再去看单号）。
func jobName(j shared.MoneyJob) string {
	name := "结算"
	if j.Kind == "refund" {
		name = "退款"
	}
	detail := name + "任务 " + j.ID + "（订单 " + j.OrderID
	if j.AmountFen > 0 {
		detail += "，" + itoa(j.AmountFen) + " 分"
	}
	return detail + "）"
}

// moneyJobStale 判断 pending 任务是否滞留：创建超过 15 分钟仍未投递成功，
// 大概率是投递器（sweep）没在跑，而不是正常的重试退避。
func moneyJobStale(j shared.MoneyJob) bool {
	t, err := time.Parse(time.RFC3339, j.CreatedAt)
	if err != nil {
		return false
	}
	return time.Since(t) > 15*time.Minute
}
