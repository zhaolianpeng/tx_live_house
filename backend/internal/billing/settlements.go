package billing

import (
	"net/http"
	"sort"
	"strconv"
	"strings"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// 服务者对公结算单（v3.24）
//
// 「主播提现」是红线：一旦主播能在平台内把收入提成现金，平台就变成支付通道，
// 沉淀资金立刻构成资金池，还会带出代收代付、二清、洗钱与个税问题。
// 合规替代不是「不给钱」，而是换一条**可审计的通道**：
//
//   · 每笔服务结算时由 billing 直接记 `payout` 流水（服务者 80%、平台 20%），
//     钱在持牌机构侧进入服务者的对公账户，**平台内不留可提现余额**；
//   · 平台只提供**对账单**（按月/按笔，可核对到订单号）与**开票申请**；
//   · 结算单是可验证的凭证链：订单 → 流水 → 结算单 → 发票，逐笔对得上。
//
// 因此本文件只有读接口与一个「开票申请」写接口，**没有提现接口**——
// 这是刻意的：探测 /api/v1/provider/withdraw 得到 404 才是这套设计的证据。
// ---------------------------------------------------------------------------

func settlementPeriod(createdAt string) string {
	if len(createdAt) >= 7 {
		return createdAt[:7]
	}
	return createdAt
}

// settlementScope 决定「谁能看谁的结算单」：
//   - 服务者：只能看自己名下的订单分账（按订单上的 provider_user_id 判定，
//     不信任前端传的 provider_id，避免拿别人的档案号读出别人的收入）；
//   - 管理员：可按 provider_id（档案号）或 provider_user_id 视角查看。
func (s *Service) settlementScope(r *http.Request) (func(shared.Order) bool, string, bool) {
	uid, role, _ := shared.Identity(r)
	q := strings.TrimSpace(r.URL.Query().Get("provider_id"))
	switch role {
	case "provider":
		if uid == "" {
			return nil, "", false
		}
		return func(o shared.Order) bool { return o.ProviderUserID == uid }, "", true
	case "admin":
		if q != "" {
			return func(o shared.Order) bool { return o.ProviderID == q }, q, true
		}
		if uid != "" {
			return func(o shared.Order) bool { return o.ProviderUserID == uid }, "", true
		}
	}
	return nil, "", false
}

type settlementRow struct {
	Period      string `json:"period"`
	OrderID     string `json:"order_id"`
	PayoutFen   int    `json:"payout_fen"`
	PlatformFen int    `json:"platform_fee_fen"`
	GrossFen    int    `json:"gross_fen"`
	CreatedAt   string `json:"created_at"`
}

// payoutRows 汇总符合范围的分账流水（direction=payout），平台服务费按订单号配对。
func (s *Service) payoutRows(match func(shared.Order) bool) []settlementRow {
	orders := map[string]shared.Order{}
	for _, o := range s.orders.List() {
		if match(o) {
			orders[o.ID] = o
		}
	}
	fees := map[string]int{}
	for _, e := range s.ledger.List() {
		if e.Direction == "platform_fee" {
			fees[e.OrderID] = e.AmountFen
		}
	}
	var rows []settlementRow
	for _, e := range s.ledger.List() {
		if e.Direction != "payout" {
			continue
		}
		if _, ok := orders[e.OrderID]; !ok {
			continue
		}
		rows = append(rows, settlementRow{
			Period: settlementPeriod(e.CreatedAt), OrderID: e.OrderID,
			PayoutFen: e.AmountFen, PlatformFen: fees[e.OrderID],
			GrossFen: e.AmountFen + fees[e.OrderID], CreatedAt: e.CreatedAt,
		})
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].CreatedAt > rows[j].CreatedAt })
	return rows
}

type settlementAgg struct {
	Period      string                     `json:"period"`
	Sessions    int                        `json:"sessions"`
	GrossFen    int                        `json:"gross_fen"`
	PlatformFen int                        `json:"platform_fee_fen"`
	PayoutFen   int                        `json:"payout_fen"`
	Invoices    []shared.SettlementInvoice `json:"invoices,omitempty"`
}

// providerSettlements 是结算单列表：按自然月聚合，含笔数、流水、平台服务费、应结金额。
func (s *Service) providerSettlements(w http.ResponseWriter, r *http.Request) {
	match, providerID, ok := s.settlementScope(r)
	if !ok {
		shared.Fail(w, r, http.StatusForbidden, "仅服务者本人或管理员可查看结算单")
		return
	}
	byPeriod := map[string]*settlementAgg{}
	for _, row := range s.payoutRows(match) {
		a := byPeriod[row.Period]
		if a == nil {
			a = &settlementAgg{Period: row.Period}
			byPeriod[row.Period] = a
		}
		a.Sessions++
		a.GrossFen += row.GrossFen
		a.PlatformFen += row.PlatformFen
		a.PayoutFen += row.PayoutFen
	}
	items := make([]*settlementAgg, 0, len(byPeriod))
	for _, a := range byPeriod {
		if len(a.Invoices) == 0 {
			a.Invoices = s.invoicesFor(providerID, a.Period, match)
		}
		items = append(items, a)
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].Period > items[j].Period })
	shared.OK(w, r, map[string]any{
		"items": items,
		"total": len(items),
		"settlement_model": "平台对公分账：用户付款经持牌机构进入服务者对公账户，" +
			"平台内不设服务者可提现余额；平台仅提供对账单与开票",
		"no_withdraw": true,
		"note":        "变更收款账户需走资质审核工单，不接受个人账户",
	})
}

// providerSettlementDetail 是单月明细：逐笔可核对到订单号。
func (s *Service) providerSettlementDetail(w http.ResponseWriter, r *http.Request) {
	match, _, ok := s.settlementScope(r)
	if !ok {
		shared.Fail(w, r, http.StatusForbidden, "仅服务者本人或管理员可查看结算单")
		return
	}
	period := strings.TrimSpace(r.PathValue("period"))
	if len(period) != 7 || period[4] != '-' {
		shared.Fail(w, r, http.StatusBadRequest, "结算周期格式应为 YYYY-MM")
		return
	}
	lines := []settlementRow{}
	gross, fee, payout := 0, 0, 0
	for _, row := range s.payoutRows(match) {
		if row.Period != period {
			continue
		}
		lines = append(lines, row)
		gross += row.GrossFen
		fee += row.PlatformFen
		payout += row.PayoutFen
	}
	invoices := s.invoicesFor("", period, match)
	shared.OK(w, r, map[string]any{
		"period": period, "lines": lines, "line_count": len(lines),
		"gross_fen": gross, "platform_fee_fen": fee, "payout_fen": payout,
		"invoices": invoices, "no_withdraw": true,
	})
}

// invoicesFor 取某周期发票；providerID 为空时按「结算范围」反查服务者账号。
func (s *Service) invoicesFor(providerID, period string, match func(shared.Order) bool) []shared.SettlementInvoice {
	allow := map[string]bool{}
	if providerID != "" {
		allow[providerID] = true
	}
	for _, o := range s.orders.List() {
		if match(o) && o.ProviderUserID != "" {
			allow[o.ProviderUserID] = true
		}
	}
	items := s.invoices.Find(func(i shared.SettlementInvoice) bool {
		return i.Period == period && (allow[i.Provider] || allow[i.AccountID])
	})
	sort.SliceStable(items, func(i, j int) bool { return items[i].CreatedAt > items[j].CreatedAt })
	return items
}

// requestSettlementInvoice 提交开票申请：只针对已结算月份，金额以结算单为准
// （不接受前端传金额，避免开票金额与流水不一致）。
func (s *Service) requestSettlementInvoice(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	match, providerID, ok := s.settlementScope(r)
	if !ok || role != "provider" {
		shared.Fail(w, r, http.StatusForbidden, "仅服务者本人可提交开票申请")
		return
	}
	period := strings.TrimSpace(r.PathValue("period"))
	if len(period) != 7 || period[4] != '-' {
		shared.Fail(w, r, http.StatusBadRequest, "结算周期格式应为 YYYY-MM")
		return
	}
	var in struct {
		Title string `json:"title"`
		TaxNo string `json:"tax_no"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(in.Title) == "" || strings.TrimSpace(in.TaxNo) == "" {
		shared.Fail(w, r, http.StatusBadRequest, "开票抬头与税号必填（仅支持对公开票）")
		return
	}
	payout := 0
	for _, row := range s.payoutRows(match) {
		if row.Period == period {
			payout += row.PayoutFen
		}
	}
	if payout <= 0 {
		shared.Fail(w, r, http.StatusBadRequest, "该周期没有可开票的结算金额")
		return
	}
	// 同一服务者同一周期只允许一张申请：重复提交返回既有申请（幂等）。
	id := "inv_" + shared.ShortHash("invoice|"+uid+"|"+period)
	inv, created := s.invoices.Create(shared.SettlementInvoice{
		ID: id, Provider: providerID, AccountID: uid, Period: period,
		Title: strings.TrimSpace(in.Title), TaxNo: strings.TrimSpace(in.TaxNo),
		AmountFen: payout, State: "requested", CreatedAt: shared.Now(),
	})
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": uid, "action": "settlement.invoice.request", "target": inv.ID,
		"payload": "period=" + period + " amount_fen=" + strconv.Itoa(payout) + " tax_no=" + inv.TaxNo,
	}, nil)
	if created {
		shared.Created(w, r, map[string]any{"invoice": inv, "created": true})
		return
	}
	shared.OK(w, r, map[string]any{"invoice": inv, "created": false})
}
