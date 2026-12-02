package billing

import (
	"context"
	"net/http"
	"sort"
	"strings"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// 渠道对账（v3.26）
//
// v3.25 的四组不变量证明的是「本地账自洽」——订单、流水、金币、券互相对得上。
// 但自洽不等于真实：如果本地把一笔没收到的钱记成已支付，四组不变量依然全绿，
// 因为错在**两边一致的错**。唯一能发现它的办法是拿渠道的对账单来对。
//
// 因此本文件做 T+1 核销：
//   · 运营/资金同学把持牌机构的对账文件（CSV/JSON）导入，按 `trade_no` 与本地订单匹配；
//   · 五类结果：matched（一致）、missing_in_channel（本地记了收款、渠道没有 → 最严重）、
//     missing_local（渠道收了钱、本地没单 → 丢单，用户已付款但没服务）、
//     amount_mismatch（长短款）、status_mismatch（渠道失败本地成功）；
//   · 批次按 (渠道|日期|条数|总额) 确定性主键幂等，重复导入不会产生第二份结论。
//
// 立场与 v3.25 一致：只读本地数据、只写「对账结论」，**不改订单、不改流水**。
// 发现 short/long 款时的正确动作是人工核账并走冲正，自动改账等于伪造凭证。
// ---------------------------------------------------------------------------

const channelIssueLimit = 500

// ChannelEntry 是渠道对账单里的一行（由运营从持牌机构导出）。
type ChannelEntry struct {
	TradeNo   string `json:"trade_no"`
	AmountFen int    `json:"amount_fen"`
	// Status：success / refund / failed（不同渠道叫法不同，导入侧统一）。
	Status string `json:"status"`
	PaidAt string `json:"paid_at,omitempty"`
}

type channelIssue struct {
	Code       string `json:"code"`
	TradeNo    string `json:"trade_no"`
	OrderID    string `json:"order_id,omitempty"`
	LocalFen   int    `json:"local_fen,omitempty"`
	ChannelFen int    `json:"channel_fen,omitempty"`
	Detail     string `json:"detail"`
}

// ChannelBatch 是一次渠道对账的结论，可追溯、可复查。
type ChannelBatch struct {
	// ID = rc_<hash(channel|date|count|sum)>：同一份文件重复导入只会得到同一批。
	ID         string `json:"id"`
	Channel    string `json:"channel"`
	Date       string `json:"date"`
	Entries    int    `json:"entries"`
	Matched    int    `json:"matched"`
	MissingIn  int    `json:"missing_in_channel"`
	MissingLo  int    `json:"missing_local"`
	AmountBad  int    `json:"amount_mismatch"`
	StatusBad  int    `json:"status_mismatch"`
	LocalFen   int    `json:"local_fen"`
	ChannelFen int    `json:"channel_fen"`
	// DiffFen = 渠道合计 − 本地合计：负数=短款（渠道少），正数=长款（渠道多）。
	DiffFen   int            `json:"diff_fen"`
	Issues    []channelIssue `json:"issues,omitempty"`
	Truncated bool           `json:"truncated,omitempty"`
	CreatedAt string         `json:"created_at"`
}

func (b ChannelBatch) GetID() string { return b.ID }

// channelReconcile 导入一份渠道对账单并产出结论。
func (s *Service) channelReconcile(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "渠道对账只对内网服务开放")
		return
	}
	var in struct {
		Channel string         `json:"channel"`
		Date    string         `json:"date"`
		Entries []ChannelEntry `json:"entries"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	batch, created, err := s.runChannelReconcile(r.Context(), in.Channel, in.Date, in.Entries)
	if err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if !created {
		// 同一份文件重复导入：返回既有结论（幂等），不产生第二份批次。
		shared.OK(w, r, map[string]any{"batch": batch, "created": false})
		return
	}
	shared.Created(w, r, map[string]any{"batch": batch, "created": true})
}

// runChannelReconcile 是渠道核销的核心：人工导入（channelReconcile）与
// v3.40 自动拉取（recon_sweep）共用这一份校验、匹配、幂等与告警逻辑。
// 返回 error 表示对账单本身不合法（空单/重复行/负金额），不落任何批次。
func (s *Service) runChannelReconcile(ctx context.Context, rawChannel, rawDate string, in []ChannelEntry) (ChannelBatch, bool, error) {
	channel := strings.TrimSpace(rawChannel)
	if channel == "" {
		return ChannelBatch{}, false, errBadStatement("缺少渠道标识（例如 wechat_pay）")
	}
	date := strings.TrimSpace(rawDate)
	if len(date) != 10 || date[4] != '-' {
		return ChannelBatch{}, false, errBadStatement("对账日期格式应为 YYYY-MM-DD")
	}
	if len(in) == 0 {
		return ChannelBatch{}, false, errBadStatement("对账单为空，不能作为一次对账")
	}

	sumChannel := 0
	seen := map[string]bool{}
	entries := make([]ChannelEntry, 0, len(in))
	for _, e := range in {
		trade := strings.TrimSpace(e.TradeNo)
		if trade == "" {
			return ChannelBatch{}, false, errBadStatement("对账单存在缺少 trade_no 的行")
		}
		// 同一份文件里重复的 trade_no 是导出问题，不能静默去重——那会掩盖渠道侧异常。
		if seen[trade] {
			return ChannelBatch{}, false, errBadStatement("对账单内 trade_no 重复：" + trade)
		}
		seen[trade] = true
		if e.AmountFen < 0 {
			return ChannelBatch{}, false, errBadStatement("金额不能为负：" + trade)
		}
		sumChannel += e.AmountFen
		entries = append(entries, ChannelEntry{
			TradeNo: trade, AmountFen: e.AmountFen,
			Status: strings.ToLower(strings.TrimSpace(e.Status)), PaidAt: e.PaidAt,
		})
	}

	// 本地侧：只看「渠道收款」订单（金币单不产生渠道流水，除充值单）。
	//
	// 两张视图，别混用：
	//   · local   —— 全量、按 trade_no 索引，用于**匹配**对账单里的每一行
	//                （trade_no 全局唯一，跨天重试也可能带来昨天的单）；
	//   · sameDay —— 只含「收款日期 = 本批次日期」的订单，用于**反向**判断
	//                「本地记了收款、渠道对账单没有」。
	// 反向判断如果也用全量，那么今天的对账单会把前几个月所有订单都报成
	// missing_in_channel——每天都一片红的看板，第一次之后就不会有人再看了。
	type localRow struct {
		orderID string
		fen     int
		state   string
		day     string
	}
	local := map[string]localRow{}
	for _, o := range s.orders.List() {
		if o.TradeNo == "" {
			continue
		}
		if o.Channel != "" && o.Channel != "pending" && o.Channel != "coins" {
			day := o.PaidAt
			if len(day) > 10 {
				day = day[:10]
			}
			local[o.TradeNo] = localRow{orderID: o.ID, fen: o.AmountFen, state: o.State, day: day}
		}
	}

	var issues []channelIssue
	matched, missingLocal, amountBad, statusBad := 0, 0, 0, 0
	closedLocal := map[string]bool{}
	sumLocal := 0
	for _, e := range entries {
		row, ok := local[e.TradeNo]
		if !ok {
			// 渠道收了钱、本地没有这笔单：用户可能已经付了款却拿不到服务，
			// 属于最高优先级差异（不能只当「数据没同步」）。
			missingLocal++
			sumLocal += 0
			if len(issues) < channelIssueLimit {
				issues = append(issues, channelIssue{
					Code: "missing_local", TradeNo: e.TradeNo, ChannelFen: e.AmountFen,
					Detail: "渠道有收款记录，本地无对应订单（可能丢单，需人工补单或退款）",
				})
			}
			continue
		}
		closedLocal[e.TradeNo] = true
		sumLocal += row.fen
		if e.Status != "" && e.Status != "success" {
			statusBad++
			if len(issues) < channelIssueLimit {
				issues = append(issues, channelIssue{
					Code: "status_mismatch", TradeNo: e.TradeNo, OrderID: row.orderID,
					LocalFen: row.fen, ChannelFen: e.AmountFen,
					Detail: "本地记为已支付，渠道状态为 " + e.Status,
				})
			}
			continue
		}
		if e.AmountFen != row.fen {
			amountBad++
			if len(issues) < channelIssueLimit {
				issues = append(issues, channelIssue{
					Code: "amount_mismatch", TradeNo: e.TradeNo, OrderID: row.orderID,
					LocalFen: row.fen, ChannelFen: e.AmountFen,
					Detail: "长短款：本地 " + itoa(row.fen) + " 分，渠道 " + itoa(e.AmountFen) + " 分",
				})
			}
			continue
		}
		matched++
	}

	// 反向：本地记了渠道收款、对账单里没有 → 最严重（账上有钱、渠道没有）。
	// 只查「收款日期 = 本批次日期」的订单：跨天的单属于别的批次，
	// 混进来就是假告警（见上面 local/sameDay 的说明）。
	missingIn := 0
	for trade, row := range local {
		if closedLocal[trade] {
			continue
		}
		if row.state != "paid" && row.state != "settled" {
			continue
		}
		if row.day != date {
			continue
		}
		missingIn++
		sumLocal += 0
		if len(issues) < channelIssueLimit {
			issues = append(issues, channelIssue{
				Code: "missing_in_channel", TradeNo: trade, OrderID: row.orderID,
				LocalFen: row.fen,
				Detail:   "本地记为已收款，渠道对账单无此笔（可能伪造或漏导）",
			})
		}
	}

	batch := ChannelBatch{
		Channel: channel, Date: date, Entries: len(entries),
		Matched: matched, MissingIn: missingIn, MissingLo: missingLocal,
		AmountBad: amountBad, StatusBad: statusBad,
		LocalFen: sumLocal, ChannelFen: sumChannel, DiffFen: sumChannel - sumLocal,
		Issues: issues, Truncated: len(issues) >= channelIssueLimit,
		CreatedAt: shared.Now(),
	}
	batch.ID = "rc_" + shared.ShortHash(channel+"|"+date+"|"+itoa(len(entries))+"|"+itoa(sumChannel))
	got, created := s.channelBatches.Create(batch)
	if !created {
		// 同一份文件重复导入：返回既有结论（幂等），不产生第二份批次。
		return got, false, nil
	}
	_ = shared.Post(ctx, "risk", "/internal/audit", map[string]any{
		"actor": "billing-svc", "action": "reconcile.channel", "target": got.ID,
		"payload": "channel=" + channel + " date=" + date + " entries=" + itoa(len(entries)) +
			" matched=" + itoa(matched) + " missing_in=" + itoa(missingIn) +
			" missing_local=" + itoa(missingLocal) + " amount_bad=" + itoa(amountBad) +
			" status_bad=" + itoa(statusBad) + " diff_fen=" + itoa(got.DiffFen),
	}, nil)
	// 漏单是资金域最高优先级告警：missing_local = 用户付了钱却拿不到服务，
	// missing_in_channel = 账上这笔钱可能是假的。只对新建批次告警
	//（幂等重导不再叫人，结论在台账里看得到）。
	if got.MissingLo > 0 || got.MissingIn > 0 {
		shared.FireAlert(ctx, "critical", "billing", "channel_reconcile",
			"渠道对账发现漏单：本地缺单 "+itoa(got.MissingLo)+"、渠道缺单 "+itoa(got.MissingIn),
			"渠道 "+channel+" "+date+"，批次 "+got.ID+"，共 "+itoa(got.Entries)+
				" 笔（一致 "+itoa(matched)+"），差额 "+itoa(got.DiffFen)+" 分；逐笔明细见批次详情",
			got.ID)
	}
	return got, true, nil
}

// errBadStatement 标记「对账单本身不合法」——人工导入映射为 400，
// 自动拉取则记录失败状态并跳过，不落任何批次。
type badStatementError struct{ msg string }

func errBadStatement(msg string) error { return &badStatementError{msg: msg} }

func (e *badStatementError) Error() string { return e.msg }

// channelReconcileList 返回最近的渠道对账批次（管理端只读视图）。
func (s *Service) channelReconcileList(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "渠道对账只对内网服务开放")
		return
	}
	items := s.channelBatches.List()
	sort.SliceStable(items, func(i, j int) bool { return items[i].CreatedAt > items[j].CreatedAt })
	if len(items) > 20 {
		items = items[:20]
	}
	// 只回摘要：差异明细单独取，避免把 500 条塞进列表。
	type summary struct {
		ID         string `json:"id"`
		Channel    string `json:"channel"`
		Date       string `json:"date"`
		Entries    int    `json:"entries"`
		Matched    int    `json:"matched"`
		MissingIn  int    `json:"missing_in_channel"`
		MissingLo  int    `json:"missing_local"`
		AmountBad  int    `json:"amount_mismatch"`
		StatusBad  int    `json:"status_mismatch"`
		LocalFen   int    `json:"local_fen"`
		ChannelFen int    `json:"channel_fen"`
		DiffFen    int    `json:"diff_fen"`
		CreatedAt  string `json:"created_at"`
	}
	out := make([]summary, 0, len(items))
	for _, b := range items {
		out = append(out, summary{
			ID: b.ID, Channel: b.Channel, Date: b.Date, Entries: b.Entries,
			Matched: b.Matched, MissingIn: b.MissingIn, MissingLo: b.MissingLo,
			AmountBad: b.AmountBad, StatusBad: b.StatusBad,
			LocalFen: b.LocalFen, ChannelFen: b.ChannelFen, DiffFen: b.DiffFen,
			CreatedAt: b.CreatedAt,
		})
	}
	shared.OK(w, r, map[string]any{"items": out, "total": len(out)})
}

// channelReconcileDetail 返回单个批次的完整差异（含明细）。
func (s *Service) channelReconcileDetail(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "渠道对账只对内网服务开放")
		return
	}
	b, ok := s.channelBatches.Get(r.PathValue("id"))
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "对账批次不存在")
		return
	}
	shared.OK(w, r, map[string]any{"batch": b})
}

// 供冒烟与脚本使用：把「今天」作为默认对账日期。
func todayDate() string { return time.Now().Format("2006-01-02") }
