package billing

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// 金币钱包（v3.23）
//
// 需求侧要的是「充金币 → 用来一对一连线 → 看得见每个主播被多少人连线过、
// 累计消费多少金币」。落地时必须先划清一条线：**金币是单用途预付凭证，
// 不是货币**。因此本文件只做四件事：充值、消费扣减、消费退回、余额原路退还，
// 并刻意不做这些：
//   · 金币提现 / 转让 / 赠送 / 兑换现金（会形成可流通资金池）
//   · 充值返利、赠送金币、首充翻倍（返利型充值是诱导消费的典型手法，
//     也与「不设邀请返现与多级佣金」的红线同源）
//   · 用户侧「充值排行榜」/ 消费排名（对消费者的攀比诱导；
//     榜单只做**主播侧**的连线与消费聚合，用于供给激励与运营）
//
// 记账口径：所有金额仍以「分」入账，金币只是支付手段与展示层。
// 充值 = 现金流入（order.kind=coin_recharge）；连线消费 = 预收款转收入
// （order.channel=coins，ledger 方向 coin_redeem，不重复计现金）；
// 主播分账仍是人民币，平台不做用户侧提现。
// ---------------------------------------------------------------------------

const (
	// 单笔充值上限取 shared.MaxCoinRechargeFen：与邀请单笔消费上限同一量级，
	// 超出这个量级应当走对公或人工，而不是让一次误点就能预存大额。
	coinMaxRechargeFen = shared.MaxCoinRechargeFen
	// 余额上限 100000 金币（= 1 万元）：防止「无限预存」把预付余额做成事实上的储值卡。
	coinMaxBalance = 100000
	coinEntryLimit = 20
)

// coinPackages 是充值档位：全部严格 1:10，无赠送。
var coinPackages = []shared.CoinPackage{
	{ID: "pkg_6", Title: "试用装", Fen: 600, Coins: 60},
	{ID: "pkg_30", Title: "常用", Fen: 3000, Coins: 300},
	{ID: "pkg_68", Title: "推荐", Fen: 6800, Coins: 680, Hot: true},
	{ID: "pkg_128", Title: "进阶", Fen: 12800, Coins: 1280},
	{ID: "pkg_328", Title: "长期", Fen: 32800, Coins: 3280},
}

// creditRecharge 在支付确认之后把金币入账；非充值单直接返回。
// 入账失败不静默：写审计，把「钱到了、币没到」这种必须人工介入的状态暴露出来
// （支付机构的重复回调会再补一次，creditCoins 按订单号幂等，不会重复入账）。
func (s *Service) creditRecharge(ctx context.Context, o shared.Order) error {
	if o.Kind != "coin_recharge" || o.Coins <= 0 {
		return nil
	}
	if _, _, err := s.creditCoins(o.UserID, o.Coins, "recharge", o.ID, "充值入账（订单 "+o.ID+"）"); err != nil {
		_ = shared.Post(ctx, "risk", "/internal/audit", map[string]any{
			"actor": "billing-svc", "action": "coin.credit_failed", "target": o.ID,
			"payload": "充值已支付但金币入账失败，需人工核对：user=" + o.UserID +
				" coins=" + strconv.Itoa(o.Coins) + " err=" + err.Error(),
		}, nil)
		return err
	}
	return nil
}

// coinHome 返回钱包首屏：余额、累计计数、档位与最近流水。
func (s *Service) coinHome(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	acc := s.coinAccount(uid)
	entries := s.coinEntries(uid, coinEntryLimit)
	shared.OK(w, r, map[string]any{
		"account":     acc,
		"packages":    coinPackages,
		"ratio":       map[string]any{"coins_per_yuan": shared.CoinsPerYuan, "fen_per_coin": shared.FenPerCoin},
		"entries":     entries,
		"limits":      map[string]any{"max_recharge_fen": coinMaxRechargeFen, "max_balance_coins": coinMaxBalance},
		"fund_model":  "单用途预付：仅用于平台内一对一连线，不可提现 / 转让 / 赠送；未消费余额可原路退还",
		"refund_note": "余额退款按 1 金币 = 0.1 元原路退回；入账与退款以资金流水为准",
	})
}

// coinLedgerList 是完整流水（分页用 limit，最多 100 条）。
func (s *Service) coinLedgerList(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	limit := coinEntryLimit
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			limit = n
		}
	}
	if limit < 1 {
		limit = 1
	}
	if limit > 100 {
		limit = 100
	}
	shared.OK(w, r, map[string]any{
		"items": s.coinEntries(uid, limit),
		"total": len(s.coinLedger.Find(func(e shared.CoinEntry) bool { return e.UserID == uid })),
	})
}

// coinRecharge 创建充值订单。支付本身仍走 v2.8 的持牌机构回调
// （演示环境可用 POST /orders/{id}/pay 直付），**入账只在支付确认之后发生**——
// 否则「点一下就到账」等于绕开收单与对账。
func (s *Service) coinRecharge(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	var in struct {
		PackageID string `json:"package_id"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	var pkg *shared.CoinPackage
	for i := range coinPackages {
		if coinPackages[i].ID == in.PackageID {
			pkg = &coinPackages[i]
			break
		}
	}
	if pkg == nil {
		shared.Fail(w, r, http.StatusBadRequest, "充值档位不存在")
		return
	}
	if pkg.Fen <= 0 || pkg.Fen > coinMaxRechargeFen {
		shared.Fail(w, r, http.StatusBadRequest, "充值金额超出单笔上限（500 元）")
		return
	}
	acc := s.coinAccount(uid)
	if acc.Balance+pkg.Coins > coinMaxBalance {
		shared.Fail(w, r, http.StatusBadRequest,
			"充值后余额将超过上限 "+strconv.Itoa(coinMaxBalance)+" 金币，请先消费后再充值")
		return
	}

	o := shared.Order{
		ID: shared.NewID("ord"), SessionID: "coin_recharge", UserID: uid, ProviderID: "",
		AmountFen: pkg.Fen, Coins: pkg.Coins, Kind: "coin_recharge",
		State: "frozen", Channel: "pending", CreatedAt: shared.Now(),
	}
	s.orders.Put(o)
	shared.Created(w, r, map[string]any{
		"order":    o,
		"package":  pkg,
		"pay_hint": "支付成功后由平台确认入账（入账前余额不变）",
	})
}

// coinRefundBalance 把未消费余额原路退回人民币。
// 这是「预付可退」的落地：没有它，充值就等于锁定资金，性质会从预付变成资金池。
func (s *Service) coinRefundBalance(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	// v3.45 step-up：余额退现是平台内资金变现金的唯一出口，与订单退款
	// 同样要求第二因子新鲜度（管理员豁免，未开 MFA 的用户闸门不生效）。
	if role != "admin" && !requireMoneyStepUp(r, uid) {
		stepUpForbidden(w, r)
		return
	}
	var in struct {
		Coins  int    `json:"coins"`
		Reason string `json:"reason"`
	}
	_ = shared.Decode(r, &in)
	acc := s.coinAccount(uid)
	coins := in.Coins
	if coins <= 0 {
		// 不传则全额退：用户说「把剩下的退给我」，不该要求他自己算余额。
		coins = acc.Balance
	}
	if coins <= 0 {
		shared.Fail(w, r, http.StatusBadRequest, "当前没有可退还的金币余额")
		return
	}
	if coins > acc.Balance {
		shared.Fail(w, r, http.StatusBadRequest, "退款金币数超过当前余额")
		return
	}
	fen := shared.FenFromCoins(coins)
	reason := in.Reason
	if reason == "" {
		reason = "用户申请退还未消费余额"
	}
	gone, err := s.debitCoins(uid, coins, "balance_refund", shared.NewID("crf"), "余额原路退回："+reason)
	if err != nil {
		shared.Fail(w, r, http.StatusConflict, err.Error())
		return
	}
	// 记一笔已退回的订单，使资金流水与金币流水能逐笔对上。
	refundOrder := shared.Order{
		ID: shared.NewID("ord"), SessionID: "coin_refund", UserID: uid,
		AmountFen: fen, Coins: coins, Kind: "coin_refund",
		State: "refunded", Channel: "coin_balance_refund", CreatedAt: shared.Now(),
	}
	s.orders.Put(refundOrder)
	s.addLedger(refundOrder.ID, "refund", uid, "金币余额原路退回："+reason, fen)
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": uid, "action": "coin.balance_refund", "target": refundOrder.ID,
		"payload": "coins=" + strconv.Itoa(coins) + " fen=" + strconv.Itoa(fen) + " role=" + role,
	}, nil)
	shared.OK(w, r, map[string]any{
		"account": gone, "order": refundOrder, "refunded_fen": fen, "refunded_coins": coins,
		"note": "退款按原路退回，以资金流水记录为准",
	})
}

// coinLeaderboard 是**主播侧**的连线与消费聚合（用户侧没有消费/充值排行）。
// 口径：完成结算（settled）的连线订单，按服务者分组；连线人数按用户去重。
func (s *Service) coinLeaderboard(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	if role != "provider" && role != "admin" {
		// 用户端不提供任何榜单：排行榜对消费者就是攀比诱导。
		shared.Fail(w, r, http.StatusForbidden, "榜单仅对主播端与管理端开放")
		return
	}
	days := clampDays(r.URL.Query().Get("days"))
	rows, metrics := s.coinOverview(days)
	// 主播只看前 10 名 + 自己那一行；管理员看全部。
	if role == "provider" {
		trimmed := rows
		if len(trimmed) > 10 {
			trimmed = trimmed[:10]
		}
		mine := map[string]any{}
		if pid := r.URL.Query().Get("provider_id"); pid != "" {
			for _, row := range rows {
				if row["provider_id"] == pid {
					mine = row
					break
				}
			}
		}
		shared.OK(w, r, map[string]any{
			"window_days": days, "rows": trimmed, "me": mine, "total_providers": len(rows),
			"metrics": metrics, "note": leaderboardNote,
		})
		return
	}
	shared.OK(w, r, map[string]any{
		"window_days": days, "rows": rows, "total_providers": len(rows),
		"metrics": metrics, "note": leaderboardNote,
	})
}

const leaderboardNote = "口径：已结算的一对一连线订单，按服务者聚合；连线人数按用户去重；" +
	"金币 = 结算金额 ÷ 0.1 元。榜单仅对供给方与运营可见，不设用户侧充值/消费排行。"

// coinProviderActivity 是单个服务者的公开活跃度（不含收入）：进了多少人次、
// 累计消费多少金币。服务者主页用它替代「收入」——收入只给本人与管理员看。
func (s *Service) coinProviderActivity(w http.ResponseWriter, r *http.Request) {
	pid := r.PathValue("id")
	days := clampDays(r.URL.Query().Get("days"))
	rows, _ := s.coinOverview(days)
	for _, row := range rows {
		if row["provider_id"] == pid {
			// 收入只给本人与管理员：这是公开口径（服务者主页），只回答
			// 「多少人连线过、累计消费多少金币」，不回答「他赚了多少」。
			shared.OK(w, r, map[string]any{
				"provider_id":     row["provider_id"],
				"connected_users": row["connected_users"],
				"sessions":        row["sessions"],
				"coins_consumed":  row["coins_consumed"],
				"rank":            row["rank"],
				"window_days":     days,
			})
			return
		}
	}
	shared.OK(w, r, map[string]any{
		"provider_id": pid, "connected_users": 0, "sessions": 0, "coins_consumed": 0,
		"window_days": days,
	})
}

// coinOverviewInternal 供 admin BFF 转发：指标 + 全量行。
func (s *Service) coinOverviewInternal(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "仅内部服务可调用")
		return
	}
	days := clampDays(r.URL.Query().Get("days"))
	rows, metrics := s.coinOverview(days)
	shared.OK(w, r, map[string]any{
		"window_days": days, "rows": rows, "metrics": metrics, "note": leaderboardNote,
	})
}

// chargeCoins 是内部扣币入口（邀请支付用）。余额不足返回 402，
// 让调用方把「该去充值」与「系统故障」区分开。
func (s *Service) chargeCoins(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "仅内部服务可调用")
		return
	}
	var in struct {
		UserID string `json:"user_id"`
		Coins  int    `json:"coins"`
		Ref    string `json:"ref"`
		Memo   string `json:"memo"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if in.UserID == "" || in.Coins <= 0 {
		shared.Fail(w, r, http.StatusBadRequest, "缺少 user_id 或 coins")
		return
	}
	acc, err := s.debitCoins(in.UserID, in.Coins, "spend", in.Ref, in.Memo)
	if err != nil {
		shared.Fail(w, r, http.StatusPaymentRequired, err.Error())
		return
	}
	shared.OK(w, r, map[string]any{"account": acc, "coins": in.Coins})
}

// refundCoins 是内部退币入口：拒麦 / 撤回 / 超时 / 未消耗时长都退金币，
// 而不是退人民币——钱已经在充值时收过，这里只是把预付款退回余额。
func (s *Service) refundCoins(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "仅内部服务可调用")
		return
	}
	var in struct {
		UserID string `json:"user_id"`
		Coins  int    `json:"coins"`
		Ref    string `json:"ref"`
		Memo   string `json:"memo"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if in.UserID == "" || in.Coins <= 0 {
		shared.Fail(w, r, http.StatusBadRequest, "缺少 user_id 或 coins")
		return
	}
	acc, _, err := s.creditCoins(in.UserID, in.Coins, "service_refund", in.Ref, in.Memo)
	if err != nil {
		shared.Fail(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	shared.OK(w, r, map[string]any{"account": acc, "coins": in.Coins})
}

// ---------------------------------------------------------------------------
// 账户与流水的底层动作
// ---------------------------------------------------------------------------

func (s *Service) coinAccount(uid string) shared.CoinAccount {
	if a, ok := s.accounts.Get(uid); ok {
		return a
	}
	// Create 是「不存在则插入，存在则原样返回」，并发下不会互相覆盖余额。
	s.accounts.Create(shared.CoinAccount{UserID: uid, UpdatedAt: shared.Now()})
	a, _ := s.accounts.Get(uid)
	return a
}

func (s *Service) coinEntries(uid string, limit int) []shared.CoinEntry {
	items := s.coinLedger.Find(func(e shared.CoinEntry) bool { return e.UserID == uid })
	// 只追加表按写入顺序返回；倒序取最近的 N 条。
	out := make([]shared.CoinEntry, 0, limit)
	for i := len(items) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, items[i])
	}
	return out
}

// creditCoins 入账。幂等键是 (kind, ref)：同一次充值/退回重投只入账一次。
func (s *Service) creditCoins(uid string, coins int, kind, ref, memo string) (shared.CoinAccount, bool, error) {
	if coins <= 0 {
		return s.coinAccount(uid), false, nil
	}
	// 必须先建行：Mutate 对不存在的键是「空操作」而不是「插入」，
	// 漏了这一步会表现为「流水有了、余额没加」——最糟糕的一种不一致。
	s.coinAccount(uid)
	entryID := coinEntryID(kind, ref)
	if _, created := s.coinLedger.Create(shared.CoinEntry{
		ID: entryID, UserID: uid, Direction: "in", Coins: coins, Kind: kind, Ref: ref,
		AmountFen: shared.FenFromCoins(coins), Memo: memo, CreatedAt: shared.Now(),
	}); !created {
		return s.coinAccount(uid), true, nil
	}
	acc, ok, err := s.accounts.Mutate(uid, func(v *shared.CoinAccount) error {
		v.Balance += coins
		switch kind {
		case "recharge":
			v.TotalRecharged += coins
		case "service_refund":
			// 退回的是自己的预付款，不增加「累计充值」。
		}
		v.UpdatedAt = shared.Now()
		return nil
	})
	if err != nil || !ok {
		// 写账户失败就把占位流水撤掉，让下一次投递能重试（否则这笔钱永远丢）。
		s.coinLedger.Delete(entryID)
		if err == nil {
			err = errAccountMissing
		}
		return shared.CoinAccount{}, false, err
	}
	cur, _ := s.coinLedger.Get(entryID)
	cur.BalanceAfter = acc.Balance
	cur.AmountFen = shared.FenFromCoins(coins)
	s.coinLedger.Put(cur)
	return acc, false, nil
}

// debitCoins 出账。余额不足直接报错（本项目不设欠费/透支），
// 错误文案带出「还差多少」，前端据此提示充值而不是提示系统错误。
func (s *Service) debitCoins(uid string, coins int, kind, ref, memo string) (shared.CoinAccount, error) {
	entryID := coinEntryID(kind, ref)
	if _, created := s.coinLedger.Create(shared.CoinEntry{
		ID: entryID, UserID: uid, Direction: "out", Coins: coins, Kind: kind, Ref: ref,
		AmountFen: shared.FenFromCoins(coins), Memo: memo, CreatedAt: shared.Now(),
	}); !created {
		return s.coinAccount(uid), nil // 幂等：同一次消费只扣一次
	}
	acc := s.coinAccount(uid)
	if acc.Balance < coins {
		s.coinLedger.Delete(entryID)
		return acc, &insufficientCoins{balance: acc.Balance, need: coins}
	}
	updated, ok, err := s.accounts.Mutate(uid, func(v *shared.CoinAccount) error {
		if v.Balance < coins {
			return &insufficientCoins{balance: v.Balance, need: coins}
		}
		v.Balance -= coins
		if kind == "spend" {
			v.TotalSpent += coins
		}
		if kind == "balance_refund" {
			v.TotalRefunded += coins
		}
		v.UpdatedAt = shared.Now()
		return nil
	})
	if err != nil || !ok {
		s.coinLedger.Delete(entryID)
		if err == nil {
			err = errAccountMissing
		}
		return acc, err
	}
	cur, _ := s.coinLedger.Get(entryID)
	cur.BalanceAfter = updated.Balance
	cur.AmountFen = shared.FenFromCoins(coins)
	s.coinLedger.Put(cur)
	return updated, nil
}

// errAccountMissing 表示账户行本应存在却不存在（并发删除或写入失败），
// 这种情况下宁可报错让调用方重试，也不能让「流水有了、余额没动」静默通过。
var errAccountMissing = errors.New("金币账户不存在，请重试")

// insufficientCoins 让「余额不足」在错误链里可识别（402 而不是 500）。
type insufficientCoins struct {
	balance int
	need    int
}

func (e *insufficientCoins) Error() string {
	return "金币余额不足：需要 " + strconv.Itoa(e.need) + " 金币，当前 " +
		strconv.Itoa(e.balance) + " 金币，请先充值"
}

// coinEntryID 让每个幂等键在一张表里唯一：kind + ref 相同即同一条流水。
func coinEntryID(kind, ref string) string {
	return "ce_" + kind + "_" + shared.ShortHash(kind+"|"+ref)
}

// coinOverview 是本文件的核心聚合：把「谁被多少人连线过、累计消费多少金币」
// 从订单与分账流水里算出来。纯函数化处理，便于单测直接喂数据。
func (s *Service) coinOverview(days int) ([]map[string]any, map[string]any) {
	from := time.Now().AddDate(0, 0, -days)
	inWindow := func(o shared.Order) bool {
		if o.Kind == "coin_recharge" || o.Kind == "coin_refund" {
			return false
		}
		if o.State != "settled" {
			return false
		}
		t, err := time.Parse(time.RFC3339, o.PaidAt)
		if err != nil {
			return false
		}
		return !t.Before(from)
	}
	settled := s.orders.Find(inWindow)

	// 分账按订单索引：收入以 payout 流水为准，避免和 20% 平台费率再算一遍对不上。
	payout := map[string]int{}
	for _, e := range s.ledger.Find(func(e shared.LedgerEntry) bool { return e.Direction == "payout" }) {
		payout[e.OrderID] += e.AmountFen
	}

	type row struct {
		ProviderID string
		Users      map[string]bool
		Sessions   int
		Fen        int
		Income     int
	}
	rows := map[string]*row{}
	for _, o := range settled {
		r := rows[o.ProviderID]
		if r == nil {
			r = &row{ProviderID: o.ProviderID, Users: map[string]bool{}}
			rows[o.ProviderID] = r
		}
		r.Users[o.UserID] = true
		r.Sessions++
		r.Fen += o.AmountFen
		r.Income += payout[o.ID]
	}

	out := make([]map[string]any, 0, len(rows))
	for _, r := range rows {
		out = append(out, map[string]any{
			"provider_id":     r.ProviderID,
			"connected_users": len(r.Users),
			"sessions":        r.Sessions,
			"coins_consumed":  shared.CoinsFromFen(r.Fen),
			"gmv_fen":         r.Fen,
			"income_fen":      r.Income,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		ci, cj := out[i]["coins_consumed"].(int), out[j]["coins_consumed"].(int)
		if ci != cj {
			return ci > cj
		}
		return out[i]["connected_users"].(int) > out[j]["connected_users"].(int)
	})
	for i := range out {
		out[i]["rank"] = i + 1
	}

	// 平台口径指标：充值 / 消费 / 退款 / 流通余额。
	var rechargeFen, refundFen, spentCoins int
	for _, o := range s.orders.Find(func(o shared.Order) bool {
		return o.Kind == "coin_recharge" && (o.State == "paid" || o.State == "settled")
	}) {
		rechargeFen += o.AmountFen
	}
	for _, o := range s.orders.Find(func(o shared.Order) bool { return o.State == "refunded" }) {
		refundFen += o.AmountFen
	}
	for _, e := range s.coinLedger.Find(func(e shared.CoinEntry) bool { return e.Kind == "spend" }) {
		spentCoins += e.Coins
	}
	var balance int
	var recharged, refunded int
	for _, a := range s.accounts.List() {
		balance += a.Balance
		recharged += a.TotalRecharged
		refunded += a.TotalRefunded
	}
	metrics := map[string]any{
		"recharge_fen":      rechargeFen,
		"recharge_coins":    shared.CoinsFromFen(rechargeFen),
		"spent_coins":       spentCoins,
		"spent_fen":         shared.FenFromCoins(spentCoins),
		"refund_fen":        refundFen,
		"refunded_coins":    refunded,
		"balance_coins":     balance,
		"holders":           len(s.accounts.List()),
		"connected_users":   distinctUsers(settled),
		"settled_order_cnt": len(settled),
	}
	return out, metrics
}

// distinctUsers 统计窗口内产生过消费的去重用户数（平台口径的「多少人充值连线过」）。
func distinctUsers(orders []shared.Order) int {
	seen := map[string]bool{}
	for _, o := range orders {
		seen[o.UserID] = true
	}
	return len(seen)
}

func clampDays(raw string) int {
	days := 30
	if raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			days = n
		}
	}
	if days < 7 {
		days = 7
	}
	if days > 90 {
		days = 90
	}
	return days
}
