package billing

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"sync"

	"liveplatform/internal/shared"
)

// 资金动作的幂等哨兵：调用方（session-svc 的资金任务）会重投，
// 「已经做过」必须与「做不了」区分开——前者是成功，后者才是失败。
var (
	errOrderSettled  = errors.New("order already settled")
	errOrderRefunded = errors.New("order already refunded")
)

// 资金链路：人民币直付订单 → 持牌机构回调确认 → 按实际时长结算 → 平台服务费 + 服务者对公分账。
// 不实现虚拟币充值、用户提现、抽奖、充值返利与多级佣金。
type Service struct {
	orders shared.Storer[shared.Order]
	ledger shared.Storer[shared.LedgerEntry]
	// nonces 记录已处理的回调 nonce，防窗口内重放；nonceMu 串行化「查 + 写」。
	nonces  shared.Storer[PayNonce]
	nonceMu sync.Mutex
	// v3.23 金币钱包：账户（主键 user_id）+ 流水（只追加，幂等键 kind|ref）。
	accounts   shared.Storer[shared.CoinAccount]
	coinLedger shared.Storer[shared.CoinEntry]
	// v3.24 权益券：券本身 + 单层邀请关系（奖励以券发放，不发现金）。
	coupons   shared.Storer[shared.Coupon]
	referrals shared.Storer[shared.Referral]
	// 结算开票申请：只记录「谁、哪个周期、多少钱」，不构成可提现余额。
	invoices shared.Storer[shared.SettlementInvoice]
	// 渠道对账批次（v3.26）：确定性主键，同一份对账文件重复导入只有一批结论。
	channelBatches shared.Storer[ChannelBatch]
	// 差异处置台账（v3.28）：对账发现的问题「谁、何时、依据什么处置」的留痕，
	// 复发自动重开。只记录人的决定，不修账。
	findings shared.Storer[shared.ReconcileFinding]
	// v3.35 预授权适配层：只存机构 token 与末四位，不做本地卡号托管。
	methods  shared.Storer[shared.PaymentMethod]
	preauths shared.Storer[shared.Preauthorization]
	// v3.38 请款失败重试队列：机构瞬时故障不丢单，后台按退避重试。
	captureJobs shared.Storer[shared.CaptureJob]
	// 券的核销与订单创建同进程互斥，避免两个并发下单抢同一张券。
	couponMu sync.Mutex
}

func New() *Service {
	return &Service{
		orders: shared.NewTable[shared.Order]("orders"),
		ledger: shared.NewTable[shared.LedgerEntry]("ledger"),
		nonces: shared.NewTable[PayNonce]("pay_nonces"),
		// 金币账户与流水各自一张表：流水只追加，账户是「当前余额」的物化视图。
		accounts:       shared.NewTable[shared.CoinAccount]("coin_accounts"),
		coinLedger:     shared.NewTable[shared.CoinEntry]("coin_ledger"),
		coupons:        shared.NewTable[shared.Coupon]("coupons"),
		referrals:      shared.NewTable[shared.Referral]("referrals"),
		invoices:       shared.NewTable[shared.SettlementInvoice]("settlement_invoices"),
		channelBatches: shared.NewTable[ChannelBatch]("channel_reconciliations"),
		findings:       shared.NewTable[shared.ReconcileFinding]("reconcile_findings"),
		methods:        shared.NewTable[shared.PaymentMethod]("payment_methods"),
		preauths:       shared.NewTable[shared.Preauthorization]("preauthorizations"),
		captureJobs:    shared.NewTable[shared.CaptureJob]("capture_jobs"),
	}
}

func (s *Service) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /internal/orders", s.createOrder)
	// v2.8：支付成功的唯一合法来源。生产由持牌机构服务器回调，不暴露在公网 API 前缀下。
	mux.HandleFunc("POST /internal/payments/callback", s.payCallback)
	// 演示用直付；生产环境（APP_ENV=production）恒禁用。
	mux.HandleFunc("POST /api/v1/orders/{id}/pay", s.pay)
	// 内部支付推进：仅内网服务可调（演示链路里 session-svc 用它推进邀请状态）。
	// 生产环境真正的支付完成由 /internal/payments/callback 回调驱动。
	mux.HandleFunc("POST /internal/orders/{id}/pay", s.payInternal)
	mux.HandleFunc("POST /internal/orders/{id}/settle", s.settle)
	// v2.9：内部退款入口，供 session-svc 的资金任务投递使用（带内部令牌，无需用户身份）；
	// 对已退款的订单返回幂等成功，使 at-least-once 重投不会重复退款。
	mux.HandleFunc("POST /internal/orders/{id}/refund", s.refund)
	mux.HandleFunc("POST /api/v1/orders/{id}/refund", s.refund)
	mux.HandleFunc("GET /api/v1/orders/{id}", s.getOrder)
	mux.HandleFunc("GET /api/v1/bills", s.bills)
	mux.HandleFunc("GET /api/v1/payouts", s.payouts)
	// v3.35 预授权适配层：业务端点与机构协议解耦，真机构到位只换适配器。
	mux.HandleFunc("POST /api/v1/payments/methods", s.bindPaymentMethod)
	mux.HandleFunc("GET /api/v1/payments/methods", s.listPaymentMethods)
	mux.HandleFunc("DELETE /api/v1/payments/methods/{id}", s.revokePaymentMethod)
	mux.HandleFunc("GET /api/v1/payments/capability", s.paymentCapability)
	mux.HandleFunc("POST /internal/payments/preauth", s.preauth)
	mux.HandleFunc("POST /internal/payments/capture", s.capture)
	mux.HandleFunc("POST /internal/payments/void", s.voidPreauth)
	mux.HandleFunc("GET /internal/payments/preauth/{id}", s.getPreauth)
	// v3.38 请款失败重试队列：只对内网开放，运维与冒烟可查队列状态。
	mux.HandleFunc("GET /internal/payments/capture-jobs", s.listCaptureJobs)
	mux.HandleFunc("GET /internal/payments/capture-jobs/{id}", s.getCaptureJob)
	mux.HandleFunc("POST /internal/payments/capture-jobs/{id}/retry", s.retryCaptureJob)
	mux.HandleFunc("POST /internal/payments/capture-jobs/{id}/cancel", s.cancelCaptureJob)
	mux.HandleFunc("GET /internal/dashboard", s.dashboard)
	// v3.23 金币钱包：充值是「真实现金流入」，消费是「预收款转收入」，
	// 余额可原路退回（不退就是资金池）。
	mux.HandleFunc("GET /api/v1/coins", s.coinHome)
	mux.HandleFunc("GET /api/v1/coins/ledger", s.coinLedgerList)
	mux.HandleFunc("POST /api/v1/coins/recharge", s.coinRecharge)
	mux.HandleFunc("POST /api/v1/coins/refund", s.coinRefundBalance)
	mux.HandleFunc("GET /api/v1/coins/leaderboard", s.coinLeaderboard)
	mux.HandleFunc("GET /api/v1/coins/providers/{id}", s.coinProviderActivity)
	mux.HandleFunc("POST /internal/coins/charge", s.chargeCoins)
	mux.HandleFunc("POST /internal/coins/refund", s.refundCoins)
	mux.HandleFunc("GET /internal/coins/overview", s.coinOverviewInternal)
	// v3.24 权益券：抽奖与邀请返现的合规替代——面额固定、无随机、不可提现、
	// 单层邀请、有月度上限；只能抵扣服务费。
	mux.HandleFunc("GET /api/v1/coupons", s.myCoupons)
	mux.HandleFunc("POST /api/v1/coupons/welcome", s.claimWelcome)
	mux.HandleFunc("POST /api/v1/coupons/referral/bind", s.bindReferral)
	mux.HandleFunc("POST /internal/coupons/quote", s.couponQuote)
	mux.HandleFunc("GET /internal/coupons/overview", s.couponOverviewInternal)
	// v3.25 资金对账自检：只读、只对内网开放，差异可定位到单号。
	mux.HandleFunc("GET /internal/reconcile", s.reconcile)
	// v3.28：重算对账报告并把差异同步进处置台账（GET 保持纯读是写明的立场）。
	mux.HandleFunc("POST /internal/reconcile", s.reconcileSync)
	// v3.28：处置台账——open 优先的值班视角；人工处置必须署名 + 写明依据。
	mux.HandleFunc("GET /internal/findings", s.reconcileFindingsList)
	mux.HandleFunc("POST /internal/findings/{id}/resolve", s.resolveFinding)
	// v3.26 渠道对账（T+1）：导入持牌机构对账单并按 trade_no 核销。
	mux.HandleFunc("POST /internal/reconcile/channel", s.channelReconcile)
	mux.HandleFunc("GET /internal/reconcile/channel", s.channelReconcileList)
	mux.HandleFunc("GET /internal/reconcile/channel/{id}", s.channelReconcileDetail)
	// v3.40 T+1 自动拉取：调度器状态与适配层配置（内网可观测）。
	mux.HandleFunc("GET /internal/recon/status", s.reconStatus)
	// v3.41 密钥轮换：活跃密钥与宽限期密钥的配置快照（绝不含密钥本身）。
	mux.HandleFunc("GET /internal/payments/status", s.payKeyStatus)
	// v3.24 服务者对公结算单（替代主播提现：平台分账后对公转账 + 开票，
	// 不存在个人可提现余额）。
	mux.HandleFunc("GET /api/v1/provider/settlements", s.providerSettlements)
	mux.HandleFunc("GET /api/v1/provider/settlements/{period}", s.providerSettlementDetail)
	mux.HandleFunc("POST /api/v1/provider/settlements/{period}/invoice", s.requestSettlementInvoice)
}

func (s *Service) addLedger(orderID, direction, counterparty, memo string, amount int) {
	s.ledger.Put(shared.LedgerEntry{
		ID: shared.NewID("ldg"), OrderID: orderID, Direction: direction,
		AmountFen: amount, Counterparty: counterparty, Memo: memo, CreatedAt: shared.Now(),
	})
}

func (s *Service) createOrder(w http.ResponseWriter, r *http.Request) {
	var in struct {
		SessionID  string `json:"session_id"`
		UserID     string `json:"user_id"`
		ProviderID string `json:"provider_id"`
		// ProviderUserID 是收款服务者的账号号：结算单按它判定归属。
		ProviderUserID string `json:"provider_user_id"`
		AmountFen      int    `json:"amount_fen"`
		// CouponID（v3.24）：可选。用券时 AmountFen 仍是**原价**，
		// 抵扣在这里计算，订单只落净额——结算/分账/退款全部沿用净额口径。
		CouponID string `json:"coupon_id"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if in.AmountFen <= 0 || in.AmountFen > 50000 {
		shared.Fail(w, r, http.StatusBadRequest, "订单金额超出允许范围（单次上限 50000 分）")
		return
	}
	discount := 0
	if in.CouponID != "" {
		// 用券与建单在同一把锁里完成：券的「校验 → 占用」不能跨服务做，
		// 否则并发下单会重复核销同一张券。
		s.couponMu.Lock()
		var why string
		discount, why = s.redeemForOrder(in.UserID, in.CouponID, in.AmountFen)
		s.couponMu.Unlock()
		if why != "" {
			shared.Fail(w, r, http.StatusBadRequest, "券不可用："+why)
			return
		}
	}
	payable := in.AmountFen - discount
	o := shared.Order{
		ID: shared.NewID("ord"), SessionID: in.SessionID, UserID: in.UserID, ProviderID: in.ProviderID,
		ProviderUserID: in.ProviderUserID,
		AmountFen:      payable, State: "frozen", Channel: "pending", CreatedAt: shared.Now(),
		CouponID: in.CouponID, DiscountFen: discount,
	}
	s.orders.Put(o)
	if discount > 0 {
		s.attachCouponOrder(in.CouponID, o.ID)
		// 券成本单列一条流水：面额由平台承担，不与用户实付混在一起，
		// 否则「流水合计」会比「真实收入」多出一块虚增。
		s.addLedger(o.ID, "coupon_discount", "platform_coupon", "权益券抵扣（平台承担）", discount)
	}
	s.addLedger(o.ID, "freeze", o.UserID, "下单冻结服务费用", payable)
	shared.Created(w, r, o)
}

// markPaid 把 frozen 订单推进为 paid 并记一条收款流水。
// 调用方负责完成鉴权（外部直付要求本人、内部推进要求内网令牌、回调要求验签）。
func (s *Service) markPaid(ctx context.Context, id, channel, actor, memo string) (shared.Order, int, string) {
	var zero shared.Order
	o, ok, mutErr := s.orders.Mutate(id, func(v *shared.Order) error {
		if v.State != "frozen" {
			return shared.ErrBadRequest
		}
		v.State, v.Channel, v.PaidAt = "paid", channel, shared.Now()
		return nil
	})
	if !ok {
		return zero, http.StatusNotFound, "订单不存在"
	}
	if mutErr != nil {
		return zero, http.StatusBadRequest, "订单状态不允许支付"
	}
	// 记账方向区分「现金流入」与「预收款转收入」：金币支付的连线单不再产生现金，
	// 只把充值时已收的预付款确认为收入；否则看板上的充值额与消费额会重复计一次。
	dir, ledgerMemo := "in", memo
	if o.Channel == "coins" {
		dir, ledgerMemo = "coin_redeem", "金币余额支付（预收款转收入）："+memo
	}
	s.addLedger(o.ID, dir, o.UserID, ledgerMemo, o.AmountFen)
	// 充值单：现金到账之后才入账金币（幂等键 = 订单号，回调重投不会重复入账）。
	_ = s.creditRecharge(ctx, o)
	_ = shared.Post(ctx, "risk", "/internal/audit", map[string]any{
		"actor": actor, "action": "order.pay." + channel, "target": o.ID,
		"payload": memo + "：amount=" + strconv.Itoa(o.AmountFen) + " channel=" + channel,
	}, nil)
	return o, 0, ""
}

// payInternal 是服务间推进支付的入口：不校验订单归属（调用方已持内网令牌），
// 但仍走同一套状态机与记账，避免演示链路绕开资金记录。
func (s *Service) payInternal(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "仅内部服务可调用")
		return
	}
	// v3.23：允许调用方声明渠道。金币支付传 channel=coins，账本据此记为
	// 「预收款转收入」而不是一笔新的现金流入。
	var in struct {
		Channel string `json:"channel"`
	}
	_ = shared.Decode(r, &in)
	channel := "internal:demo"
	if in.Channel == "coins" {
		channel = "coins"
	}
	o, status, msg := s.markPaid(r.Context(), r.PathValue("id"), channel, "session-svc",
		"内部支付推进（由内部服务驱动状态机）")
	if status != 0 {
		shared.Fail(w, r, status, msg)
		return
	}
	shared.OK(w, r, o)
}

func (s *Service) pay(w http.ResponseWriter, r *http.Request) {
	// 直付只是本地演示的捷径：它没有任何支付凭证，生产环境必须关闭，
	// 否则「点一下就付款成功」会直接绕开持牌机构的收单与对账。
	if !shared.MockPayAllowed() {
		shared.Fail(w, r, http.StatusForbidden, "模拟直付已禁用：生产环境订单须由持牌支付机构回调确认")
		return
	}
	var in struct {
		Channel string `json:"channel"`
	}
	_ = shared.Decode(r, &in)
	if in.Channel == "" {
		in.Channel = "wechat_pay"
	}
	// 只能给自己名下的订单付款：此前任意登录用户都能把别人的订单标成已支付。
	uid, role, _ := shared.Identity(r)
	o, ok := s.orders.Get(r.PathValue("id"))
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "订单不存在")
		return
	}
	if role != "admin" && o.UserID != uid {
		shared.Fail(w, r, http.StatusBadRequest, "订单不属于当前账号")
		return
	}
	paid, status, msg := s.markPaid(r.Context(), o.ID, "mock:"+in.Channel, uid,
		"沙箱直付（未经验签，仅开发配置允许）")
	if status != 0 {
		shared.Fail(w, r, status, msg)
		return
	}
	shared.OK(w, r, paid)
}

func (s *Service) settle(w http.ResponseWriter, r *http.Request) {
	var in struct {
		AmountFen int `json:"amount_fen"`
		Minutes   int `json:"minutes"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	id := r.PathValue("id")
	o, ok := s.orders.Get(id)
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "订单不存在")
		return
	}
	// 注意：这里不再前置拒绝非 paid 状态，否则「重复投递」会被当成失败。
	// 幂等与非法状态都由下面的 CAS 分支区分：已结算 → 200 幂等，其余 → 409。
	amount := in.AmountFen
	if amount <= 0 || amount > o.AmountFen {
		amount = o.AmountFen
	}
	platform := amount * 20 / 100
	provider := amount - platform
	// 状态推进放进 Mutate 里做 CAS：并发的重复结算（session-svc 的资金任务会重投）
	// 只有一次能真正落账，另一次拿到「已结算」后按幂等成功返回，不会重复加账。
	settled, _, mutErr := s.orders.Mutate(id, func(v *shared.Order) error {
		if v.State == "settled" {
			return errOrderSettled
		}
		if v.State != "paid" {
			return shared.ErrBadRequest
		}
		v.State, v.AmountFen = "settled", amount
		return nil
	})
	if errors.Is(mutErr, errOrderSettled) {
		shared.OK(w, r, map[string]any{"order": settled, "idempotent": true, "minutes": in.Minutes})
		return
	}
	if mutErr != nil {
		shared.Fail(w, r, http.StatusConflict, "订单未支付或已退款，不能结算")
		return
	}
	s.addLedger(id, "platform_fee", "platform", "平台服务费 20%", platform)
	s.addLedger(id, "payout", o.ProviderID, "服务者对公分账 80%", provider)
	// 首笔服务结算 → 触发单层邀请奖励（券，不是现金）。失败不影响结算本身。
	s.grantReferralOnFirstService(r.Context(), settled)
	if amount < o.AmountFen {
		s.addLedger(id, "refund", o.UserID, "未消耗时长原路退回", o.AmountFen-amount)
		if o.Channel == "coins" {
			// 金币支付的单：钱在充值时已经收过，这里退的是金币余额而不是再退一笔现金。
			// 幂等键带 ":unused"，与整单退款的 `o.ID` 分开，避免两种退回互相吞掉。
			_, _, _ = s.creditCoins(o.UserID, shared.CoinsFromFen(o.AmountFen-amount),
				"service_refund", id+":unused", "未消耗时长退回金币余额")
		}
	}
	shared.OK(w, r, map[string]any{"order": settled, "platform_fee_fen": platform, "provider_payout_fen": provider, "minutes": in.Minutes})
}

func (s *Service) refund(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Reason string `json:"reason"`
	}
	_ = shared.Decode(r, &in)
	id := r.PathValue("id")
	existing, ok := s.orders.Get(id)
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "订单不存在")
		return
	}
	// 退款直接动钱：只允许下单本人、管理员或内网服务发起，不能让任意登录用户退别人的单。
	uid, role, _ := shared.Identity(r)
	if !shared.IsInternal(r) && role != "admin" && existing.UserID != uid {
		shared.Fail(w, r, http.StatusForbidden, "无权对该订单发起退款")
		return
	}
	// v3.45 step-up：本人经网关发起的退款要求第二因子新鲜度票据
	//（管理员 / 内网服务有自己的鉴权与审计路径，不受本闸门约束）。
	if !shared.IsInternal(r) && role != "admin" && !requireMoneyStepUp(r, uid) {
		stepUpForbidden(w, r)
		return
	}
	o, ok, mutErr := s.orders.Mutate(id, func(v *shared.Order) error {
		// 已退款 → 幂等成功（同一笔钱不能退两次，但重复投递也不该报错）；
		// 已结算 → 409（钱已分账给服务者，必须走线下对账，不能由系统自动退）。
		if v.State == "refunded" {
			return errOrderRefunded
		}
		if v.State == "settled" {
			return errOrderSettled
		}
		v.State = "refunded"
		return nil
	})
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "订单不存在")
		return
	}
	if errors.Is(mutErr, errOrderRefunded) {
		shared.OK(w, r, map[string]any{"order": o, "idempotent": true})
		return
	}
	if errors.Is(mutErr, errOrderSettled) {
		shared.Fail(w, r, http.StatusConflict, "订单已结算分账，不能自动原路退款，需人工对账")
		return
	}
	if mutErr != nil {
		shared.Fail(w, r, http.StatusBadRequest, "当前状态不允许退款")
		return
	}
	s.addLedger(o.ID, "refund", o.UserID, "原路退款："+in.Reason, o.AmountFen)
	// 服务没有发生：券退回可用（有效期不延长）。服务已发生（走 settle）则不退。
	s.restoreCouponForOrder(o)
	if o.Channel == "coins" && o.Kind != "coin_recharge" {
		// 拒麦 / 撤回 / 超时：把预付款退回金币余额（充值时已收现金，不重复退人民币）。
		_, _, _ = s.creditCoins(o.UserID, shared.CoinsFromFen(o.AmountFen),
			"service_refund", o.ID, "邀请未成立退回金币余额："+in.Reason)
	}
	actor := uid
	if shared.IsInternal(r) {
		// 内部投递（session-svc 的资金任务）没有登录态，审计里写明真实发起方。
		actor = "session-svc"
	}
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": actor, "action": "order.refund", "target": o.ID,
		"payload": "退款 reason=" + in.Reason,
	}, nil)
	shared.OK(w, r, o)
}

func (s *Service) getOrder(w http.ResponseWriter, r *http.Request) {
	o, ok := s.orders.Get(r.PathValue("id"))
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "订单不存在")
		return
	}
	// 订单含金额、交易号与分账主体，只对下单本人与管理员开放。
	uid, role, _ := shared.Identity(r)
	if role != "admin" && !shared.IsInternal(r) && o.UserID != uid {
		shared.Fail(w, r, http.StatusForbidden, "无权查看该订单")
		return
	}
	shared.OK(w, r, o)
}

func (s *Service) bills(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	orders := s.orders.Find(func(o shared.Order) bool { return role == "admin" || o.UserID == uid })
	// 流水必须与订单同口径裁剪：复式记账表是全量结构，直接 List 会把其他账号的
	// 交易对手与金额一并返回给普通用户（跨账号资金数据泄露）。
	entries := s.ledger.List()
	if role != "admin" {
		mine := make(map[string]bool, len(orders))
		for _, o := range orders {
			mine[o.ID] = true
		}
		own := make([]shared.LedgerEntry, 0, len(entries))
		for _, e := range entries {
			if mine[e.OrderID] {
				own = append(own, e)
			}
		}
		entries = own
	}
	shared.OK(w, r, map[string]any{"orders": orders, "ledger": entries, "total": len(orders)})
}

func (s *Service) payouts(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	items := s.ledger.Find(func(e shared.LedgerEntry) bool { return e.Direction == "payout" })
	// 分账明细含金额与收款主体，非管理员只能看到与自己订单相关的部分。
	if role != "admin" && !shared.IsInternal(r) {
		mine := make(map[string]bool)
		for _, o := range s.orders.Find(func(o shared.Order) bool { return o.UserID == uid }) {
			mine[o.ID] = true
		}
		own := make([]shared.LedgerEntry, 0, len(items))
		for _, e := range items {
			if mine[e.OrderID] {
				own = append(own, e)
			}
		}
		items = own
	}
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}

func (s *Service) dashboard(w http.ResponseWriter, r *http.Request) {
	paid, settled, refunded, payout := 0, 0, 0, 0
	// v3.23 口径：这里的 paid/settled 只统计**服务消费**订单。
	// 充值单与余额退款单单独计量（见下面的 coins 指标），否则「充 100 → 消费 100」
	// 会被算成 200 元流水，看板立刻失真。
	for _, o := range s.orders.List() {
		if o.Kind == "coin_recharge" || o.Kind == "coin_refund" {
			continue
		}
		if o.State == "paid" || o.State == "settled" {
			paid += o.AmountFen
		}
		if o.State == "settled" {
			settled += o.AmountFen
		}
		if o.State == "refunded" {
			refunded += o.AmountFen
		}
	}
	for _, e := range s.ledger.List() {
		if e.Direction == "payout" {
			payout += e.AmountFen
		}
	}
	_, coins := s.coinOverview(30)
	shared.OK(w, r, map[string]any{
		"order_count": s.orders.Count(), "paid_fen": paid, "settled_fen": settled,
		"refunded_fen": refunded, "provider_payout_fen": payout,
		"coins": coins,
	})
}
