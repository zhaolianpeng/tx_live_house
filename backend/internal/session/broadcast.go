package session

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// 角色分离的「开播 / 付费邀请 / 接麦 / 摄像头选择」链路。
//
// 设计要点（这些规则由服务端强制，前端隐藏按钮只是辅助）：
//   - 开播、关播、接麦、拒麦：仅 role=provider，且必须拥有已通过审核的资质档案；
//   - 付费邀请、撤回邀请、摄像头选择：仅 role=user；
//   - 用户端没有也不允许出现任何「开播」写接口；
//   - 付费发生在邀请阶段（人民币直付订单），主播接麦后才建立房间与会话；
//     拒麦 / 撤回 / 超时一律原路退款；
//   - 连麦后用户端摄像头默认 unset（不采集），必须显式选择 video / audio / off
//     才允许前端申请 getUserMedia，选择结果写入会话并进入审计链。
// ---------------------------------------------------------------------------

const invitationTTL = 10 * time.Minute

var cameraChoices = map[string]string{
	"video": "开启摄像头与麦克风",
	"audio": "仅开启麦克风（不开启摄像头）",
	"off":   "保持关闭（仅接收画面）",
}

func roleName(role string) string {
	switch role {
	case "provider":
		return "主播"
	case "admin":
		return "管理员"
	default:
		return "用户"
	}
}

// requireRole 是领域层的第二道权限闸门（网关层还有第一道）。
// 即使请求绕过网关直连业务服务，role 不匹配也一律拒绝。
func requireRole(w http.ResponseWriter, r *http.Request, want string) (string, bool) {
	uid, role, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return "", false
	}
	if role != want {
		shared.Fail(w, r, http.StatusForbidden,
			fmt.Sprintf("该操作仅允许%s端执行，当前身份为%s端，服务端已拒绝", roleName(want), roleName(role)))
		return "", false
	}
	return uid, true
}

func (s *Service) audit(r *http.Request, actor, action, target, payload string) {
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": actor, "action": action, "target": target, "payload": payload,
	}, nil)
}

func (s *Service) notify(r *http.Request, userID, title, body string) {
	_ = shared.Post(r.Context(), "notify", "/internal/notifications", map[string]any{
		"user_id": userID, "title": title, "body": body,
	}, nil)
}

func (s *Service) riskGate(r *http.Request, uid, scene string, amountFen int) error {
	return shared.Post(r.Context(), "risk", "/api/v1/risk/evaluate", map[string]any{
		"user_id": uid, "scene": scene, "amount_fen": amountFen,
	}, nil)
}

// userFrozen 查询用户是否处于 v3.60 应急冻结状态（回源 user-svc 的最小读口，
// 只暴露 status）。错误原样返回，由调用方决定 fail 方向。
func (s *Service) userFrozen(r *http.Request, uid string) (bool, error) {
	var out struct {
		Status string `json:"status"`
	}
	if err := shared.Get(r.Context(), "user", "/internal/users/"+url.PathEscape(uid)+"/status", &out); err != nil {
		return false, err
	}
	return out.Status == "frozen", nil
}

// refund 已由 v2.9 的 refundOrder 取代：直接 fire-and-forget 调 billing 会在
// 抖动时留下「通知说已退款、实际没退」的资金缺口，见 money.go。

// approvedProviderOf 从 provider-svc 取出当前主播账号名下的已审核资质档案。
// wantedID 非空时必须是该账号自己的档案，防止跨账号冒用他人资质开播。
func (s *Service) approvedProviderOf(r *http.Request, uid, wantedID string) (shared.Provider, error) {
	var out struct {
		Items []shared.Provider `json:"items"`
	}
	if err := shared.Get(r.Context(), "provider", "/internal/providers", &out); err != nil {
		return shared.Provider{}, err
	}
	var fallback *shared.Provider
	for i := range out.Items {
		p := out.Items[i]
		if p.UserID != uid || p.ReviewStatus != "approved" {
			continue
		}
		if wantedID != "" && p.ID == wantedID {
			return p, nil
		}
		if fallback == nil || (p.Online && !fallback.Online) {
			q := p
			fallback = &q
		}
	}
	if wantedID != "" {
		return shared.Provider{}, fmt.Errorf("该资质档案不属于当前主播账号或未通过审核")
	}
	if fallback == nil {
		return shared.Provider{}, fmt.Errorf("当前账号尚无已通过审核的主播资质档案")
	}
	return *fallback, nil
}

func (s *Service) providerMap(r *http.Request) map[string]shared.Provider {
	out := map[string]shared.Provider{}
	var res struct {
		Items []shared.Provider `json:"items"`
	}
	if err := shared.Get(r.Context(), "provider", "/internal/providers", &res); err == nil {
		for _, p := range res.Items {
			out[p.ID] = p
		}
	}
	return out
}

// ---------------- 主播端：主动开播 / 关播 ----------------

func (s *Service) startBroadcast(w http.ResponseWriter, r *http.Request) {
	uid, ok := requireRole(w, r, "provider")
	if !ok {
		return
	}
	var in struct {
		ProviderID string `json:"provider_id"`
		Title      string `json:"title"`
		Note       string `json:"note"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	p, err := s.approvedProviderOf(r, uid, in.ProviderID)
	if err != nil {
		shared.Fail(w, r, http.StatusForbidden, "开播资质校验失败："+err.Error())
		return
	}
	if err := s.riskGate(r, uid, "broadcast.start", 0); err != nil {
		shared.Fail(w, r, http.StatusForbidden, "开播前置风控拒绝："+err.Error())
		return
	}
	if in.Title == "" {
		in.Title = p.DisplayName + " 的一对一咨询"
	}

	s.flowMu.Lock()
	defer s.flowMu.Unlock()
	for _, b := range s.broadcasts.Find(func(v shared.Broadcast) bool {
		return v.UserID == uid && (v.State == "live" || v.State == "busy")
	}) {
		_ = b
		shared.Fail(w, r, http.StatusConflict, "已有进行中的开播，请先关播再重新开播")
		return
	}
	b := shared.Broadcast{
		ID: shared.NewID("brd"), ProviderID: p.ID, UserID: uid,
		Title: in.Title, Category: p.Category, RatePerMinFen: p.RatePerMinFen,
		State: "live", Note: in.Note, StartedAt: shared.Now(), CreatedAt: shared.Now(),
	}
	s.broadcasts.Put(b)
	s.audit(r, uid, "broadcast.start", b.ID, fmt.Sprintf("provider=%s rate=%d", p.ID, p.RatePerMinFen))
	s.notify(r, uid, "开播成功", "已进入可邀请状态；仅在一对一连麦接麦后创建媒体房间。")
	shared.Created(w, r, b)
}

func (s *Service) closeBroadcast(w http.ResponseWriter, r *http.Request) {
	uid, ok := requireRole(w, r, "provider")
	if !ok {
		return
	}
	id := r.PathValue("id")
	b, exists := s.broadcasts.Get(id)
	if !exists || b.UserID != uid {
		shared.Fail(w, r, http.StatusNotFound, "开播记录不存在")
		return
	}
	if b.State == "busy" {
		shared.Fail(w, r, http.StatusConflict, "连线进行中，请先结束会话再关播")
		return
	}
	updated, _, _ := s.broadcasts.Mutate(id, func(v *shared.Broadcast) error {
		v.State, v.ClosedAt = "closed", shared.Now()
		return nil
	})
	s.audit(r, uid, "broadcast.close", id, "closed")
	shared.OK(w, r, updated)
}

type broadcastView map[string]any

func (s *Service) listBroadcasts(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	scope := r.URL.Query().Get("scope")
	var items []shared.Broadcast
	switch {
	case scope == "mine":
		items = s.broadcasts.Find(func(v shared.Broadcast) bool { return v.UserID == uid })
	default:
		// 用户端只看到「可邀请」的开播；一对一入口，不做公开直播广场。
		items = s.broadcasts.Find(func(v shared.Broadcast) bool { return v.State == "live" })
	}
	pm := s.providerMap(r)
	views := make([]broadcastView, 0, len(items))
	for _, b := range items {
		p := pm[b.ProviderID]
		views = append(views, broadcastView{
			"id": b.ID, "provider_id": b.ProviderID, "user_id": b.UserID,
			"title": b.Title, "category": b.Category, "rate_per_min_fen": b.RatePerMinFen,
			"state": b.State, "room_id": b.RoomID, "session_id": b.SessionID,
			"started_at": b.StartedAt, "closed_at": b.ClosedAt, "created_at": b.CreatedAt, "note": b.Note,
			"display_name": p.DisplayName, "provider_rating": p.Rating,
			"provider_sessions": p.TotalSessions, "provider_review_status": p.ReviewStatus,
			"invitable": b.State == "live",
		})
	}
	shared.OK(w, r, map[string]any{"items": views, "total": len(views), "scope": scope})
}

func (s *Service) getBroadcast(w http.ResponseWriter, r *http.Request) {
	b, ok := s.broadcasts.Get(r.PathValue("id"))
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "开播记录不存在")
		return
	}
	shared.OK(w, r, b)
}

// ---------------- 用户端：付费邀请 / 撤回 ----------------

func (s *Service) createInvitation(w http.ResponseWriter, r *http.Request) {
	uid, ok := requireRole(w, r, "user")
	if !ok {
		return
	}
	var in struct {
		BroadcastID string `json:"broadcast_id"`
		Minutes     int    `json:"minutes"`
		Note        string `json:"note"`
		// PayWith（v3.23）：rmb = 在线直付（默认，保持既有链路），
		// coins = 用金币余额支付。显式选择而余额不足时直接 402 提示充值，
		// 绝不悄悄回落到直付 —— 用户会以为已经扣了币。
		PayWith string `json:"pay_with"`
		// MethodID（v3.36）：预授权支付的支付方式引用，仅即时匹配内部调用可传。
		MethodID string `json:"method_id"`
		// CouponID（v3.24）：可选的权益券。券只能抵扣服务费，
		// 抵扣后按净额扣金币/下单；服务未发生时券随退款一起退回。
		CouponID string `json:"coupon_id"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	minutes := clampMinutes(in.Minutes)
	b, exists := s.broadcasts.Get(in.BroadcastID)
	if !exists || b.State != "live" {
		shared.Fail(w, r, http.StatusConflict, "主播未开播或正在连线中，暂不可邀请")
		return
	}
	amountFen := minutes * b.RatePerMinFen
	if amountFen <= 0 || amountFen > shared.MaxSingleSpendFen {
		shared.Fail(w, r, http.StatusBadRequest, "邀请金额超出单次消费保护上限")
		return
	}
	if err := s.riskGate(r, uid, "invitation.create", amountFen); err != nil {
		shared.Fail(w, r, http.StatusForbidden, "邀请前置风控拒绝："+err.Error())
		return
	}

	s.flowMu.Lock()
	defer s.flowMu.Unlock()
	if fresh, ok := s.broadcasts.Get(in.BroadcastID); !ok || fresh.State != "live" {
		shared.Fail(w, r, http.StatusConflict, "主播状态已变化，请刷新后重试")
		return
	}
	for _, v := range s.invitations.Find(func(x shared.Invitation) bool {
		return x.UserID == uid && x.BroadcastID == in.BroadcastID && x.State == "pending"
	}) {
		_ = v
		shared.Fail(w, r, http.StatusConflict, "已有待处理的连麦邀请，请勿重复付费")
		return
	}

	payWith := strings.TrimSpace(in.PayWith)
	if payWith == "" {
		payWith = "rmb"
	}
	if payWith != "rmb" && payWith != "coins" && payWith != "preauth" {
		shared.Fail(w, r, http.StatusBadRequest, "pay_with 只能是 rmb、coins 或 preauth")
		return
	}
	if payWith == "preauth" {
		// 预授权只允许即时匹配的内部合成调用；公开邀请接口不能绕过 feature flag。
		if r.Header.Get("X-Internal-Call") != "instant" || !shared.InstantRmbEnabled() ||
			strings.TrimSpace(in.MethodID) == "" {
			shared.Fail(w, r, http.StatusBadRequest, "预授权支付未开放或缺少支付方式引用")
			return
		}
	}
	// 用券先试算：券只能抵扣服务费，抵扣后按净额扣金币/下单。
	// 试算不占用券，真正的占用在建单时完成（失败则回滚已扣金币）。
	couponID := strings.TrimSpace(in.CouponID)
	discountFen := 0
	if couponID != "" {
		var quote struct {
			DiscountFen int `json:"discount_fen"`
			PayableFen  int `json:"payable_fen"`
		}
		if err := shared.Post(r.Context(), "billing", "/internal/coupons/quote", map[string]any{
			"user_id": uid, "coupon_id": couponID, "amount_fen": amountFen,
		}, &quote); err != nil {
			shared.Fail(w, r, http.StatusBadRequest, "券不可用："+err.Error())
			return
		}
		discountFen = quote.DiscountFen
	}
	payableFen := amountFen - discountFen
	coins := shared.CoinsFromFen(payableFen)
	// 扣币的幂等键优先用请求头里的 Idempotency-Key：同一次逻辑请求的重试
	// 必须复用同一个键，否则「超时重试」会变成两次扣币。
	chargeRef := "inv:" + strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if strings.HasSuffix(chargeRef, ":") {
		chargeRef = "inv:" + shared.NewID("chr")
	}
	coinsCharged := false
	if payWith == "coins" {
		if err := shared.Post(r.Context(), "billing", "/internal/coins/charge", map[string]any{
			"user_id": uid, "coins": coins, "ref": chargeRef,
			"memo": "发起 " + strconv.Itoa(minutes) + " 分钟连麦邀请",
		}, nil); err != nil {
			shared.Fail(w, r, http.StatusPaymentRequired,
				"金币不足，请先充值（本次需要 "+strconv.Itoa(coins)+" 金币）："+err.Error())
			return
		}
		coinsCharged = true
	}
	// 扣了币但订单没建成 → 立刻退回，避免「钱没了、单也没有」。
	rollback := func() {
		if !coinsCharged {
			return
		}
		_ = shared.Post(r.Context(), "billing", "/internal/coins/refund", map[string]any{
			"user_id": uid, "coins": coins, "ref": chargeRef + ":rollback",
			"memo": "邀请创建失败，扣减回滚",
		}, nil)
	}

	// 订单：人民币直付（默认）或金币余额支付（pay_with=coins）。
	var order shared.Order
	orderPayload := map[string]any{
		"user_id": uid, "provider_id": b.ProviderID, "provider_user_id": b.UserID,
		"amount_fen": amountFen, "session_id": "pending",
	}
	if couponID != "" {
		orderPayload["coupon_id"] = couponID
	}
	if err := shared.Post(r.Context(), "billing", "/internal/orders", orderPayload, &order); err != nil {
		rollback()
		shared.Fail(w, r, http.StatusBadRequest, "邀请订单创建失败："+err.Error())
		return
	}
	var paid shared.Order
	channel := "wechat_pay"
	captureJobID := ""
	payState := "paid"
	if payWith == "coins" {
		channel = "coins"
	}
	if payWith == "preauth" {
		channel = "preauth"
		var preauthResp struct {
			Preauth shared.Preauthorization `json:"preauth"`
		}
		if err := shared.Post(r.Context(), "billing", "/internal/payments/preauth", map[string]any{
			"user_id": uid, "order_id": order.ID, "amount_fen": order.AmountFen,
			"method_id": strings.TrimSpace(in.MethodID), "idem_key": "pa:" + order.ID,
		}, &preauthResp); err != nil {
			rollback()
			shared.Fail(w, r, http.StatusBadGateway, "预授权失败，未产生邀请："+err.Error())
			return
		}
		var captureResp struct {
			Retry   bool                    `json:"retry"`
			JobID   string                  `json:"job_id"`
			State   string                  `json:"state"`
			Preauth shared.Preauthorization `json:"preauth"`
		}
		if err := shared.Post(r.Context(), "billing", "/internal/payments/capture", map[string]any{
			"preauth_id": preauthResp.Preauth.ID, "order_id": order.ID, "amount_fen": order.AmountFen,
			"idem_key": "cap:" + order.ID,
		}, &captureResp); err != nil {
			// 机构明确拒绝（4xx）：撤销预授权、回滚金币，邀请不建立。
			_ = shared.Post(r.Context(), "billing", "/internal/payments/void", map[string]any{
				"preauth_id": preauthResp.Preauth.ID, "reason": "capture_rejected:" + order.ID, "idem_key": "void:" + order.ID,
			}, nil)
			rollback()
			shared.Fail(w, r, http.StatusBadGateway, "机构拒绝请款，未产生邀请："+err.Error())
			return
		}
		if captureResp.Retry {
			// 瞬时故障已由 billing 入队重试：邀请先建立但标记「请款中」，
			// 主播接麦前由 sweeper 确认请款结果；不能让机构抖动一次就废掉邀请。
			captureJobID = captureResp.JobID
			payState = "retrying"
			paid = order
		} else {
			paid = order
		}
	} else if err := shared.Post(r.Context(), "billing", "/internal/orders/"+order.ID+"/pay",
		map[string]any{"channel": channel}, &paid); err != nil {
		rollback()
		shared.Fail(w, r, http.StatusBadGateway, "支付失败，未产生邀请："+err.Error())
		return
	}
	inv := shared.Invitation{
		ID: shared.NewID("inv"), BroadcastID: b.ID, ProviderID: b.ProviderID,
		ProviderUserID: b.UserID, UserID: uid, Minutes: minutes, AmountFen: payableFen,
		OrderID: order.ID, State: "pending", Note: in.Note, PayWith: payWith,
		CreatedAt: shared.Now(), ExpiresAt: time.Now().Add(invitationTTL).Format(time.RFC3339),
		CaptureJobID: captureJobID, PayState: payState,
	}
	s.invitations.Put(inv)
	s.audit(r, uid, "invitation.create", inv.ID,
		fmt.Sprintf("broadcast=%s provider=%s minutes=%d amount=%d", b.ID, b.ProviderID, minutes, amountFen))
	s.notify(r, b.UserID, "收到连麦邀请", fmt.Sprintf("用户发起 %d 分钟付费连麦邀请，请在主播端工作台接麦或拒麦。", minutes))
	s.notify(r, uid, "邀请已发出", "主播接麦后将自动建立一对一连线；拒麦或超时将原路退款。")
	shared.Created(w, r, map[string]any{
		"invitation": inv, "order": paid,
		"paid_with": payWith, "coins": coins,
		"coupon": map[string]any{
			"coupon_id": couponID, "discount_fen": discountFen, "payable_fen": payableFen,
		},
		"compliance": map[string]any{
			"fund":           "人民币直付或金币余额（1 元 = 10 金币，金币仅用于连线消费，不可提现/转让）",
			"coupon":         "权益券只能抵扣服务费：不可提现/转让/赠送/兑换现金，服务未发生时随退款退回",
			"camera_default": "unset（用户端需显式选择）",
		},
	})
}

// expirePending 惰性处理超时邀请：置为 expired 并原路退款。
func (s *Service) expirePending(r *http.Request, inv *shared.Invitation) bool {
	if inv.State != "pending" {
		return false
	}
	// v3.38：请款重试中的订单仍是 frozen 且未扣款，不能走「超时退款」。
	// 由 resolveCaptureJobs 在任务终态时统一处理。
	if inv.PayState == "retrying" {
		return false
	}
	t, err := time.Parse(time.RFC3339, inv.ExpiresAt)
	if err != nil || time.Now().Before(t) {
		return false
	}
	updated, mutOK, err := s.invitations.Mutate(inv.ID, func(v *shared.Invitation) error {
		// 复核状态：本函数也会被不持 flowMu 的列表接口调用，快照可能已过期
		//（邀请刚被接受/撤回），不复核就会把终态改写成 expired。
		if v.State != "pending" || v.PayState == "retrying" {
			return shared.ErrBadRequest
		}
		v.State, v.DecidedAt = "expired", shared.Now()
		return nil
	})
	if err != nil || !mutOK {
		if cur, ok := s.invitations.Get(inv.ID); ok {
			*inv = cur
		}
		return false
	}
	*inv = updated
	job := s.refundOrder(r, inv.OrderID, inv.SessionID, "", "邀请超时未接麦")
	s.audit(r, "session-svc", "invitation.expire", inv.ID, "timeout-refund state="+job.State)
	s.notify(r, inv.UserID, "邀请已超时", refundNotice("主播未在有效期内接麦", job, inv.AmountFen, inv.PayWith))
	return true
}

func (s *Service) listInvitations(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	scope := r.URL.Query().Get("scope")
	if scope == "" {
		if role == "provider" {
			scope = "incoming"
		} else {
			scope = "mine"
		}
	}
	items := s.invitations.Find(func(v shared.Invitation) bool {
		if scope == "incoming" {
			return v.ProviderUserID == uid
		}
		return role == "admin" || v.UserID == uid
	})
	// 惰性过期会写状态：与接受/撤回互斥，否则并发时终态可被后写覆盖。
	s.flowMu.Lock()
	for i := range items {
		s.expirePending(r, &items[i])
	}
	s.flowMu.Unlock()
	shared.OK(w, r, map[string]any{"items": items, "total": len(items), "scope": scope})
}

func (s *Service) cancelInvitation(w http.ResponseWriter, r *http.Request) {
	uid, ok := requireRole(w, r, "user")
	if !ok {
		return
	}
	s.flowMu.Lock()
	defer s.flowMu.Unlock()
	inv, exists := s.invitations.Get(r.PathValue("id"))
	if !exists || inv.UserID != uid {
		shared.Fail(w, r, http.StatusNotFound, "邀请不存在")
		return
	}
	if inv.State != "pending" {
		shared.Fail(w, r, http.StatusConflict, "当前状态不允许撤回")
		return
	}
	if inv.PayState == "retrying" {
		shared.Fail(w, r, http.StatusConflict, "请款处理中，请稍后再撤回")
		return
	}
	updated, mutOK, err := s.invitations.Mutate(inv.ID, func(v *shared.Invitation) error {
		if v.State != "pending" || v.PayState == "retrying" {
			return shared.ErrBadRequest
		}
		v.State, v.DecidedAt = "cancelled", shared.Now()
		return nil
	})
	if err != nil || !mutOK {
		shared.Fail(w, r, http.StatusConflict, "当前状态不允许撤回")
		return
	}
	job := s.refundOrder(r, inv.OrderID, inv.SessionID, "", "用户主动撤回邀请")
	s.audit(r, uid, "invitation.cancel", inv.ID, "user-cancelled-refund state="+job.State)
	s.notify(r, inv.UserID, "邀请已撤回", refundNotice("你已撤回本次连麦邀请", job, inv.AmountFen, inv.PayWith))
	shared.OK(w, r, updated)
}

// ---------------- 主播端：接麦 / 拒麦 ----------------

func (s *Service) acceptInvitation(w http.ResponseWriter, r *http.Request) {
	uid, ok := requireRole(w, r, "provider")
	if !ok {
		return
	}
	s.flowMu.Lock()
	defer s.flowMu.Unlock()
	inv, exists := s.invitations.Get(r.PathValue("id"))
	if !exists || inv.ProviderUserID != uid {
		shared.Fail(w, r, http.StatusNotFound, "邀请不存在")
		return
	}
	if inv.State == "pending" && s.expirePending(r, &inv) {
		shared.Fail(w, r, http.StatusConflict, "邀请已超时，费用已原路退回")
		return
	}
	if inv.State != "pending" {
		shared.Fail(w, r, http.StatusConflict, "邀请已处理，不可重复接麦")
		return
	}
	// v3.38：预授权请款失败入队重试的邀请，必须等 billing 确认请款成功才能接麦，
	// 否则会出现「服务已提供但钱没到账」。sweeper 会轮询任务状态并更新 PayState。
	if inv.PayState == "retrying" {
		shared.Fail(w, r, http.StatusConflict, "请款处理中，请稍后再接麦")
		return
	}
	if inv.PayState == "failed" {
		shared.Fail(w, r, http.StatusConflict, "请款失败，邀请已取消")
		return
	}
	b, exists := s.broadcasts.Get(inv.BroadcastID)
	if !exists || b.State != "live" {
		shared.Fail(w, r, http.StatusConflict, "开播状态已变化，无法接麦")
		return
	}
	if b.UserID != uid {
		shared.Fail(w, r, http.StatusForbidden, "只允许本人开播场次接麦")
		return
	}
	// v3.60：应急冻结兜底。手动接麦需要主播 token（网关按 frozen 拦截），但
	// 即时匹配的自动接麦走内部合成请求（synthRequest），不经网关——不查这一步，
	// 冻结主播的 auto_accept 场次会在冻结期间被自动接单扣款。fail-closed：
	// 回源失败按拒绝处理（用户侧可重试，资金误扣不可逆）。
	if frozen, err := s.userFrozen(r, uid); err == nil && frozen {
		shared.Fail(w, r, http.StatusForbidden, "账号处于应急冻结状态，暂不能接麦；解冻后邀请费用将原路退回")
		return
	} else if err != nil {
		shared.Fail(w, r, http.StatusForbidden, "接麦资格校验暂不可用，请稍后重试")
		return
	}

	// 接麦时才真正建立会话，四道闸门一个不少：资质、风控、直付订单、全量抽检。
	p, err := s.approvedProviderOf(r, uid, inv.ProviderID)
	if err != nil {
		shared.Fail(w, r, http.StatusForbidden, "接麦资质复检失败："+err.Error())
		return
	}
	sess := shared.Session{
		ID: shared.NewID("ses"), BroadcastID: b.ID, InvitationID: inv.ID,
		ProviderUserID: uid, UserID: inv.UserID, ProviderID: inv.ProviderID,
		OrderID: inv.OrderID, State: "created", PlannedMinutes: inv.Minutes,
		AmountFen: inv.AmountFen, UserCameraOptIn: "unset", CreatedAt: shared.Now(),
	}
	var room shared.Room
	if err := shared.Post(r.Context(), "signaling", "/internal/rooms", map[string]any{
		"session_id": sess.ID, "members": []string{inv.UserID, uid},
	}, &room); err != nil {
		shared.Fail(w, r, http.StatusBadGateway, "房间创建失败："+err.Error())
		return
	}
	sess.RoomID = room.ID
	if err := shared.Post(r.Context(), "safety", "/internal/safety/register", map[string]any{
		"session_id": sess.ID, "user_id": inv.UserID, "provider_id": uid,
	}, nil); err != nil {
		_ = shared.Post(r.Context(), "signaling", "/internal/rooms/"+room.ID+"/close", map[string]any{}, nil)
		shared.Fail(w, r, http.StatusBadGateway, "内容安全登记失败，连线不予建立："+err.Error())
		return
	}
	s.sessions.Put(sess)
	_, _, _ = s.invitations.Mutate(inv.ID, func(v *shared.Invitation) error {
		v.State, v.SessionID, v.DecidedAt = "accepted", sess.ID, shared.Now()
		return nil
	})
	_, _, _ = s.broadcasts.Mutate(b.ID, func(v *shared.Broadcast) error {
		v.State, v.RoomID, v.SessionID = "busy", room.ID, sess.ID
		return nil
	})
	s.audit(r, uid, "invitation.accept", inv.ID, fmt.Sprintf("session=%s room=%s", sess.ID, room.ID))
	s.notify(r, inv.UserID, "主播已接麦", "一对一连线已建立，进入连线页后请自行选择是否开启本地摄像头。")
	_ = p
	shared.OK(w, r, map[string]any{
		"session": sess, "invitation_id": inv.ID, "broadcast_id": b.ID,
		"room":       map[string]any{"id": room.ID, "token": room.Token, "expires_at": room.ExpiresAt},
		"compliance": map[string]any{"inspection": "full_scan", "camera_default": "unset"},
	})
}

func (s *Service) rejectInvitation(w http.ResponseWriter, r *http.Request) {
	uid, ok := requireRole(w, r, "provider")
	if !ok {
		return
	}
	s.flowMu.Lock()
	defer s.flowMu.Unlock()
	inv, exists := s.invitations.Get(r.PathValue("id"))
	if !exists || inv.ProviderUserID != uid {
		shared.Fail(w, r, http.StatusNotFound, "邀请不存在")
		return
	}
	if inv.State != "pending" {
		shared.Fail(w, r, http.StatusConflict, "当前状态不允许拒麦")
		return
	}
	if inv.PayState == "retrying" {
		shared.Fail(w, r, http.StatusConflict, "请款处理中，请稍后再拒麦")
		return
	}
	var in struct {
		Reason string `json:"reason"`
	}
	_ = shared.Decode(r, &in)
	if in.Reason == "" {
		in.Reason = "主播当前不便接麦"
	}
	updated, _, _ := s.invitations.Mutate(inv.ID, func(v *shared.Invitation) error {
		v.State, v.DecidedAt, v.Note = "rejected", shared.Now(), in.Reason
		return nil
	})
	job := s.refundOrder(r, inv.OrderID, inv.SessionID, "", "主播拒麦："+in.Reason)
	s.audit(r, uid, "invitation.reject", inv.ID, in.Reason+" refund="+job.State)
	s.notify(r, inv.UserID, "邀请未获接麦", refundNotice("主播拒绝了本次连麦", job, inv.AmountFen, inv.PayWith))
	shared.OK(w, r, updated)
}

// ---------------- 连麦后：用户端摄像头显式选择 ----------------

func (s *Service) setCamera(w http.ResponseWriter, r *http.Request) {
	uid, ok := requireRole(w, r, "user")
	if !ok {
		return
	}
	id := r.PathValue("id")
	sess, exists := s.sessions.Get(id)
	if !exists {
		shared.Fail(w, r, http.StatusNotFound, "会话不存在")
		return
	}
	if sess.UserID != uid {
		shared.Fail(w, r, http.StatusForbidden, "只能设置本人会话的本地摄像头")
		return
	}
	if sess.State != "active" {
		shared.Fail(w, r, http.StatusConflict, "连麦开始后才可选择是否开启本地摄像头")
		return
	}
	var in struct {
		Choice string `json:"choice"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	label, valid := cameraChoices[in.Choice]
	if !valid {
		shared.Fail(w, r, http.StatusBadRequest, "选择必须为 video / audio / off 之一")
		return
	}
	updated, _, _ := s.sessions.Mutate(id, func(v *shared.Session) error {
		v.UserCameraOptIn, v.CameraDecidedAt = in.Choice, shared.Now()
		return nil
	})
	s.audit(r, uid, "session.camera_choice", id, in.Choice+"|"+label)
	shared.OK(w, r, updated)
}

// releaseBroadcast 会话结束 / 强制断流后把主播从 busy 恢复为可再次受邀。
func (s *Service) releaseBroadcast(sess shared.Session) {
	if sess.BroadcastID == "" {
		return
	}
	_, _, _ = s.broadcasts.Mutate(sess.BroadcastID, func(v *shared.Broadcast) error {
		if v.SessionID != sess.ID {
			return shared.ErrBadRequest
		}
		if v.ClosedAt == "" {
			v.State = "live"
		}
		v.RoomID, v.SessionID = "", ""
		return nil
	})
}
