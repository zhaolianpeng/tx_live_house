package session

import (
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// 呼叫 / 未接 / 爽约状态机与定时补偿（v1.4 / P0）
//
// 合规要点：
//   - 呼叫只发生在「主播接麦后建立的会话」内，不产生新的公开入口或围观能力；
//   - 未接、拒接、撤回一律原路退款，绝不产生平台余额、代金券、积分或虚拟币；
//   - 爽约补偿只有两种：已支付订单原路退款、未收费预约的「优先重新预约」权益；
//   - 补偿动作写审计链并向双方发站内信，用户可在账户中心查到全部记录；
//   - 除惰性过期外，session-svc 自带后台 sweep 定时补偿，避免请求不打就不结算。
// ---------------------------------------------------------------------------

const defaultRingSeconds = 45

func envInt(key string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(key)); err == nil && v > 0 {
		return v
	}
	return def
}

func ringSeconds(asked int) int {
	if asked <= 0 {
		asked = envInt("CALL_RING_SECONDS", defaultRingSeconds)
	}
	if asked < 5 {
		asked = 5
	}
	if asked > 120 {
		asked = 120
	}
	return asked
}

// backgroundRequest 供定时补偿任务构造一个只携带 context 的内部请求。
func backgroundRequest() *http.Request {
	r, _ := http.NewRequest(http.MethodPost, "http://session-svc/internal/calls/sweep", nil)
	return r
}

// StartSweeper 启动后台定时补偿；间隔可用 SWEEP_INTERVAL_SECONDS 覆盖。
func (s *Service) StartSweeper() {
	interval := envInt("SWEEP_INTERVAL_SECONDS", 10)
	go func() {
		t := time.NewTicker(time.Duration(interval) * time.Second)
		defer t.Stop()
		for range t.C {
			s.sweep(backgroundRequest())
		}
	}()
}

// sweep 是幂等的补偿入口：过期未接呼叫、爽约预约、已结束会话的呼叫收尾，
// 以及 v2.9 的资金出站任务投递（结算 / 退款的重试队列）。
func (s *Service) sweep(req *http.Request) {
	s.flowMu.Lock()
	defer s.flowMu.Unlock()
	s.expireRingingCalls(req)
	s.expireBookings()
	s.detectNoShowBookings(req)
	s.reclaimOrphanSlots(req)
	s.reclaimCallGates(req)
	s.completeAnsweredCalls(req)
	s.dispatchMoney(req)
	// v3.38：请款重试队列的邀请在接麦前须确认结果，sweeper 轮询并推进终态。
	s.resolveCaptureJobs(req)
	// v3.30：即时排队租约回收 + 已扣费未签同意书的超时退款。
	// 注意：这里不调用 assignInstant —— 那会再次进入 createInvitation 的 flowMu。
	s.expireInstantSweep(req)
}

func (s *Service) internalSweep(w http.ResponseWriter, r *http.Request) {
	// 手工触发一轮补偿会动到资金动作（退款 / 结算），只对内网服务开放。
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "仅内网服务可触发补偿巡检")
		return
	}
	s.sweep(r)
	pending, dead := 0, 0
	for _, j := range s.moneyJobs.List() {
		switch j.State {
		case moneyStatePending:
			pending++
		case moneyStateDead:
			dead++
		}
	}
	shared.OK(w, r, map[string]any{
		"call_total": s.calls.Count(), "compensation_total": s.compensations.Count(),
		"booking_no_show": len(s.bookings.Find(func(b shared.Booking) bool { return b.Status == "no_show" })),
		"money_pending":   pending, "money_dead": dead,
		"swept_at": shared.Now(),
	})
}

func (s *Service) callsOf(sessionID string) []shared.CallRecord {
	items := s.calls.Find(func(v shared.CallRecord) bool { return v.SessionID == sessionID })
	sort.Slice(items, func(i, j int) bool { return items[i].CreatedAt > items[j].CreatedAt })
	return items
}

// currentCall 取该会话最近一次呼叫；重复呼叫时只允许保留一条 ringing。
func (s *Service) currentCall(sessionID string) (shared.CallRecord, bool) {
	items := s.callsOf(sessionID)
	if len(items) == 0 {
		return shared.CallRecord{}, false
	}
	return items[0], true
}

func (s *Service) expireRingingCalls(req *http.Request) {
	for _, c := range s.calls.Find(func(v shared.CallRecord) bool { return v.State == "ringing" }) {
		t, err := time.Parse(time.RFC3339, c.ExpiresAt)
		if err != nil || time.Now().Before(t) {
			continue
		}
		s.settleCall(req, c, "missed", "呼叫超时未接", "系统定时补偿")
	}
}

// settleCall 统一收尾：改状态 → 生成补偿记录 → 原路退款 → 通知双方 → 写审计。
func (s *Service) settleCall(req *http.Request, c shared.CallRecord, state, reason, actor string) shared.CallRecord {
	updated, _, _ := s.calls.Mutate(c.ID, func(v *shared.CallRecord) error {
		if v.State != c.State {
			return shared.ErrBadRequest
		}
		v.State, v.DecidedAt, v.DecidedBy, v.Reason = state, shared.Now(), actor, reason
		return nil
	})
	if updated.State != state {
		return updated
	}
	sess, _ := s.sessions.Get(c.SessionID)
	comp := s.issueCompensation(req, shared.Compensation{
		CallID: c.ID, SessionID: c.SessionID, UserID: c.CalleeID,
		Type: "refund", RefundFen: sess.AmountFen, OrderID: sess.OrderID, Reason: reason,
	})
	linked, _, _ := s.calls.Mutate(c.ID, func(v *shared.CallRecord) error {
		v.CompensationID = comp.ID
		return nil
	})
	// 退款不再 fire-and-forget：登记到资金任务表并立即投递一次。失败会按退避重试，
	// 补偿记录上的 refund_state 让用户看到「处理中 / 已到账」，而不是永远 issued。
	_, _, _ = s.compensations.Mutate(comp.ID, func(v *shared.Compensation) error {
		v.RefundJobID = moneyJobID(moneyKindRefund, sess.OrderID)
		v.RefundState = moneyStatePending
		return nil
	})
	job := s.refundOrder(req, sess.OrderID, c.SessionID, comp.ID, reason)
	// 呼叫已收尾，立刻让出会话级凭证：否则该会话要等到租约到期才能再次呼叫。
	s.releaseCallGate(c.SessionID, c.ID)
	s.notify(req, c.CalleeID, "呼叫未接通", refundNotice("本次呼叫未接通", job, sess.AmountFen))
	s.notify(req, c.CallerID, "呼叫未接通", "对端未在振铃时限内应答，款项将原路退回。")
	s.audit(req, actor, "call."+state, c.ID, reason+" comp="+comp.ID+" refund="+job.State)
	return linked
}

// refundNotice 按投递结果给出诚实的用户提示：没真退成功就不能说「已退回」。
// refundNotice 生成退款文案。payWith 是可变参数（v3.23）：只有金币支付的邀请
// 才需要说清「退回的是金币余额」，其余场景保持原来的「原路退回」措辞。
func refundNotice(prefix string, job shared.MoneyJob, amountFen int, payWith ...string) string {
	coin := len(payWith) > 0 && payWith[0] == "coins"
	if coin && job.State == moneyStateDone {
		return fmt.Sprintf("%s，%d 金币已退回你的金币余额（可在「我的钱包」查看，或申请原路退现）。",
			prefix, shared.CoinsFromFen(amountFen))
	}
	switch job.State {
	case moneyStateDone:
		return fmt.Sprintf("%s，%d 分已原路退回，可在补偿记录中查看。", prefix, amountFen)
	case moneyStateDead:
		return fmt.Sprintf("%s，退款入账遇到异常，已转人工处理（任务 %s），客服会与你联系。", prefix, job.ID)
	default:
		return fmt.Sprintf("%s，%d 分退款正在处理，到账后会再通知你（任务 %s）。", prefix, amountFen, job.ID)
	}
}

func (s *Service) issueCompensation(req *http.Request, c shared.Compensation) shared.Compensation {
	c.ID = shared.NewID("cmp")
	c.State = "issued"
	c.CreatedAt = shared.Now()
	s.compensations.Put(c)
	s.audit(req, "compensator", "compensation.issue", c.ID,
		fmt.Sprintf("type=%s user=%s refund_fen=%d reason=%s", c.Type, c.UserID, c.RefundFen, c.Reason))
	s.notify(req, c.UserID, "服务异常补偿", fmt.Sprintf(
		"补偿类型：%s；原因：%s。%s", compensationName(c.Type), c.Reason,
		func() string {
			if c.Type == "refund" {
				return "已支付金额将原路退回，不产生任何平台余额。"
			}
			return "已为你登记优先重新预约权益，不产生任何资金动作。"
		}()))
	return c
}

func compensationName(t string) string {
	if t == "refund" {
		return "原路退款"
	}
	return "优先重新预约"
}

// completeAnsweredCalls 会话结束后把已接通呼叫收尾，避免呼叫状态悬挂。
func (s *Service) completeAnsweredCalls(req *http.Request) {
	for _, c := range s.calls.Find(func(v shared.CallRecord) bool { return v.State == "answered" }) {
		sess, ok := s.sessions.Get(c.SessionID)
		if !ok || (sess.State != "ended" && sess.State != "terminated") {
			continue
		}
		_, _, _ = s.calls.Mutate(c.ID, func(v *shared.CallRecord) error {
			v.State, v.DecidedAt = "completed", shared.Now()
			return nil
		})
		s.audit(req, "compensator", "call.completed", c.ID, "session="+sess.State)
	}
}

// detectNoShowBookings 对已确认但超过约定时段仍未建立会话的预约做爽约补偿。
func (s *Service) detectNoShowBookings(req *http.Request) {
	grace := envInt("NO_SHOW_GRACE_MINUTES", 10)
	for _, b := range s.bookings.Find(func(v shared.Booking) bool { return v.Status == "confirmed" }) {
		start := slotTime(b.Date, b.StartTime)
		if start.IsZero() || time.Now().Before(start.Add(time.Duration(grace)*time.Minute)) {
			continue
		}
		hasSession := len(s.sessions.Find(func(v shared.Session) bool { return v.BookingID == b.ID })) > 0
		if hasSession {
			continue
		}
		s.markNoShow(req, b, "约定时段已过，服务者未开播（定时补偿）", "系统定时补偿")
	}
}

func (s *Service) markNoShow(req *http.Request, b shared.Booking, reason, actor string) {
	updated, _, _ := s.bookings.Mutate(b.ID, func(v *shared.Booking) error {
		if v.Status != "confirmed" {
			return shared.ErrBadRequest
		}
		v.Status, v.DecidedAt = "no_show", shared.Now()
		return nil
	})
	if updated.Status != "no_show" {
		return
	}
	s.releaseSlot(b.SlotID, b.ID)
	// 预约阶段从未收费，因此补偿不含资金动作，只登记优先重新预约。
	s.issueCompensation(req, shared.Compensation{
		BookingID: b.ID, UserID: b.UserID, Type: "priority_rebooking",
		RefundFen: 0, Reason: reason,
	})
	s.notify(req, b.ProviderUserID, "预约爽约已处理", fmt.Sprintf("预约 %s 未按约定时段开播，时段已释放。", b.ID))
	s.audit(req, actor, "booking.no_show", b.ID, reason)
}

// ---------------- 主播端：发起呼叫 ----------------

func (s *Service) createCall(w http.ResponseWriter, r *http.Request) {
	uid, ok := requireRole(w, r, "provider")
	if !ok {
		return
	}
	id := r.PathValue("id")
	sess, exists := s.sessions.Get(id)
	if !exists {
		shared.Fail(w, r, http.StatusNotFound, "会话不存在")
		return
	}
	if sess.ProviderUserID != uid {
		shared.Fail(w, r, http.StatusForbidden, "只能呼叫本人会话中的用户")
		return
	}
	if sess.State != "created" {
		shared.Fail(w, r, http.StatusConflict, "仅待开始的会话可发起呼叫")
		return
	}
	var in struct {
		RingSeconds int `json:"ring_seconds"`
	}
	_ = shared.Decode(r, &in)
	seconds := ringSeconds(in.RingSeconds)

	s.flowMu.Lock()
	defer s.flowMu.Unlock()
	s.expireRingingCalls(r)
	call := shared.CallRecord{
		ID: shared.NewID("call"), SessionID: id, RoomID: sess.RoomID,
		CallerID: uid, CalleeID: sess.UserID, State: "ringing",
		RingSeconds: seconds, CreatedAt: shared.Now(),
		ExpiresAt: time.Now().Add(time.Duration(seconds) * time.Second).Format(time.RFC3339),
	}
	// 跨实例单写者：同一会话同时只允许一条振铃呼叫。进程内 flowMu 只对本实例有效，
	// 两个实例各自「先查再插」会各插一条，所以这条不变量必须落到存储层凭证上。
	if _, ok := s.claimCallGate(id, call.ID, time.Duration(seconds)*time.Second); !ok {
		shared.Fail(w, r, http.StatusConflict, "已有进行中的呼叫，请等待应答或超时")
		return
	}
	s.calls.Put(call)
	s.notify(r, sess.UserID, "主播正在呼叫你",
		fmt.Sprintf("请在 %d 秒内应答；超时未接将自动原路退款，不产生任何平台余额。", seconds))
	s.audit(r, uid, "call.ring", call.ID,
		fmt.Sprintf("session=%s ring_seconds=%d", id, seconds))
	shared.Created(w, r, map[string]any{
		"call":       call,
		"compliance": map[string]any{"on_timeout": "原路退款", "no_wallet": true},
	})
}

// ---------------- 会话双方：查询呼叫 ----------------

func (s *Service) getCall(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	id := r.PathValue("id")
	sess, exists := s.sessions.Get(id)
	if !exists {
		shared.Fail(w, r, http.StatusNotFound, "会话不存在")
		return
	}
	if !canAccess(sess, uid, role) {
		shared.Fail(w, r, http.StatusForbidden, "非本会话参与者")
		return
	}
	s.flowMu.Lock()
	s.expireRingingCalls(r)
	call, found := s.currentCall(id)
	s.flowMu.Unlock()
	consented := false
	for _, c := range s.consents.Find(func(v shared.Consent) bool {
		return v.SessionID == id && v.UserID == sess.UserID
	}) {
		_ = c
		consented = true
		break
	}
	shared.OK(w, r, map[string]any{
		"call": call, "found": found, "consented": consented,
		"consent_version": ConsentVersion, "server_time": shared.Now(),
	})
}

// ---------------- 用户端：应答 / 拒接 ----------------

func (s *Service) answerCall(w http.ResponseWriter, r *http.Request) {
	uid, ok := requireRole(w, r, "user")
	if !ok {
		return
	}
	s.flowMu.Lock()
	defer s.flowMu.Unlock()
	call, found := s.currentCall(r.PathValue("id"))
	if !found || call.State != "ringing" {
		s.expireRingingCalls(r)
		shared.Fail(w, r, http.StatusConflict, "没有可应答的呼叫")
		return
	}
	if call.CalleeID != uid {
		shared.Fail(w, r, http.StatusForbidden, "非本人呼叫")
		return
	}
	if t, err := time.Parse(time.RFC3339, call.ExpiresAt); err == nil && time.Now().After(t) {
		s.settleCall(r, call, "missed", "呼叫超时未接", "用户应答时已超时")
		shared.Fail(w, r, http.StatusGone, "呼叫已超时，费用已原路退回")
		return
	}
	if !s.hasConsent(r.PathValue("id"), uid) {
		shared.Fail(w, r, http.StatusForbidden, "请先阅读并签署知情同意书后再接听")
		return
	}
	sess, exists := s.sessions.Get(r.PathValue("id"))
	if !exists || sess.State != "created" {
		shared.Fail(w, r, http.StatusConflict, "会话状态不允许开始连线")
		return
	}
	updated, _, _ := s.calls.Mutate(call.ID, func(v *shared.CallRecord) error {
		v.State, v.AnsweredAt, v.DecidedBy = "answered", shared.Now(), uid
		return nil
	})
	started, _, _ := s.sessions.Mutate(sess.ID, func(v *shared.Session) error {
		v.State, v.StartedAt = "active", shared.Now()
		return nil
	})
	// 已接听就不再是振铃态，让出凭证（会话随即进入 active，本来也不允许再呼叫）。
	s.releaseCallGate(sess.ID, call.ID)
	s.audit(r, uid, "call.answer", call.ID, "session started")
	s.notify(r, call.CallerID, "用户已接听", "一对一连线已开始，内容安全抽检已生效。")
	shared.OK(w, r, map[string]any{
		"call": updated, "session": started,
		"compliance": map[string]any{"inspection": "full_scan", "consent_required": true},
	})
}

func (s *Service) declineCall(w http.ResponseWriter, r *http.Request) {
	uid, ok := requireRole(w, r, "user")
	if !ok {
		return
	}
	var in struct {
		Reason string `json:"reason"`
	}
	_ = shared.Decode(r, &in)
	s.flowMu.Lock()
	defer s.flowMu.Unlock()
	call, found := s.currentCall(r.PathValue("id"))
	if !found || call.State != "ringing" || call.CalleeID != uid {
		shared.Fail(w, r, http.StatusConflict, "没有可拒接的呼叫")
		return
	}
	reason := strings.TrimSpace(in.Reason)
	if reason == "" {
		reason = "用户主动拒接"
	}
	updated := s.settleCall(r, call, "declined", reason, uid)
	shared.OK(w, r, updated)
}

// ---------------- 主播端：撤回呼叫 ----------------

func (s *Service) cancelCall(w http.ResponseWriter, r *http.Request) {
	uid, ok := requireRole(w, r, "provider")
	if !ok {
		return
	}
	s.flowMu.Lock()
	defer s.flowMu.Unlock()
	call, found := s.currentCall(r.PathValue("id"))
	if !found || call.State != "ringing" || call.CallerID != uid {
		shared.Fail(w, r, http.StatusConflict, "没有可撤回的呼叫")
		return
	}
	updated := s.settleCall(r, call, "cancelled", "主播主动撤回呼叫", uid)
	shared.OK(w, r, updated)
}

// ---------------- 用户端：爽约反馈 & 补偿查询 ----------------

func (s *Service) reportNoShow(w http.ResponseWriter, r *http.Request) {
	uid, ok := requireRole(w, r, "user")
	if !ok {
		return
	}
	s.flowMu.Lock()
	defer s.flowMu.Unlock()
	b, exists := s.bookings.Get(r.PathValue("id"))
	if !exists || b.UserID != uid {
		shared.Fail(w, r, http.StatusNotFound, "预约不存在")
		return
	}
	if b.Status != "confirmed" {
		shared.Fail(w, r, http.StatusConflict, "仅已确认的预约可反馈爽约")
		return
	}
	var in struct {
		Reason string `json:"reason"`
	}
	_ = shared.Decode(r, &in)
	reason := strings.TrimSpace(in.Reason)
	if reason == "" {
		reason = "用户反馈服务者未按约定时段开播"
	}
	if allowed, why := shared.ModerateText(reason, shared.SceneCall); !allowed {
		shared.Fail(w, r, http.StatusBadRequest, why)
		return
	}
	s.markNoShow(r, b, reason, uid)
	updated, _ := s.bookings.Get(b.ID)
	shared.OK(w, r, updated)
}

func (s *Service) listCalls(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	s.flowMu.Lock()
	s.expireRingingCalls(r)
	s.flowMu.Unlock()
	items := s.calls.Find(func(v shared.CallRecord) bool {
		return role == "admin" || v.CallerID == uid || v.CalleeID == uid
	})
	sort.Slice(items, func(i, j int) bool { return items[i].CreatedAt > items[j].CreatedAt })
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}

func (s *Service) listCompensations(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	items := s.compensations.Find(func(v shared.Compensation) bool {
		return role == "admin" || v.UserID == uid
	})
	sort.Slice(items, func(i, j int) bool { return items[i].CreatedAt > items[j].CreatedAt })
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}
