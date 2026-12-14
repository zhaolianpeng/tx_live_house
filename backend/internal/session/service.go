package session

import (
	"fmt"
	"log"
	"math"
	"net/http"
	"sync"
	"time"

	"liveplatform/internal/shared"
)

// session-svc 是交易链路的编排者：所有闸门（风控、资质、资金、抽检）通过后才创建会话。
// 同时承载「开播 / 付费邀请 / 接麦」这一组角色分离状态机，保证角色权限在服务端强制校验。
type Service struct {
	sessions      shared.Storer[shared.Session]
	bookings      shared.Storer[shared.Booking]
	broadcasts    shared.Storer[shared.Broadcast]
	invitations   shared.Storer[shared.Invitation]
	messages      shared.Storer[shared.Message]
	slots         shared.Storer[shared.Availability]
	calls         shared.Storer[shared.CallRecord]
	callGates     shared.Storer[shared.CallGate]
	compensations shared.Storer[shared.Compensation]
	// v3.1：写接口幂等键（创建会话 / 预约 / 邀请会真的下单花钱，重试不能重复执行）
	idem      *shared.Idempotency
	moneyJobs shared.Storer[shared.MoneyJob]
	consents  shared.Storer[shared.Consent]
	materials shared.Storer[shared.SessionMaterial]
	summaries shared.Storer[shared.SessionSummary]
	moods     shared.Storer[shared.MoodCheck]
	// v3.20：服务者频繁取消的告警去重记录（同服务者同日只惊动管理员一次）
	cancelAlerts shared.Storer[shared.ProviderCancelAlert]
	// v3.30 即时倾诉：请求队列与服务者租约（跨实例靠主键唯一性互斥）
	instantRequests shared.Storer[shared.InstantRequest]
	instantClaims   shared.Storer[shared.InstantClaim]
	// v3.33 会话级私有衣橱照片：默认 pending，审核通过后才对会话内可见。
	wardrobeImages shared.Storer[shared.WardrobeImage]
	flowMu         sync.Mutex
}

func New() *Service {
	return &Service{
		sessions:        shared.NewTable[shared.Session]("sessions"),
		bookings:        shared.NewTable[shared.Booking]("bookings"),
		broadcasts:      shared.NewTable[shared.Broadcast]("broadcasts"),
		invitations:     shared.NewTable[shared.Invitation]("invitations"),
		messages:        shared.NewTable[shared.Message]("messages"),
		slots:           shared.NewTable[shared.Availability]("availabilities"),
		calls:           shared.NewTable[shared.CallRecord]("calls"),
		callGates:       shared.NewTable[shared.CallGate]("call_gates"),
		compensations:   shared.NewTable[shared.Compensation]("compensations"),
		moneyJobs:       shared.NewTable[shared.MoneyJob]("money_jobs"),
		idem:            shared.NewIdempotency(shared.NewTable[shared.IdemRecord]("idem_keys")),
		consents:        shared.NewTable[shared.Consent]("consents"),
		materials:       shared.NewTable[shared.SessionMaterial]("materials"),
		summaries:       shared.NewTable[shared.SessionSummary]("summaries"),
		moods:           shared.NewTable[shared.MoodCheck]("mood_checks"),
		cancelAlerts:    shared.NewTable[shared.ProviderCancelAlert]("provider_cancel_alerts"),
		instantRequests: shared.NewTable[shared.InstantRequest]("instant_requests"),
		instantClaims:   shared.NewTable[shared.InstantClaim]("instant_claims"),
		wardrobeImages:  shared.NewTable[shared.WardrobeImage]("wardrobe_images"),
	}
}

func (s *Service) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/availabilities", s.listSlots)
	mux.HandleFunc("POST /api/v1/availabilities", s.createSlot)
	mux.HandleFunc("POST /api/v1/availabilities/{id}/close", s.closeSlot)
	// 三个「会动钱」的写接口套上幂等键：客户端重试不会重复下单 / 重复扣款。
	mux.HandleFunc("POST /api/v1/bookings", s.idem.Wrap(s.createBooking))
	mux.HandleFunc("GET /api/v1/bookings", s.listBookings)
	mux.HandleFunc("POST /api/v1/bookings/{id}/confirm", s.confirmBooking)
	mux.HandleFunc("POST /api/v1/bookings/{id}/reject", s.rejectBooking)
	mux.HandleFunc("POST /api/v1/bookings/{id}/cancel", s.cancelBooking)
	mux.HandleFunc("POST /api/v1/bookings/{id}/complete", s.completeBooking)
	mux.HandleFunc("POST /api/v1/bookings/{id}/remind", s.remindBooking)
	// v3.20：服务者侧取消 —— 已确认之后服务者原本没有出口，只能拖到爽约
	mux.HandleFunc("POST /api/v1/bookings/{id}/provider-cancel", s.providerCancelBooking)
	// v3.21：改期提议 —— 服务者提，用户接受或拒绝（原时段在提议期间保持占位）
	mux.HandleFunc("POST /api/v1/bookings/{id}/reschedule", s.proposeReschedule)
	mux.HandleFunc("POST /api/v1/bookings/{id}/reschedule/accept", s.acceptReschedule)
	mux.HandleFunc("POST /api/v1/bookings/{id}/reschedule/decline", s.declineReschedule)
	// v3.22：履约质量汇总（内部端点，由 admin-svc 以管理员身份转发）
	mux.HandleFunc("GET /internal/fulfillment/summary", s.fulfillmentSummary)
	mux.HandleFunc("GET /internal/bookings", s.internalBookings)
	mux.HandleFunc("POST /api/v1/sessions", s.idem.Wrap(s.create))
	mux.HandleFunc("GET /api/v1/sessions", s.listMine)
	mux.HandleFunc("GET /api/v1/sessions/{id}", s.get)
	mux.HandleFunc("POST /api/v1/sessions/{id}/start", s.start)
	mux.HandleFunc("POST /api/v1/sessions/{id}/heartbeat", s.heartbeat)
	mux.HandleFunc("POST /api/v1/sessions/{id}/end", s.end)
	mux.HandleFunc("POST /api/v1/sessions/{id}/camera", s.setCamera)
	mux.HandleFunc("POST /api/v1/sessions/{id}/messages", s.postMessage)
	mux.HandleFunc("GET /api/v1/sessions/{id}/messages", s.listMessages)
	mux.HandleFunc("POST /internal/sessions/{id}/terminate", s.terminate)
	mux.HandleFunc("GET /internal/sessions", s.listAll)
	// v3.56 会话消息入导出副本：按 uid 聚合本人参与会话的消息（可见性口径同 listMessages）。
	mux.HandleFunc("GET /internal/messages", s.internalMessagesByUser)
	mux.HandleFunc("GET /internal/sessions/{id}", s.internalGet)
	mux.HandleFunc("GET /internal/dashboard", s.dashboard)
	mux.HandleFunc("GET /internal/live", s.liveDashboard)
	mux.HandleFunc("POST /internal/broadcasts/{id}/force-close", s.forceCloseBroadcast)

	// 角色分离链路：主播端开播/关播/接麦/拒麦，用户端付费邀请/撤回/摄像头选择。
	mux.HandleFunc("POST /api/v1/broadcasts", s.startBroadcast)
	mux.HandleFunc("GET /api/v1/broadcasts", s.listBroadcasts)
	mux.HandleFunc("GET /api/v1/broadcasts/{id}", s.getBroadcast)
	mux.HandleFunc("POST /api/v1/broadcasts/{id}/close", s.closeBroadcast)
	mux.HandleFunc("POST /api/v1/invitations", s.idem.Wrap(s.createInvitation))
	mux.HandleFunc("GET /api/v1/invitations", s.listInvitations)
	mux.HandleFunc("POST /api/v1/invitations/{id}/accept", s.acceptInvitation)
	mux.HandleFunc("POST /api/v1/invitations/{id}/reject", s.rejectInvitation)
	mux.HandleFunc("POST /api/v1/invitations/{id}/cancel", s.cancelInvitation)
	// v3.39：预授权请款失败的邀请，用户可复用已绑定支付方式一键重试。
	mux.HandleFunc("POST /api/v1/invitations/{id}/retry", s.retryInvitation)
	// v3.42 幂等键归档：保留期、归档进度与容量水位（内网可观测）。
	mux.HandleFunc("GET /internal/idem/status", s.idemStatus)

	// v1.4 / P0：呼叫状态机、定时补偿、知情同意、课前资料与服务小结。
	mux.HandleFunc("GET /api/v1/consents/policy", s.consentPolicy)
	mux.HandleFunc("POST /api/v1/sessions/{id}/consent", s.signConsent)
	mux.HandleFunc("GET /api/v1/sessions/{id}/consent", s.getConsent)
	mux.HandleFunc("POST /api/v1/sessions/{id}/materials", s.postMaterial)
	mux.HandleFunc("GET /api/v1/sessions/{id}/materials", s.listMaterials)
	mux.HandleFunc("POST /api/v1/sessions/{id}/summary", s.putSummary)
	mux.HandleFunc("GET /api/v1/sessions/{id}/summary", s.getSummary)
	// v3.24 服务回顾：只读元数据与文字小结，替代「可回放的私密录屏」。
	mux.HandleFunc("GET /api/v1/me/service-records", s.serviceRecords)
	mux.HandleFunc("GET /api/v1/sessions/{id}/recap", s.sessionRecap)
	mux.HandleFunc("POST /api/v1/sessions/{id}/call", s.createCall)
	mux.HandleFunc("GET /api/v1/sessions/{id}/call", s.getCall)
	mux.HandleFunc("POST /api/v1/sessions/{id}/call/answer", s.answerCall)
	mux.HandleFunc("POST /api/v1/sessions/{id}/call/decline", s.declineCall)
	mux.HandleFunc("POST /api/v1/sessions/{id}/call/cancel", s.cancelCall)
	mux.HandleFunc("POST /api/v1/bookings/{id}/no-show", s.reportNoShow)
	mux.HandleFunc("GET /api/v1/calls", s.listCalls)
	mux.HandleFunc("GET /api/v1/compensations", s.listCompensations)
	mux.HandleFunc("POST /internal/calls/sweep", s.internalSweep)
	mux.HandleFunc("GET /internal/money-jobs", s.internalMoneyJobs)

	// v2.1 垂类：穿搭衣橱档案（结构化会前资料）与情感情绪自评。
	mux.HandleFunc("POST /api/v1/sessions/{id}/wardrobe", s.postWardrobe)
	mux.HandleFunc("GET /api/v1/sessions/{id}/wardrobe", s.listWardrobe)
	mux.HandleFunc("POST /api/v1/sessions/{id}/mood", s.postMood)
	mux.HandleFunc("GET /api/v1/sessions/{id}/mood", s.getMood)

	// v3.30 即时倾诉 / 按需匹配：排队不扣费，匹配成功才扣金币。
	mux.HandleFunc("GET /api/v1/instant/config", s.instantConfig)
	mux.HandleFunc("POST /api/v1/instant/requests", s.idem.Wrap(s.createInstantRequest))
	mux.HandleFunc("GET /api/v1/instant/requests", s.listInstantRequests)
	mux.HandleFunc("GET /api/v1/instant/requests/{id}", s.getInstantRequest)
	mux.HandleFunc("POST /api/v1/instant/requests/{id}/cancel", s.cancelInstantRequest)
	mux.HandleFunc("POST /api/v1/instant/requests/{id}/accept", s.acceptInstantRequest)
	mux.HandleFunc("POST /api/v1/instant/requests/{id}/decline", s.declineInstantRequest)
	mux.HandleFunc("POST /api/v1/broadcasts/{id}/instant", s.enableInstant)
	mux.HandleFunc("POST /internal/instant/assign", s.internalInstantAssign)
	mux.HandleFunc("GET /internal/instant/queue", s.internalInstantQueue)

	// v3.33 私有衣橱照片：上传/删除仅用户本人，下载仅会话双方；
	// 审核入口在 admin-svc，内部端点只接受 X-Internal-Token。
	mux.HandleFunc("POST /api/v1/sessions/{id}/wardrobe/images", s.uploadWardrobeImage)
	mux.HandleFunc("GET /api/v1/sessions/{id}/wardrobe/images", s.listWardrobeImages)
	mux.HandleFunc("DELETE /api/v1/sessions/{id}/wardrobe/images/{image}", s.deleteWardrobeImage)
	mux.HandleFunc("GET /api/v1/sessions/{id}/wardrobe/images/{image}/file", s.getWardrobeImageFile)
	mux.HandleFunc("GET /internal/wardrobe-images/pending", s.internalPendingWardrobeImages)
	mux.HandleFunc("POST /internal/wardrobe-images/{id}/review", s.internalReviewWardrobeImage)
	mux.HandleFunc("GET /internal/wardrobe-images/{id}/file", s.internalWardrobeImageFile)
}

func clampMinutes(m int) int {
	if m < 1 {
		return 1
	}
	if m > 60 {
		return 60
	}
	return m
}

// canAccess 只允许会话双方与管理员读取/推进会话状态。
func canAccess(sess shared.Session, uid, role string) bool {
	return role == "admin" || (uid != "" && (sess.UserID == uid || sess.ProviderUserID == uid))
}

func (s *Service) create(w http.ResponseWriter, r *http.Request) {
	uid, ok := requireRole(w, r, "user")
	if !ok {
		return
	}
	var in struct {
		ProviderID string `json:"provider_id"`
		BookingID  string `json:"booking_id"`
		Minutes    int    `json:"minutes"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	minutes := clampMinutes(in.Minutes)

	// 闸门 1：服务者资质必须已审核通过。
	var p shared.Provider
	if err := shared.Get(r.Context(), "provider", "/internal/providers/"+in.ProviderID, &p); err != nil || p.ReviewStatus != "approved" {
		shared.Fail(w, r, http.StatusForbidden, "服务者资质未通过审核，无法发起连线")
		return
	}
	amountFen := minutes * p.RatePerMinFen

	// 闸门 2：前置风控（实名、成年人、黑名单、频次、消费上限）。
	if err := shared.Post(r.Context(), "risk", "/api/v1/risk/evaluate", map[string]any{
		"user_id": uid, "scene": "session.create", "amount_fen": amountFen,
	}, nil); err != nil {
		shared.Fail(w, r, http.StatusForbidden, "前置风控拒绝："+err.Error())
		return
	}

	// 闸门 3：人民币直付订单，无虚拟币、无资金池。
	var order shared.Order
	if err := shared.Post(r.Context(), "billing", "/internal/orders", map[string]any{
		"user_id": uid, "provider_id": in.ProviderID, "amount_fen": amountFen, "session_id": "pending",
	}, &order); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, "订单创建失败："+err.Error())
		return
	}
	var paid shared.Order
	if err := shared.Post(r.Context(), "billing", "/internal/orders/"+order.ID+"/pay", map[string]any{"channel": "wechat_pay"}, &paid); err != nil {
		log.Printf("[session] auto pay failed: %v", err)
	}

	sess := shared.Session{
		ID: shared.NewID("ses"), BookingID: in.BookingID, UserID: uid, ProviderID: in.ProviderID,
		OrderID: order.ID, State: "created", PlannedMinutes: minutes, AmountFen: amountFen,
		ProviderUserID: p.UserID, UserCameraOptIn: "unset", CreatedAt: shared.Now(),
	}

	// 闸门 4：申请实时房间，同时强制注册内容抽检任务。
	var room shared.Room
	if err := shared.Post(r.Context(), "signaling", "/internal/rooms", map[string]any{
		"session_id": sess.ID, "members": []string{uid, p.UserID},
	}, &room); err != nil {
		shared.Fail(w, r, http.StatusBadGateway, "房间创建失败："+err.Error())
		return
	}
	sess.RoomID = room.ID
	if err := shared.Post(r.Context(), "safety", "/internal/safety/register", map[string]any{
		"session_id": sess.ID, "user_id": uid, "provider_id": p.UserID,
	}, nil); err != nil {
		shared.Fail(w, r, http.StatusBadGateway, "内容安全登记失败，会话不予建立："+err.Error())
		return
	}
	s.sessions.Put(sess)
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": uid, "action": "session.create", "target": sess.ID, "payload": fmt.Sprintf("provider=%s minutes=%d amount=%d", in.ProviderID, minutes, amountFen),
	}, nil)
	_ = shared.Post(r.Context(), "notify", "/internal/notifications", map[string]any{
		"user_id": uid, "title": "连线已创建", "body": "已进入内容安全抽检范围，请遵守平台服务规范。",
	}, nil)
	shared.Created(w, r, map[string]any{
		"session": sess, "order": paid, "room": map[string]any{"id": room.ID, "token": room.Token, "expires_at": room.ExpiresAt},
		"compliance": map[string]any{"inspection": "full_scan", "policy": "命中违规立即断流并留证"},
	})
}

func (s *Service) start(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	current, exists := s.sessions.Get(r.PathValue("id"))
	if !exists {
		shared.Fail(w, r, http.StatusNotFound, "会话不存在")
		return
	}
	if !canAccess(current, uid, role) {
		shared.Fail(w, r, http.StatusForbidden, "非本会话参与者")
		return
	}
	if current.State == "active" {
		shared.OK(w, r, current)
		return
	}
	if current.State != "created" {
		shared.Fail(w, r, http.StatusBadRequest, "会话当前状态不允许开始")
		return
	}
	// 服务端强制闸门：用户本人必须已签署当前版本的知情同意书。
	if !s.hasConsent(current.ID, current.UserID) {
		shared.Fail(w, r, http.StatusForbidden, "请先阅读并签署知情同意书后再开始连线")
		return
	}
	sess, ok, _ := s.sessions.Mutate(r.PathValue("id"), func(v *shared.Session) error {
		if v.State != "created" {
			return shared.ErrBadRequest
		}
		v.State, v.StartedAt = "active", shared.Now()
		return nil
	})
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "会话不存在")
		return
	}
	if sess.State != "active" {
		shared.Fail(w, r, http.StatusBadRequest, "会话当前状态不允许开始")
		return
	}
	s.audit(r, uid, "session.start", sess.ID, "started")
	shared.OK(w, r, sess)
}

func elapsedMinutes(sess shared.Session) int {
	if sess.StartedAt == "" {
		return 0
	}
	t, err := time.Parse(time.RFC3339, sess.StartedAt)
	if err != nil {
		return 1
	}
	m := int(math.Ceil(time.Since(t).Minutes()))
	if m < 1 {
		m = 1
	}
	if m > sess.PlannedMinutes {
		m = sess.PlannedMinutes
	}
	return m
}

func (s *Service) heartbeat(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	sess, ok := s.sessions.Get(r.PathValue("id"))
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "会话不存在")
		return
	}
	if !canAccess(sess, uid, role) {
		shared.Fail(w, r, http.StatusForbidden, "非本会话参与者")
		return
	}
	if sess.State != "active" {
		shared.Fail(w, r, http.StatusConflict, "会话已结束或被终止")
		return
	}
	shared.OK(w, r, map[string]any{"session_id": sess.ID, "state": sess.State, "elapsed_minutes": elapsedMinutes(sess)})
}

func (s *Service) end(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	uid, role, _ := shared.Identity(r)
	sess, ok := s.sessions.Get(id)
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "会话不存在")
		return
	}
	if !canAccess(sess, uid, role) {
		shared.Fail(w, r, http.StatusForbidden, "非本会话参与者")
		return
	}
	if sess.State == "terminated" {
		shared.Fail(w, r, http.StatusConflict, "会话已被安全策略终止")
		return
	}
	if sess.State != "active" {
		shared.Fail(w, r, http.StatusBadRequest, "会话尚未开始")
		return
	}
	minutes := elapsedMinutes(sess)
	perMin := sess.AmountFen / sess.PlannedMinutes
	amount := minutes * perMin
	updated, _, _ := s.sessions.Mutate(id, func(v *shared.Session) error {
		v.State, v.EndedAt, v.BilledMinutes, v.AmountFen = "ended", shared.Now(), minutes, amount
		return nil
	})
	// 结算不再 fire-and-forget：先落成本地任务再投递，billing 抖动也不会让
	// 「用户已被扣款、订单却停在 paid」永久悬空（见 money.go）。
	settleJob := s.settleOrder(r, sess.OrderID, sess.ID, amount, minutes)
	_ = shared.Post(r.Context(), "signaling", "/internal/rooms/"+sess.RoomID+"/close", map[string]any{}, nil)
	_ = shared.Post(r.Context(), "notify", "/internal/notifications", map[string]any{
		"user_id": sess.UserID, "title": "服务已结束", "body": fmt.Sprintf("本次服务 %d 分钟，结算 %d 分，可在账单中查看详情。", minutes, amount),
	}, nil)
	s.audit(r, uid, "session.end", id, fmt.Sprintf("minutes=%d amount=%d settle=%s", minutes, amount, settleJob.State))
	s.releaseBroadcast(sess)
	shared.OK(w, r, struct {
		shared.Session
		// 结算状态随响应返回：前端与冒烟可直接看到「已结算 / 待重试」，
		// 而不是只能假设后端已经把账做完了。内嵌保持原有顶层字段不变。
		Settlement map[string]any `json:"settlement"`
	}{Session: updated, Settlement: map[string]any{"state": settleJob.State, "attempts": settleJob.Attempts}})
}

// terminate 强制断流。由 safety-svc 或管理后台调用，幂等且不可被业务侧跳过。
//
// v3.70：删除了公网路由 POST /api/v1/sessions/{id}/terminate——它与内部路由
// 指向同一个处理函数，却没有任何身份校验，而网关对该路径不设角色规则，
// 等于任意登录用户都能终止别人的会话并触发退款。管理端的入口一直是
// POST /api/v1/admin/terminate（经 admin-svc 走内部路由）。这里刻意不在
// 函数内校验内部令牌：即时匹配的超时与取消流程会在进程内直接调用本函数
// （见 instant.go），那种调用没有令牌；对外暴露面由路由表与 /internal/*
// 的中间件令牌校验共同约束。
func (s *Service) terminate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Reason string `json:"reason"`
		CaseID string `json:"case_id"`
	}
	_ = shared.Decode(r, &in)
	if in.Reason == "" {
		in.Reason = "内容安全策略命中"
	}
	id := r.PathValue("id")
	sess, ok := s.sessions.Get(id)
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "会话不存在")
		return
	}
	if sess.State == "terminated" {
		shared.OK(w, r, map[string]any{"session": sess, "idempotent": true})
		return
	}
	updated, _, _ := s.sessions.Mutate(id, func(v *shared.Session) error {
		v.State, v.EndedAt, v.TerminateReason, v.SafetyCaseID = "terminated", shared.Now(), in.Reason, in.CaseID
		return nil
	})
	_ = shared.Post(r.Context(), "signaling", "/internal/rooms/"+sess.RoomID+"/close", map[string]any{}, nil)
	// 强制断流的退款同样走可靠投递：站内信不能先于真实退款宣称「已退回」。
	refundJob := s.refundOrder(r, sess.OrderID, sess.ID, "", in.Reason)
	s.audit(r, "compliance-gate", "session.terminate", id, in.Reason+" refund="+refundJob.State)
	s.releaseBroadcast(sess)
	log.Printf("[session] terminated %s reason=%s case=%s refund=%s", id, in.Reason, in.CaseID, refundJob.State)
	shared.OK(w, r, map[string]any{
		"session": updated, "terminated": true,
		"refund": map[string]any{"state": refundJob.State, "attempts": refundJob.Attempts},
	})
}

func (s *Service) get(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	sess, ok := s.sessions.Get(r.PathValue("id"))
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "会话不存在")
		return
	}
	if !canAccess(sess, uid, role) {
		shared.Fail(w, r, http.StatusForbidden, "非本会话参与者")
		return
	}
	shared.OK(w, r, sess)
}

func (s *Service) listMine(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	items := s.sessions.Find(func(v shared.Session) bool {
		return role == "admin" || v.UserID == uid || v.ProviderUserID == uid
	})
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}

func (s *Service) listAll(w http.ResponseWriter, r *http.Request) {
	items := s.sessions.List()
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}

func (s *Service) dashboard(w http.ResponseWriter, r *http.Request) {
	active, ended, terminated := 0, 0, 0
	for _, v := range s.sessions.List() {
		switch v.State {
		case "active":
			active++
		case "ended":
			ended++
		case "terminated":
			terminated++
		}
	}
	shared.OK(w, r, map[string]any{
		"session_total": s.sessions.Count(), "session_active": active,
		"session_ended": ended, "session_terminated": terminated, "booking_total": s.bookings.Count(),
		"broadcast_live":     len(s.broadcasts.Find(func(v shared.Broadcast) bool { return v.State == "live" })),
		"broadcast_busy":     len(s.broadcasts.Find(func(v shared.Broadcast) bool { return v.State == "busy" })),
		"invitation_pending": len(s.invitations.Find(func(v shared.Invitation) bool { return v.State == "pending" })),
		"call_total":         s.calls.Count(),
		"call_ringing":       len(s.calls.Find(func(v shared.CallRecord) bool { return v.State == "ringing" })),
		"call_missed":        len(s.calls.Find(func(v shared.CallRecord) bool { return v.State == "missed" })),
		// 危机干预是情感垂类的运营指标：命中的会话必须人工跟到底，不允许静默。
		"crisis_flagged":     len(s.messages.Find(func(v shared.Message) bool { return v.Crisis })),
		"compensation_total": s.compensations.Count(),
		"consent_total":      s.consents.Count(),
		"booking_no_show":    len(s.bookings.Find(func(v shared.Booking) bool { return v.Status == "no_show" })),
	})
}
