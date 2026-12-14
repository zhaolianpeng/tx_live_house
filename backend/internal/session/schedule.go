package session

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// 预约与可服务时段（v1.3）
//
// 合规要点：预约只是「时间占位」，不预收费、不冻结金额、不设定金，
// 因此不会形成资金池。真正的付费仍然发生在「主播开播 → 用户付费邀请 →
// 主播接麦」链路，并由 risk-svc 做实名/黑名单/消费上限的前置校验。
// 这里仅额外做一次 booking.create 场景风控，用于拦截异常频次与封禁账号。
// ---------------------------------------------------------------------------

func slotTime(date, clock string) time.Time {
	t, err := time.ParseInLocation("2006-01-02 15:04", date+" "+clock, time.Local)
	if err != nil {
		return time.Time{}
	}
	return t
}

func bookingEnd(b shared.Booking) time.Time {
	return slotTime(b.Date, b.EndTime)
}

func validClock(v string) bool {
	_, err := time.Parse("15:04", v)
	return err == nil && len(v) == 5
}

// expireBookings 惰性过期：超过时段结束后 10 分钟仍未推进的预约自动释放时段，
// 避免主播时段被长期占用。状态推进走 CAS，避免与 confirm / cancel 并发时重复处理；
// 释放时段失败（或进程崩溃）由 reclaimOrphanSlots 兜底。
func (s *Service) expireBookings() {
	// 改期提议的失效处理挂在同一个惰性入口上：两次请求之间没有任何定时器，
	// 但「有人访问列表/建单」就足以让过期提议收敛（与预约过期同一套思路）。
	s.expireProposals()
	for _, b := range s.bookings.List() {
		// reschedule_proposed 也要参与「时段已过」的收敛：原时段一过，这单就结束了，
		// 不能因为挂着一条提议就永远停在中间态。
		if b.Status != "requested" && b.Status != "confirmed" && b.Status != "reschedule_proposed" {
			continue
		}
		end := bookingEnd(b)
		if end.IsZero() || !time.Now().After(end.Add(10*time.Minute)) {
			continue
		}
		cur, ok, err := s.bookings.Mutate(b.ID, func(v *shared.Booking) error {
			if v.Status != "requested" && v.Status != "confirmed" && v.Status != "reschedule_proposed" {
				return shared.ErrBadRequest
			}
			v.Status, v.DecidedAt = "expired", shared.Now()
			return nil
		})
		if !ok || err != nil || cur.Status != "expired" {
			continue
		}
		s.releaseSlot(b.SlotID, b.ID)
		// 提议中占住的新时段也要放开，否则它会一直 booked 到 reclaim 兜底。
		if b.ProposedSlotID != "" {
			s.releaseSlot(b.ProposedSlotID, b.ID)
		}
	}
}

func (s *Service) releaseSlot(slotID, bookingID string) {
	if slotID == "" {
		return
	}
	_, _, _ = s.slots.Mutate(slotID, func(v *shared.Availability) error {
		if v.BookingID == bookingID {
			v.State, v.BookingID = "open", ""
		}
		return nil
	})
}

// claimSlot 是时段占位的唯一入口：CAS 式占用，只有「open 且无占位」的时段能被占到。
//
// 为什么不能「先查 state 再改 state」：两个实例（或同实例的两个请求）都能读到 open，
// 然后各自写入 booked + 自己的 bookingID —— 结果是同一时段被两个人预约，
// 前一个用户的预约成了孤儿。Mutate 在 SQL 下是 SELECT ... FOR UPDATE 行锁，
// 在内存表下由 RWMutex 串行化，因此这里的「检查 + 写入」是原子的。
func (s *Service) claimSlot(slotID, bookingID string) (shared.Availability, bool) {
	claimed, ok, err := s.slots.Mutate(slotID, func(v *shared.Availability) error {
		if v.State != "open" || v.BookingID != "" {
			return shared.ErrBadRequest
		}
		if !slotTime(v.Date, v.StartTime).After(time.Now()) {
			return shared.ErrBadRequest
		}
		v.State, v.BookingID = "booked", bookingID
		return nil
	})
	if !ok || err != nil {
		return claimed, false
	}
	return claimed, true
}

// reclaimOrphanSlots 回收「占了位却没有活着的预约」的时段。
//
// 跨实体写入没有事务时，崩溃与失败会把时段永久卡在 booked：
//   - 占位成功、预约落库失败（或进程崩溃）→ 时段 booked，预约不存在；
//   - 预约已取消 / 拒绝 / 过期 / 爽约，但释放时段那一步失败 → 时段仍 booked。
//
// 这两种情况下用户再看不到该时段、服务者也永远接不到单，且没有任何报错。
// 这里按「预约是否还活着」对账式修复，重复执行安全（幂等），并把修复写进审计链。
func (s *Service) reclaimOrphanSlots(req *http.Request) {
	for _, slot := range s.slots.Find(func(v shared.Availability) bool {
		return v.State == "booked" || v.BookingID != ""
	}) {
		if slot.State == "closed" {
			continue // 主播主动下架的时段不自动复活
		}
		reason := ""
		switch {
		case slot.BookingID == "":
			reason = "占位缺少预约号"
		case slot.State == "open":
			reason = "时段已开放但占位号残留"
		default:
			b, ok := s.bookings.Get(slot.BookingID)
			switch {
			case !ok:
				reason = "预约记录不存在（占位后未落库）"
			case b.Status == "cancelled", b.Status == "rejected",
				b.Status == "expired", b.Status == "no_show",
				b.Status == "provider_cancelled":
				reason = "预约已终态 " + b.Status
			case slot.ID != b.SlotID && slot.ID != b.ProposedSlotID:
				// 改期残留：时段被这单占着，但既不是当前时段也不是提议时段。
				// 典型成因是「拒绝提议」时释放失败，或重复提议时旧提议时段没放开。
				reason = "非当前预约占位（改期残留）"
			}
		}
		if reason == "" {
			continue
		}
		if _, _, err := s.slots.Mutate(slot.ID, func(v *shared.Availability) error {
			// 二次确认：期间可能有正常流程推进过，别把有效占位清掉。
			if v.State == "closed" || (v.State == "open" && v.BookingID == "") {
				return shared.ErrBadRequest
			}
			v.State, v.BookingID = "open", ""
			return nil
		}); err == nil {
			s.audit(req, "slot-reclaimer", "slot.reclaim", slot.ID, reason)
		}
	}
}

// ---------------------------------------------------------------------------
// 主播端：可服务时段
// ---------------------------------------------------------------------------

func (s *Service) listSlots(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	providerID := r.URL.Query().Get("provider_id")
	scope := r.URL.Query().Get("scope")
	s.expireBookings()
	items := s.slots.Find(func(v shared.Availability) bool {
		if scope == "mine" {
			return v.ProviderUserID == uid
		}
		if role == "admin" {
			return providerID == "" || v.ProviderID == providerID
		}
		if providerID != "" && v.ProviderID != providerID {
			return false
		}
		return v.State == "open" && slotTime(v.Date, v.StartTime).After(time.Now())
	})
	sort.Slice(items, func(i, j int) bool {
		return items[i].Date+" "+items[i].StartTime < items[j].Date+" "+items[j].StartTime
	})
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}

func (s *Service) createSlot(w http.ResponseWriter, r *http.Request) {
	uid, ok := requireRole(w, r, "provider")
	if !ok {
		return
	}
	var in struct {
		ProviderID string `json:"provider_id"`
		Date       string `json:"date"`
		StartTime  string `json:"start_time"`
		EndTime    string `json:"end_time"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	var list struct {
		Items []shared.Provider `json:"items"`
	}
	if err := shared.Get(r.Context(), "provider", "/internal/providers", &list); err != nil {
		shared.Fail(w, r, http.StatusBadGateway, "无法核验服务者资质")
		return
	}
	belongs := false
	for _, p := range list.Items {
		if p.ID == in.ProviderID && p.UserID == uid && p.ReviewStatus == "approved" {
			belongs = true
			break
		}
	}
	if !belongs {
		shared.Fail(w, r, http.StatusForbidden, "只能为本人审核通过的资质档案发布时段")
		return
	}
	date, err := time.Parse("2006-01-02", in.Date)
	if err != nil || !validClock(in.StartTime) || !validClock(in.EndTime) {
		shared.Fail(w, r, http.StatusBadRequest, "日期需为 YYYY-MM-DD，时间需为 HH:MM")
		return
	}
	start := slotTime(in.Date, in.StartTime)
	end := slotTime(in.Date, in.EndTime)
	minutes := int(end.Sub(start).Minutes())
	if start.IsZero() || end.IsZero() || minutes < 15 || minutes > 120 {
		shared.Fail(w, r, http.StatusBadRequest, "单个时段需在 15~120 分钟之间且结束晚于开始")
		return
	}
	if date.Before(time.Now().AddDate(0, 0, -1)) || start.Before(time.Now().Add(10*time.Minute)) ||
		start.After(time.Now().AddDate(0, 0, 31)) {
		shared.Fail(w, r, http.StatusBadRequest, "只能发布未来 30 天内、且至少 10 分钟之后的时段")
		return
	}

	s.flowMu.Lock()
	defer s.flowMu.Unlock()
	for _, v := range s.slots.List() {
		if v.ProviderID != in.ProviderID || v.Date != in.Date || v.State == "closed" {
			continue
		}
		vs, ve := slotTime(v.Date, v.StartTime), slotTime(v.Date, v.EndTime)
		if start.Before(ve) && end.After(vs) {
			shared.Fail(w, r, http.StatusConflict, "该时段与已有时间窗重叠")
			return
		}
	}
	slot := shared.Availability{
		ID: shared.NewID("slot"), ProviderID: in.ProviderID, ProviderUserID: uid,
		Date: in.Date, StartTime: in.StartTime, EndTime: in.EndTime,
		State: "open", CreatedAt: shared.Now(),
	}
	s.slots.Put(slot)
	s.audit(r, uid, "slot.create", slot.ID, fmt.Sprintf("%s %s-%s", in.Date, in.StartTime, in.EndTime))
	shared.Created(w, r, slot)
}

func (s *Service) closeSlot(w http.ResponseWriter, r *http.Request) {
	uid, ok := requireRole(w, r, "provider")
	if !ok {
		return
	}
	slot, ok := s.slots.Get(r.PathValue("id"))
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "时段不存在")
		return
	}
	if slot.ProviderUserID != uid {
		shared.Fail(w, r, http.StatusForbidden, "只能下架本人的时段")
		return
	}
	if slot.State != "open" {
		shared.Fail(w, r, http.StatusConflict, "该时段已有预约，请先处理预约再下架")
		return
	}
	updated, _, _ := s.slots.Mutate(slot.ID, func(v *shared.Availability) error {
		v.State = "closed"
		return nil
	})
	s.audit(r, uid, "slot.close", slot.ID, "closed")
	shared.OK(w, r, updated)
}

// ---------------------------------------------------------------------------
// 用户端：预约
// ---------------------------------------------------------------------------

// validateWardrobeSnapshot 校验预约随单附带的衣橱快照（v2.2）：
// 复用衣橱档案的受控类目与字段约束，命中内容安全即整体拒绝。
func validateWardrobeSnapshot(items []shared.WardrobeEntry) error {
	if len(items) == 0 {
		return nil
	}
	if len(items) > 10 {
		return fmt.Errorf("预约衣橱快照最多 10 件（完整衣橱请在会话开始前提交档案）")
	}
	var texts []string
	for _, it := range items {
		if _, valid := wardrobeCategories[it.Category]; !valid {
			return fmt.Errorf("服饰类目不在受控清单内（仅外穿服饰）")
		}
		if len([]rune(it.Color)) > 20 || len([]rune(it.Fit)) > 20 || len([]rune(it.Note)) > 60 {
			return fmt.Errorf("单件字段过长：颜色/版型 ≤20 字，备注 ≤60 字")
		}
		if it.Color == "" {
			return fmt.Errorf("每件衣物需填写颜色")
		}
		if it.Note != "" {
			texts = append(texts, it.Note)
		}
	}
	if allowed, reason := shared.ModerateText(strings.Join(texts, "\n"), shared.SceneWardrobe); !allowed {
		return fmt.Errorf("衣橱快照命中内容安全规则：%s", reason)
	}
	return nil
}

// validateMoodSnapshot 校验预约随单附带的状态快照（v2.2）。
func validateMoodSnapshot(m *shared.MoodSnapshot) error {
	if m == nil {
		return nil
	}
	if m.Mood < 1 || m.Mood > 5 || m.Stress < 1 || m.Stress > 5 {
		return fmt.Errorf("情绪与压力评分需在 1~5 之间")
	}
	if len([]rune(m.Note)) > 60 {
		return fmt.Errorf("状态备注不超过 60 字")
	}
	if allowed, reason := shared.ModerateText(m.Note, shared.SceneMood); !allowed {
		return fmt.Errorf("状态备注命中内容安全规则：%s", reason)
	}
	return nil
}

func (s *Service) createBooking(w http.ResponseWriter, r *http.Request) {
	uid, ok := requireRole(w, r, "user")
	if !ok {
		return
	}
	var in struct {
		SlotID           string                 `json:"slot_id"`
		Note             string                 `json:"note"`
		WardrobeSnapshot []shared.WardrobeEntry `json:"wardrobe_snapshot"`
		MoodSnapshot     *shared.MoodSnapshot   `json:"mood_snapshot"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	note := strings.TrimSpace(in.Note)
	if len([]rune(note)) > 200 {
		shared.Fail(w, r, http.StatusBadRequest, "预约说明不得超过 200 字")
		return
	}
	if allowed, _ := shared.ModerateText(note, shared.SceneBooking); !allowed {
		shared.Fail(w, r, http.StatusBadRequest, "预约说明包含不合规内容")
		return
	}
	if err := validateWardrobeSnapshot(in.WardrobeSnapshot); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if err := validateMoodSnapshot(in.MoodSnapshot); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}

	s.flowMu.Lock()
	defer s.flowMu.Unlock()
	s.expireBookings()
	s.reclaimOrphanSlots(r)
	slot, ok := s.slots.Get(in.SlotID)
	if !ok || slot.State == "closed" {
		shared.Fail(w, r, http.StatusNotFound, "可预约时段不存在或已下架")
		return
	}
	if slot.State != "open" {
		shared.Fail(w, r, http.StatusConflict, "该时段已被预约")
		return
	}
	if !slotTime(slot.Date, slot.StartTime).After(time.Now()) {
		shared.Fail(w, r, http.StatusConflict, "不能预约已开始的时段")
		return
	}
	for _, b := range s.bookings.List() {
		if b.SlotID == slot.ID && (b.Status == "requested" || b.Status == "confirmed") {
			shared.Fail(w, r, http.StatusConflict, "该时段已有进行中的预约")
			return
		}
	}
	// 预约不产生资金，但仍复用前置风控拦截封禁账号、非实名与异常频次。
	if err := s.riskGate(r, uid, "booking.create", 0); err != nil {
		shared.Fail(w, r, http.StatusForbidden, "预约未通过前置风控："+err.Error())
		return
	}
	start, end := slotTime(slot.Date, slot.StartTime), slotTime(slot.Date, slot.EndTime)
	b := shared.Booking{
		ID: shared.NewID("bkg"), UserID: uid, ProviderID: slot.ProviderID,
		ProviderUserID: slot.ProviderUserID, SlotID: slot.ID,
		Date: slot.Date, StartTime: slot.StartTime, EndTime: slot.EndTime,
		Minutes: int(end.Sub(start).Minutes()), Status: "requested",
		Note: note, WardrobeSnapshot: in.WardrobeSnapshot, MoodSnapshot: in.MoodSnapshot,
		CreatedAt: shared.Now(),
	}
	// 先 CAS 占位再落预约：反过来会出现「两个人同时预约成功」，
	// 因为上面的 state 检查在并发下对双方都为真。
	if _, claimed := s.claimSlot(slot.ID, b.ID); !claimed {
		cur, _ := s.slots.Get(slot.ID)
		switch {
		case cur.State == "closed":
			shared.Fail(w, r, http.StatusNotFound, "可预约时段不存在或已下架")
		case !slotTime(cur.Date, cur.StartTime).After(time.Now()):
			shared.Fail(w, r, http.StatusConflict, "不能预约已开始的时段")
		default:
			shared.Fail(w, r, http.StatusConflict, "该时段已被预约")
		}
		return
	}
	s.bookings.Put(b)
	// 落库没成功就把占位退回，否则这个时段会永久卡在 booked（没有任何报错）。
	if _, stored := s.bookings.Get(b.ID); !stored {
		s.releaseSlot(slot.ID, b.ID)
		s.audit(r, uid, "booking.create.failed", b.ID, "占位已回滚：预约落库失败")
		shared.Fail(w, r, http.StatusInternalServerError, "预约创建失败，请重试")
		return
	}
	s.audit(r, uid, "booking.create", b.ID, slot.Date+" "+slot.StartTime)
	ctxParts := make([]string, 0, 2)
	if len(in.WardrobeSnapshot) > 0 {
		ctxParts = append(ctxParts, fmt.Sprintf("衣橱快照 %d 件", len(in.WardrobeSnapshot)))
	}
	if in.MoodSnapshot != nil {
		ctxParts = append(ctxParts, "当下状态快照")
	}
	ctxHint := ""
	if len(ctxParts) > 0 {
		ctxHint = "用户随单提交了" + strings.Join(ctxParts, "与") + "，确认前可在预约详情中查看。"
	}
	s.notify(r, slot.ProviderUserID, "收到新的预约申请",
		fmt.Sprintf("用户预约了 %s %s-%s 的一对一服务，请在预约日程中确认或拒绝。%s", slot.Date, slot.StartTime, slot.EndTime, ctxHint))
	s.notify(r, uid, "预约申请已发出", "主播确认后即可在约定时段发起付费连麦；预约阶段不收取任何费用。")
	shared.Created(w, r, b)
}

func (s *Service) listBookings(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	scope := r.URL.Query().Get("scope")
	status := r.URL.Query().Get("status")
	s.expireBookings()
	items := s.bookings.Find(func(b shared.Booking) bool {
		if status != "" && b.Status != status {
			return false
		}
		switch {
		case role == "admin":
			return true
		case scope == "incoming":
			return b.ProviderUserID == uid
		default:
			return b.UserID == uid
		}
	})
	sort.Slice(items, func(i, j int) bool { return items[i].CreatedAt > items[j].CreatedAt })
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}

func (s *Service) internalBookings(w http.ResponseWriter, r *http.Request) {
	s.expireBookings()
	items := s.bookings.List()
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}

// bookingAction 是预约状态变更的统一入口：校验角色、归属、状态，再释放/占用时段。
// bookingActionAllowed 判断预约当前状态是否允许执行要求 fromState 的动作；
// fromState 为 "any" 时请求中与已确认都可操作。锁外预判与 Mutate 内复核共用。
func bookingActionAllowed(status, fromState string) bool {
	if status == fromState {
		return true
	}
	return fromState == "any" && (status == "requested" || status == "confirmed")
}

func (s *Service) bookingAction(w http.ResponseWriter, r *http.Request,
	wantRole, fromState, toState, auditAction string, release bool) {
	uid, ok := requireRole(w, r, wantRole)
	if !ok {
		return
	}
	id := r.PathValue("id")
	s.flowMu.Lock()
	defer s.flowMu.Unlock()
	b, ok := s.bookings.Get(id)
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "预约不存在")
		return
	}
	owner := b.UserID
	if wantRole == "provider" {
		owner = b.ProviderUserID
	}
	if owner != uid {
		shared.Fail(w, r, http.StatusForbidden, "非本人预约")
		return
	}
	if !bookingActionAllowed(b.Status, fromState) {
		shared.Fail(w, r, http.StatusConflict, "当前状态不允许该操作")
		return
	}
	var in struct {
		Reason    string `json:"reason"`
		SessionID string `json:"session_id"`
	}
	_ = shared.Decode(r, &in)
	// Mutate 内复核：上面的判断基于锁外可能已被改写的快照——预约可在不持
	// flowMu 的 listSlots 里被惰性置为 expired，不复核就会把它改回 confirmed。
	updated, mutOK, err := s.bookings.Mutate(id, func(v *shared.Booking) error {
		if !bookingActionAllowed(v.Status, fromState) {
			return shared.ErrBadRequest
		}
		v.Status, v.DecidedAt = toState, shared.Now()
		if in.Reason != "" {
			v.Note = v.Note + "｜" + strings.TrimSpace(in.Reason)
		}
		if in.SessionID != "" {
			v.SessionID = in.SessionID
		}
		return nil
	})
	if err != nil || !mutOK {
		shared.Fail(w, r, http.StatusConflict, "当前状态不允许该操作")
		return
	}
	if release {
		s.releaseSlot(b.SlotID, b.ID)
	} else if toState == "completed" {
		_, _, _ = s.slots.Mutate(b.SlotID, func(v *shared.Availability) error {
			if v.BookingID == b.ID {
				v.State = "closed"
			}
			return nil
		})
	}
	s.audit(r, uid, auditAction, id, toState+" "+in.Reason)
	peer := b.ProviderUserID
	if wantRole == "provider" {
		peer = b.UserID
	}
	if toState == "confirmed" {
		// 确认是唯一需要进日历的状态；其余状态只在站内信留痕，避免把用户刷爆。
		if params := bookingNotifyParams(updated); params != nil {
			s.notifyFull(r, peer, "预约已确认",
				fmt.Sprintf("预约 %s 已由服务者确认：%s %s-%s。可添加到日历，预约不产生费用。", id, b.Date, b.StartTime, b.EndTime),
				"booking.confirmed", "booking:"+id+":confirmed", "",
				[]string{"inbox", "push", "email"}, params)
		} else {
			s.notify(r, peer, "预约状态更新", fmt.Sprintf("预约 %s 已更新为 %s。", id, toState))
		}
	} else {
		s.notify(r, peer, "预约状态更新", fmt.Sprintf("预约 %s 已更新为 %s。", id, toState))
	}
	shared.OK(w, r, updated)
}

func (s *Service) confirmBooking(w http.ResponseWriter, r *http.Request) {
	s.bookingAction(w, r, "provider", "requested", "confirmed", "booking.confirm", false)
}
func (s *Service) rejectBooking(w http.ResponseWriter, r *http.Request) {
	s.bookingAction(w, r, "provider", "requested", "rejected", "booking.reject", true)
}
func (s *Service) cancelBooking(w http.ResponseWriter, r *http.Request) {
	s.bookingAction(w, r, "user", "any", "cancelled", "booking.cancel", true)
}
func (s *Service) completeBooking(w http.ResponseWriter, r *http.Request) {
	s.bookingAction(w, r, "provider", "confirmed", "completed", "booking.complete", false)
}

// remindBooking 让用户提醒主播按预约时段开播；只发站内信，不触发任何资金动作。
func (s *Service) remindBooking(w http.ResponseWriter, r *http.Request) {
	uid, ok := requireRole(w, r, "user")
	if !ok {
		return
	}
	b, ok := s.bookings.Get(r.PathValue("id"))
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "预约不存在")
		return
	}
	if b.UserID != uid {
		shared.Fail(w, r, http.StatusForbidden, "非本人预约")
		return
	}
	if b.Status != "confirmed" {
		shared.Fail(w, r, http.StatusConflict, "仅已确认的预约可提醒")
		return
	}
	body := fmt.Sprintf("用户提醒你按 %s %s-%s 的预约开播；开播后用户会发起付费连麦邀请。", b.Date, b.StartTime, b.EndTime)
	if params := bookingNotifyParams(b); params != nil {
		s.notifyFull(r, b.ProviderUserID, "预约时段提醒", body, "booking.reminder",
			fmt.Sprintf("booking:%s:remind:%s", b.ID, uid), "",
			[]string{"inbox", "push", "email"}, params)
	} else {
		s.notify(r, b.ProviderUserID, "预约时段提醒", body)
	}
	s.audit(r, uid, "booking.remind", b.ID, b.Date+" "+b.StartTime)
	shared.OK(w, r, map[string]any{"reminded": true, "booking_id": b.ID})
}
