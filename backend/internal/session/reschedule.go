package session

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// 改期提议（v3.21）
//
// 问题：v3.20 给了服务者「取消」这条出口，但取消是「把这次服务清零」——
// 用户丢掉了时间、服务者丢掉了收入、双方还各自付出了一次沟通成本。
// 真实场景里服务者想说的往往不是「不做了」，而是「换个时间行不行」：
// 明天临时出差、今天设备坏了、用户约的时段恰好和自己的会议撞了。
// 没有改期这条路径，这些场景只能被迫退化成取消。
//
// 设计要点：
//   · **原时段保持占位**。提议期间不释放原时段 —— 一旦释放，别人抢走之后
//     用户拒绝提议回来发现「原来的时间没了」，改期就从补偿变成了惩罚。
//   · **新时段也要占位**（同一 booking 号），否则用户点「接受」的瞬间
//     可能已经被别人订走，accept 变成一次必然失败的点击。
//   · **回到 ResumeStatus 而不是 confirmed**：用户还没确认过的单子（requested），
//     不能因为一次改期就顺手变成已确认 —— 那等于替用户点了确认。
//   · **失效不是取消**：提议 24 小时无响应 → 释放新时段、回到原状态，
//     原预约继续有效。默认「什么都不做」，而不是默认「同意取消」。
// ---------------------------------------------------------------------------

const (
	// rescheduleProposalTTL 是提议的有效期。24 小时是「用户一天内会看一次手机」的下限，
	// 同时也是服务者能接受的等待上限：再长就等于把一个时段锁两天。
	rescheduleProposalTTL = 24 * time.Hour
	rescheduleNoteLimit   = 200
)

// proposeReschedule 让服务者把预约平移到另一个自己的空时段。
func (s *Service) proposeReschedule(w http.ResponseWriter, r *http.Request) {
	uid, ok := requireRole(w, r, "provider")
	if !ok {
		return
	}
	var in struct {
		NewSlotID string `json:"new_slot_id"`
		Note      string `json:"note"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	newSlotID := strings.TrimSpace(in.NewSlotID)
	if newSlotID == "" {
		shared.Fail(w, r, http.StatusBadRequest, "请选择要改到的新时段")
		return
	}
	note := strings.TrimSpace(in.Note)
	if len([]rune(note)) > rescheduleNoteLimit {
		shared.Fail(w, r, http.StatusBadRequest, "改期说明不得超过 200 字")
		return
	}
	if note != "" {
		if allowed, _ := shared.ModerateText(note, shared.SceneBooking); !allowed {
			shared.Fail(w, r, http.StatusBadRequest, "改期说明包含不合规内容")
			return
		}
	}

	id := r.PathValue("id")
	s.flowMu.Lock()
	defer s.flowMu.Unlock()

	b, ok := s.bookings.Get(id)
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "预约不存在")
		return
	}
	if b.ProviderUserID != uid {
		shared.Fail(w, r, http.StatusForbidden, "非本人预约")
		return
	}
	// 提议可以从「待确认」或「已确认」发起：用户申请了 A 时段、服务者说改到 B，
	// 比让服务者直接拒绝（用户得重新下单）更省双方的事。
	// 允许「提议上再提议」：服务者常常先提 B、发现 B 也不太行再改 C。
	// 不允许的话，第二次提议会被自己的上一次提议挡住（状态已不是 requested/confirmed）。
	if b.Status != "requested" && b.Status != "confirmed" && b.Status != "reschedule_proposed" {
		shared.Fail(w, r, http.StatusConflict, "只有待确认或已确认的预约可以改期")
		return
	}
	if newSlotID == b.SlotID {
		shared.Fail(w, r, http.StatusBadRequest, "新时段不能与原时段相同")
		return
	}
	target, ok := s.slots.Get(newSlotID)
	if !ok || target.State == "closed" {
		shared.Fail(w, r, http.StatusNotFound, "目标时段不存在或已下架")
		return
	}
	if target.ProviderID != b.ProviderID {
		shared.Fail(w, r, http.StatusBadRequest, "只能改到自己的时段")
		return
	}
	if !slotTime(target.Date, target.StartTime).After(time.Now()) {
		shared.Fail(w, r, http.StatusConflict, "目标时段已开始，不能改期到过去")
		return
	}

	// 先占新时段再改状态：与预约创建同样的顺序，避免「状态改了却没位子」。
	if _, claimed := s.claimSlot(newSlotID, b.ID); !claimed {
		shared.Fail(w, r, http.StatusConflict, "目标时段已被预约，请换一个")
		return
	}

	// 重复提议：上一次提议占的新时段要先放开，否则每提一次就多锁一个时段。
	prevProposed := b.ProposedSlotID
	now := time.Now()
	expires := now.Add(rescheduleProposalTTL)
	// 提议不能活过原时段开始：原时段一开始，这单就已经过期了，再「接受改期」
	// 等于把一次过期预约复活。
	if start := slotTime(b.Date, b.StartTime); !start.IsZero() && start.Before(expires) {
		expires = start
	}

	updated, _, err := s.bookings.Mutate(id, func(v *shared.Booking) error {
		if v.Status != "requested" && v.Status != "confirmed" && v.Status != "reschedule_proposed" {
			return fmt.Errorf("状态已变更为 %s", v.Status)
		}
		// 重复提议时保留最初的 ResumeStatus：否则第二次提议会把「回到哪个状态」
		// 记成 reschedule_proposed，提议失效后就没人知道该回 requested 还是 confirmed。
		if v.ResumeStatus == "" {
			v.ResumeStatus = v.Status
		}
		v.Status = "reschedule_proposed"
		v.ProposedSlotID = target.ID
		v.ProposedDate, v.ProposedStartTime, v.ProposedEndTime = target.Date, target.StartTime, target.EndTime
		v.ProposedMinutes = int(slotTime(target.Date, target.EndTime).Sub(
			slotTime(target.Date, target.StartTime)).Minutes())
		v.ProposedNote = note
		v.RescheduleCount++
		v.ProposedAt = now.Format(time.RFC3339)
		v.ProposalExpiresAt = expires.Format(time.RFC3339)
		return nil
	})
	if err != nil {
		s.releaseSlot(newSlotID, b.ID)
		shared.Fail(w, r, http.StatusConflict, "预约状态已变更，请刷新后重试")
		return
	}
	if prevProposed != "" && prevProposed != newSlotID {
		s.releaseSlot(prevProposed, b.ID)
	}

	s.audit(r, uid, "booking.reschedule.propose", id,
		fmt.Sprintf("from=%s %s-%s to=%s %s-%s",
			b.Date, b.StartTime, b.EndTime, target.Date, target.StartTime, target.EndTime))

	body := fmt.Sprintf("主播提议把 %s %s-%s 的预约改到 %s %s-%s。接受后将以新时段为准，费用不变；"+
		"不接受可以选择拒绝，原预约仍然有效。请在 %s 前处理，超时自动失效。",
		b.Date, b.StartTime, b.EndTime, target.Date, target.StartTime, target.EndTime,
		expires.In(time.Local).Format("01-02 15:04"))
	if note != "" {
		body += "主播说明：" + note
	}
	s.notify(r, b.UserID, "主播提议改期", body)

	shared.OK(w, r, map[string]any{
		"booking":         updated,
		"expires_at":      expires.Format(time.RFC3339),
		"ttl_hours":       int(rescheduleProposalTTL.Hours()),
		"new_date":        target.Date,
		"new_start_time":  target.StartTime,
		"new_end_time":    target.EndTime,
		"previous_status": b.Status,
	})
}

// acceptReschedule 由用户接受改期：原时段释放，预约落到新时段，状态回到提议前。
func (s *Service) acceptReschedule(w http.ResponseWriter, r *http.Request) {
	s.rescheduleDecision(w, r, true)
}

// declineReschedule 由用户拒绝改期：释放新时段，原预约保留。
func (s *Service) declineReschedule(w http.ResponseWriter, r *http.Request) {
	s.rescheduleDecision(w, r, false)
}

func (s *Service) rescheduleDecision(w http.ResponseWriter, r *http.Request, accept bool) {
	uid, ok := requireRole(w, r, "user")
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
	if b.UserID != uid {
		shared.Fail(w, r, http.StatusForbidden, "非本人预约")
		return
	}
	if b.Status != "reschedule_proposed" {
		shared.Fail(w, r, http.StatusConflict, "当前没有待处理的改期提议")
		return
	}
	// 过期提议不能「接受」：那等于让一个已经失效的提议复活。
	// 走和定时清理相同的收敛路径（释放新时段 + 回到原状态）。
	if expires, err := time.Parse(time.RFC3339, b.ProposalExpiresAt); err == nil &&
		time.Now().After(expires) {
		s.closeProposal(r, b, "expired")
		shared.Fail(w, r, http.StatusConflict, "该改期提议已过期，原预约仍然有效")
		return
	}

	action := "booking.reschedule.decline"
	title := "用户拒绝了改期"
	body := fmt.Sprintf("用户不同意把 %s %s-%s 的预约改到 %s %s-%s，原预约继续有效。",
		b.Date, b.StartTime, b.EndTime, b.ProposedDate, b.ProposedStartTime, b.ProposedEndTime)
	toStatus := resumeStatusOrDefault(b.ResumeStatus)

	if accept {
		action = "booking.reschedule.accept"
		title = "用户接受了改期"
		body = fmt.Sprintf("预约已改到 %s %s-%s，费用与服务内容不变。",
			b.ProposedDate, b.ProposedStartTime, b.ProposedEndTime)
		toStatus = resumeStatusOrDefault(b.ResumeStatus)
	}

	oldSlot := b.SlotID
	proposedSlot := b.ProposedSlotID
	updated, _, err := s.bookings.Mutate(id, func(v *shared.Booking) error {
		if v.Status != "reschedule_proposed" {
			return fmt.Errorf("状态已变更为 %s", v.Status)
		}
		if accept {
			v.SlotID, v.Date, v.StartTime, v.EndTime = v.ProposedSlotID, v.ProposedDate,
				v.ProposedStartTime, v.ProposedEndTime
			v.Minutes = v.ProposedMinutes
		}
		v.Status = toStatus
		v.DecidedAt = shared.Now()
		clearProposal(v)
		return nil
	})
	if err != nil {
		shared.Fail(w, r, http.StatusConflict, "预约状态已变更，请刷新后重试")
		return
	}

	if accept {
		// 新时段已被这单占着（claimSlot 时写入的），只需放开原时段。
		s.releaseSlot(oldSlot, b.ID)
	} else {
		s.releaseSlot(proposedSlot, b.ID)
	}

	s.audit(r, uid, action, id, fmt.Sprintf("to=%s status=%s", b.ProposedDate+" "+b.ProposedStartTime, toStatus))
	s.notify(r, b.ProviderUserID, title, body)
	shared.OK(w, r, map[string]any{"booking": updated, "accepted": accept, "status": updated.Status})
}

// expireProposals 清理超时的改期提议：释放新时段、回到原状态、通知双方。
//
// 为什么不「超时即取消」：提议只是服务者的一个请求，用户没看见不等于拒绝服务。
// 默认动作必须是「维持原样」—— 原预约继续有效，服务者可以再提议或走取消。
func (s *Service) expireProposals() {
	for _, b := range s.bookings.List() {
		if b.Status != "reschedule_proposed" {
			continue
		}
		expires, err := time.Parse(time.RFC3339, b.ProposalExpiresAt)
		if err != nil || time.Now().Before(expires) {
			continue
		}
		s.closeProposal(nil, b, "expired")
	}
}

// closeProposal 把一条提议收敛回原状态；req 为 nil 时（后台清理）不发通知。
func (s *Service) closeProposal(req *http.Request, b shared.Booking, reason string) {
	toStatus := resumeStatusOrDefault(b.ResumeStatus)
	proposedSlot := b.ProposedSlotID
	updated, _, err := s.bookings.Mutate(b.ID, func(v *shared.Booking) error {
		if v.Status != "reschedule_proposed" {
			return fmt.Errorf("状态已变更为 %s", v.Status)
		}
		v.Status = toStatus
		v.DecidedAt = shared.Now()
		clearProposal(v)
		return nil
	})
	if err != nil || updated.Status != toStatus {
		return
	}
	s.releaseSlot(proposedSlot, b.ID)
	ctx := context.Background()
	if req != nil {
		ctx = req.Context()
	}
	_ = shared.Post(ctx, "risk", "/internal/audit", map[string]any{
		"actor": "session", "action": "booking.reschedule." + reason, "target": b.ID,
		"payload": fmt.Sprintf("to=%s status=%s", b.ProposedDate+" "+b.ProposedStartTime, toStatus),
	}, nil)
	if req != nil {
		s.notify(req, b.UserID, "改期提议已失效",
			fmt.Sprintf("主播提议的 %s %s-%s 未在有效期内处理，已自动失效；原预约 %s %s-%s 继续有效。",
				b.ProposedDate, b.ProposedStartTime, b.ProposedEndTime, b.Date, b.StartTime, b.EndTime))
		s.notify(req, b.ProviderUserID, "改期提议已失效",
			fmt.Sprintf("你提议的改期未获响应，原预约 %s %s-%s 继续有效。", b.Date, b.StartTime, b.EndTime))
	}
}

func resumeStatusOrDefault(s string) string {
	if s == "requested" || s == "confirmed" {
		return s
	}
	// 兜底：ResumeStatus 缺失（老数据）时按「已确认」恢复，
	// 因为能提起议的只有 requested / confirmed，而更保守的一侧是「用户已知晓」。
	return "confirmed"
}

func clearProposal(v *shared.Booking) {
	v.ProposedSlotID, v.ProposedDate, v.ProposedStartTime, v.ProposedEndTime = "", "", "", ""
	v.ProposedMinutes, v.ProposedNote, v.ProposedAt, v.ProposalExpiresAt = 0, "", "", ""
	v.ResumeStatus = ""
}
