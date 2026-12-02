package session

import (
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// 服务者侧取消预约（v3.20）
//
// 问题：v1.3 以来预约有两个取消出口，但都不属于服务者 ——
//   · 用户 `POST /bookings/{id}/cancel`：用户撤回，责任记在用户身上；
//   · 服务者只能在「待确认」时 `reject`，一旦 `confirm` 之后就没有出口了，
//     剩下的唯一路径是拖到时段结束由用户标 `no-show`（计入爽约、触发补偿）。
//
// 结果是双端不公平：服务者临时生病/设备坏了，只能二选一「硬放鸽子」或
// 「私聊求用户自己撤回」——后者会被用户理解为「平台让我背锅」。
//
// 本版补上第三条路：服务者可以主动取消，但必须**结构化说明原因**，
// 并接受「取消是有记录的」这一约束（责任计数 + 达阈值通知管理员）。
// 刻意不做自动处置（自动下架/扣分/封禁）：取消的判据只有次数与提前量，
// 没有因果，贸然自动化会把一次突发疾病变成一次误封（与 v3.19 巡检同一种立场）。
//
// 资金边界：预约阶段不产生任何资金（见 schedule.go 顶部说明），
// 因此这里没有退款动作，但用户通知里必须**明说没有扣费** ——
// 否则用户第一反应是「我的钱呢」，而这正是取消文案最容易漏掉的一句。
// ---------------------------------------------------------------------------

const (
	// providerCancelAlertThreshold 是「近 30 天取消次数达到几次就通知管理员」。
	// 3 次是个折中：偶尔一次行程冲突不该惊动运营，而一个月三次以上已经构成模式。
	providerCancelAlertThreshold = 3
	// providerCancelWindow 是责任计数的滚动窗口。用滚动窗口而不是自然月：
	// 否则「月底取消两次 + 月初取消两次」会正好落在两个自然月里，各自都不触发。
	providerCancelWindow = 30 * 24 * time.Hour
	// providerCancelAlertBucket 是告警去重粒度：同一服务者一天最多惊动一次。
	providerCancelAlertBucket = 24 * time.Hour
	providerCancelNoteLimit   = 200
)

// providerCancelReasons 是取消原因的结构化枚举。
//
// 为什么不接受自由文本：开放输入会被用来塞联系方式、导流话术甚至辱骂，
// 而这条文案要原样推送给用户；枚举 + 可选 note（过内容安全）才可控。
var providerCancelReasons = map[string]string{
	"schedule_conflict": "临时行程冲突",
	"illness":           "身体不适",
	"equipment":         "设备或网络故障",
	"other":             "其他原因",
}

func providerCancelReasonKeys() string {
	keys := make([]string, 0, len(providerCancelReasons))
	for k := range providerCancelReasons {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, " / ")
}

// providerCancelBooking 让服务者在「待确认 / 已确认」阶段主动取消。
func (s *Service) providerCancelBooking(w http.ResponseWriter, r *http.Request) {
	uid, ok := requireRole(w, r, "provider")
	if !ok {
		return
	}
	var in struct {
		Reason string `json:"reason"`
		Note   string `json:"note"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	reason := strings.TrimSpace(in.Reason)
	label, known := providerCancelReasons[reason]
	if !known {
		shared.Fail(w, r, http.StatusBadRequest,
			"请选择取消原因："+providerCancelReasonKeys())
		return
	}
	note := strings.TrimSpace(in.Note)
	if len([]rune(note)) > providerCancelNoteLimit {
		shared.Fail(w, r, http.StatusBadRequest, "补充说明不得超过 200 字")
		return
	}
	if note != "" {
		if allowed, _ := shared.ModerateText(note, shared.SceneBooking); !allowed {
			shared.Fail(w, r, http.StatusBadRequest, "补充说明包含不合规内容")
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
	// 归属校验用 ProviderUserID（账号）而不是 ProviderID（档案）：
	// 一个账号可以有多份资质档案，档案被换绑时旧预约仍属于同一个人。
	if b.ProviderUserID != uid {
		shared.Fail(w, r, http.StatusForbidden, "非本人预约")
		return
	}
	// v3.21：挂着改期提议时也应允许取消 —— 否则「提议期间」成了取消的死角，
	// 服务者反而要先等提议失效（最长 24 小时）才能退出。
	if b.Status != "requested" && b.Status != "confirmed" && b.Status != "reschedule_proposed" {
		shared.Fail(w, r, http.StatusConflict,
			"只有待确认或已确认的预约可以取消；已完结/已结束的预约无需取消")
		return
	}

	// 提前量：负数表示已经过了开始时间（此时取消其实就是「迟到的爽约」，
	// 仍允许取消，但记账时能看出区别）。
	lead := int(time.Until(slotTime(b.Date, b.StartTime)).Minutes())

	updated, _, err := s.bookings.Mutate(id, func(v *shared.Booking) error {
		// Mutate 内复核：并发下可能已经被用户撤回或已过期，不能把状态覆盖回去。
		if v.Status != "requested" && v.Status != "confirmed" && v.Status != "reschedule_proposed" {
			return fmt.Errorf("状态已变更为 %s", v.Status)
		}
		v.Status = "provider_cancelled"
		v.CancelReason, v.CancelNote = reason, note
		v.CancelledBy, v.CancelledAt = "provider", shared.Now()
		v.LeadMinutes = lead
		v.DecidedAt = shared.Now()
		return nil
	})
	if err != nil {
		shared.Fail(w, r, http.StatusConflict, "预约状态已变更，请刷新后重试")
		return
	}
	// 释放时段必须做：否则这个时间窗会永远卡在 booked，
	// 服务者自己也没法再把它放出来（reclaimOrphanSlots 要等到过期才兜底）。
	s.releaseSlot(b.SlotID, b.ID)
	// 提议中占住的新时段同样要放开（v3.21）：取消时两个占位都属于这一单。
	s.releaseSlot(b.ProposedSlotID, b.ID)

	s.audit(r, uid, "booking.provider_cancel", id,
		fmt.Sprintf("reason=%s lead=%dmin", reason, lead))

	// 通知用户：三件事必须说清 —— 谁取消的、为什么、以及「没有扣费」。
	body := fmt.Sprintf("主播因「%s」取消了 %s %s-%s 的预约。预约环节不收取任何费用，你没有为此付费；"+
		"可以重新预约该主播的其它时段，或向平台反馈。", label, b.Date, b.StartTime, b.EndTime)
	if note != "" {
		body += "主播说明：" + note
	}
	s.notify(r, b.UserID, "主播取消了你的预约", body)

	recent := s.countProviderCancels(b.ProviderID, providerCancelWindow)
	alerted := false
	if recent >= providerCancelAlertThreshold {
		alerted = s.alertProviderCancels(r, b, recent)
	}

	shared.OK(w, r, map[string]any{
		"booking":         updated,
		"reason_label":    label,
		"lead_minutes":    lead,
		"recent_cancels":  recent,
		"alert_threshold": providerCancelAlertThreshold,
		"alerted_admin":   alerted,
	})
}

// countProviderCancels 统计某服务者档案在滚动窗口内的取消次数。
//
// 口径：按 ProviderID（档案）+ status=provider_cancelled + CancelledAt 落在窗口内。
// 不计「用户撤回」——那是另一方的责任，混在一起会让服务者替用户背锅。
func (s *Service) countProviderCancels(providerID string, window time.Duration) int {
	if providerID == "" {
		return 0
	}
	cutoff := time.Now().Add(-window)
	n := 0
	for _, b := range s.bookings.List() {
		if b.ProviderID != providerID || b.Status != "provider_cancelled" {
			continue
		}
		at, err := time.Parse(time.RFC3339, b.CancelledAt)
		if err != nil || !at.After(cutoff) {
			continue
		}
		n++
	}
	return n
}

// alertProviderCancels 在取消次数达阈值时通知全部管理员，返回是否真的发出去。
//
// 去重：`pca_<providerID>_<YYYY-MM-DD>` 一行的 Create 幂等，同一天只发一次。
// 这样「一个服务者一天取消五次」不会给管理员刷五条，而「连续三周都在取消」
// 会每天提醒一次直到运营处理——提醒频率本身就是压力。
func (s *Service) alertProviderCancels(r *http.Request, b shared.Booking, count int) bool {
	now := time.Now()
	key := fmt.Sprintf("pca_%s_%s", b.ProviderID, now.Format("2006-01-02"))
	_, created := s.cancelAlerts.Create(shared.ProviderCancelAlert{
		ID: key, ProviderID: b.ProviderID, Count: count,
		CreatedAt: shared.Now(),
	})
	if !created {
		return false
	}

	var admins struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	if err := shared.Get(r.Context(), "user", "/internal/users/admins", &admins); err != nil {
		log.Printf("[session] 服务者频繁取消告警：取管理员列表失败：%v", err)
		return false
	}

	body := fmt.Sprintf("服务者 %s 近 30 天已取消 %d 次预约（最近一次 %s %s-%s，提前 %d 分钟）。"+
		"取消原因：%s。请核查是否存在频繁放鸽子或借取消规避差评的情况。",
		b.ProviderID, count, b.Date, b.StartTime, b.EndTime, b.LeadMinutes,
		providerCancelReasons[b.CancelReason])

	notified := 0
	for _, a := range admins.Items {
		if a.ID == "" {
			continue
		}
		if err := shared.Post(r.Context(), "notify", "/internal/notifications", map[string]any{
			"user_id": a.ID, "title": "服务者频繁取消预约", "body": body,
		}, nil); err != nil {
			log.Printf("[session] 告警通知 %s 失败：%v", a.ID, err)
			continue
		}
		notified++
	}
	if notified > 0 {
		_, _, _ = s.cancelAlerts.Mutate(key, func(v *shared.ProviderCancelAlert) error {
			v.Notified = notified
			return nil
		})
	}
	// 审计只记档案 id、次数与提前量，不记用户 id：这条记录回答的是
	// 「平台有没有对服务者侧取消做出反应」，不是「哪个用户被取消了」。
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": "session", "action": "provider.cancel.alert", "target": b.ProviderID,
		"payload": fmt.Sprintf("count=%d threshold=%d notified=%d lead=%dmin",
			count, providerCancelAlertThreshold, notified, b.LeadMinutes),
	}, nil)
	return notified > 0
}
