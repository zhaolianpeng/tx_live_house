package session

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

// bookConfirmed 返回一条已确认的预约 id（复用 providercancel_test.go 的 mock 与辅助）。
func TestRescheduleProposeHoldsBothSlots(t *testing.T) {
	d := mockCancelDeps(t)
	s := New()
	id := bookAndConfirm(t, s, "slot_old")
	s.slots.Put(openSlot("slot_new"))

	rec := httptest.NewRecorder()
	s.proposeReschedule(rec, withID(asRole(http.MethodPost, "/api/v1/bookings/"+id+"/reschedule",
		"usr_p", "provider", `{"new_slot_id":"slot_new","note":"明天临时出差"}`), id))
	if rec.Code != http.StatusOK {
		t.Fatalf("propose failed: %d %s", rec.Code, rec.Body.String())
	}

	b, _ := s.bookings.Get(id)
	if b.Status != "reschedule_proposed" || b.ProposedSlotID != "slot_new" ||
		b.ResumeStatus != "confirmed" || b.ProposedDate == "" || b.ProposalExpiresAt == "" {
		t.Fatalf("proposal not recorded: %+v", b)
	}
	// 关键不变量：原时段必须继续被这单占着 —— 放开就会被别人抢走，
	// 用户拒绝后回来发现「原来的时间没了」，改期就变成了惩罚。
	oldSlot, _ := s.slots.Get("slot_old")
	newSlot, _ := s.slots.Get("slot_new")
	if oldSlot.State != "booked" || oldSlot.BookingID != id {
		t.Fatalf("original slot must stay booked: %+v", oldSlot)
	}
	if newSlot.State != "booked" || newSlot.BookingID != id {
		t.Fatalf("proposed slot must be claimed by the same booking: %+v", newSlot)
	}
	if len(d.titles()) == 0 || !strings.Contains(strings.Join(d.titles(), "|"), "主播提议改期") {
		t.Fatalf("user should be notified: %s", d.bodies())
	}
}

func TestRescheduleAcceptMovesBookingAndFreesOriginal(t *testing.T) {
	mockCancelDeps(t)
	s := New()
	id := bookAndConfirm(t, s, "slot_o2")
	s.slots.Put(openSlot("slot_n2"))

	rec := httptest.NewRecorder()
	s.proposeReschedule(rec, withID(asRole(http.MethodPost, "/api/v1/bookings/"+id+"/reschedule",
		"usr_p", "provider", `{"new_slot_id":"slot_n2"}`), id))
	if rec.Code != http.StatusOK {
		t.Fatalf("propose failed: %s", rec.Body.String())
	}

	acc := httptest.NewRecorder()
	s.acceptReschedule(acc, withID(asRole(http.MethodPost, "/api/v1/bookings/"+id+"/reschedule/accept",
		"usr_u", "user", `{}`), id))
	if acc.Code != http.StatusOK {
		t.Fatalf("accept failed: %d %s", acc.Code, acc.Body.String())
	}
	b, _ := s.bookings.Get(id)
	if b.Status != "confirmed" || b.SlotID != "slot_n2" || b.ProposedSlotID != "" ||
		b.ProposalExpiresAt != "" || b.ResumeStatus != "" {
		t.Fatalf("accept should move booking and clear proposal: %+v", b)
	}
	oldSlot, _ := s.slots.Get("slot_o2")
	newSlot, _ := s.slots.Get("slot_n2")
	if oldSlot.State != "open" || oldSlot.BookingID != "" {
		t.Fatalf("original slot must be released: %+v", oldSlot)
	}
	if newSlot.State != "booked" || newSlot.BookingID != id {
		t.Fatalf("new slot must remain booked: %+v", newSlot)
	}
}

func TestRescheduleDeclineKeepsOriginalAndFreesNew(t *testing.T) {
	mockCancelDeps(t)
	s := New()
	id := bookAndConfirm(t, s, "slot_o3")
	s.slots.Put(openSlot("slot_n3"))

	rec := httptest.NewRecorder()
	s.proposeReschedule(rec, withID(asRole(http.MethodPost, "/api/v1/bookings/"+id+"/reschedule",
		"usr_p", "provider", `{"new_slot_id":"slot_n3"}`), id))
	if rec.Code != http.StatusOK {
		t.Fatalf("propose failed: %s", rec.Body.String())
	}

	dec := httptest.NewRecorder()
	s.declineReschedule(dec, withID(asRole(http.MethodPost, "/api/v1/bookings/"+id+"/reschedule/decline",
		"usr_u", "user", `{}`), id))
	if dec.Code != http.StatusOK {
		t.Fatalf("decline failed: %d %s", dec.Code, dec.Body.String())
	}
	b, _ := s.bookings.Get(id)
	if b.Status != "confirmed" || b.SlotID != "slot_o3" {
		t.Fatalf("decline should keep original booking: %+v", b)
	}
	oldSlot, _ := s.slots.Get("slot_o3")
	newSlot, _ := s.slots.Get("slot_n3")
	if oldSlot.State != "booked" {
		t.Fatalf("original slot must stay booked: %+v", oldSlot)
	}
	if newSlot.State != "open" || newSlot.BookingID != "" {
		t.Fatalf("proposed slot must be released: %+v", newSlot)
	}
}

func TestRescheduleProposalExpiresBackToOriginal(t *testing.T) {
	mockCancelDeps(t)
	s := New()
	id := bookAndConfirm(t, s, "slot_o4")
	s.slots.Put(openSlot("slot_n4"))

	rec := httptest.NewRecorder()
	s.proposeReschedule(rec, withID(asRole(http.MethodPost, "/api/v1/bookings/"+id+"/reschedule",
		"usr_p", "provider", `{"new_slot_id":"slot_n4"}`), id))
	if rec.Code != http.StatusOK {
		t.Fatalf("propose failed: %s", rec.Body.String())
	}

	// 把有效期推到过去，模拟「用户 24 小时没看手机」。
	if _, _, err := s.bookings.Mutate(id, func(v *shared.Booking) error {
		v.ProposalExpiresAt = time.Now().Add(-time.Minute).Format(time.RFC3339)
		return nil
	}); err != nil {
		t.Fatalf("mutate failed: %v", err)
	}
	s.expireProposals()

	b, _ := s.bookings.Get(id)
	if b.Status != "confirmed" || b.ProposedSlotID != "" {
		t.Fatalf("expired proposal should revert to original status: %+v", b)
	}
	oldSlot, _ := s.slots.Get("slot_o4")
	newSlot, _ := s.slots.Get("slot_n4")
	if oldSlot.State != "booked" || newSlot.State != "open" {
		t.Fatalf("expire must keep original and free the proposed slot: old=%+v new=%+v", oldSlot, newSlot)
	}

	// 过期之后再点「接受」不能把旧提议复活。
	acc := httptest.NewRecorder()
	s.acceptReschedule(acc, withID(asRole(http.MethodPost, "/api/v1/bookings/"+id+"/reschedule/accept",
		"usr_u", "user", `{}`), id))
	if acc.Code != http.StatusConflict {
		t.Fatalf("accept after no proposal must be 409, got %d", acc.Code)
	}
}

func TestRescheduleGuardsRoleOwnershipAndTargets(t *testing.T) {
	mockCancelDeps(t)
	s := New()
	id := bookAndConfirm(t, s, "slot_o5")
	s.slots.Put(openSlot("slot_n5"))
	// 另一个服务者的时段：不能改到别人那里去。
	other := openSlot("slot_other")
	other.ProviderID, other.ProviderUserID = "prv_other", "usr_other"
	s.slots.Put(other)

	cases := []struct {
		name string
		req  *http.Request
		want int
	}{
		{"用户不能提议改期", withID(asRole(http.MethodPost, "/api/v1/bookings/"+id+"/reschedule",
			"usr_u", "user", `{"new_slot_id":"slot_n5"}`), id), http.StatusForbidden},
		{"别的主播不能改这单", withID(asRole(http.MethodPost, "/api/v1/bookings/"+id+"/reschedule",
			"usr_other", "provider", `{"new_slot_id":"slot_n5"}`), id), http.StatusForbidden},
		{"新时段不能与原时段相同", withID(asRole(http.MethodPost, "/api/v1/bookings/"+id+"/reschedule",
			"usr_p", "provider", `{"new_slot_id":"slot_o5"}`), id), http.StatusBadRequest},
		{"只能改到自己的时段", withID(asRole(http.MethodPost, "/api/v1/bookings/"+id+"/reschedule",
			"usr_p", "provider", `{"new_slot_id":"slot_other"}`), id), http.StatusBadRequest},
		{"目标时段不存在", withID(asRole(http.MethodPost, "/api/v1/bookings/"+id+"/reschedule",
			"usr_p", "provider", `{"new_slot_id":"slot_none"}`), id), http.StatusNotFound},
		{"缺 new_slot_id", withID(asRole(http.MethodPost, "/api/v1/bookings/"+id+"/reschedule",
			"usr_p", "provider", `{}`), id), http.StatusBadRequest},
		{"主播不能替用户接受", withID(asRole(http.MethodPost, "/api/v1/bookings/"+id+"/reschedule/accept",
			"usr_p", "provider", `{}`), id), http.StatusForbidden},
	}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		if strings.HasSuffix(c.req.URL.Path, "/accept") {
			s.acceptReschedule(rec, c.req)
		} else {
			s.proposeReschedule(rec, c.req)
		}
		if rec.Code != c.want {
			t.Fatalf("%s：期望 %d，实际 %d（%s）", c.name, c.want, rec.Code, rec.Body.String())
		}
	}

	// 全部被拒之后状态不能被动过，两个时段也都没被占。
	b, _ := s.bookings.Get(id)
	if b.Status != "confirmed" || b.ProposedSlotID != "" {
		t.Fatalf("rejected proposals must not change state: %+v", b)
	}
	n5, _ := s.slots.Get("slot_n5")
	if n5.State != "open" || n5.BookingID != "" {
		t.Fatalf("rejected proposal must not hold the target slot: %+v", n5)
	}

	// 重复提议：上一次提议占的时段必须被放开，否则每提一次就多锁一个时段。
	s.slots.Put(openSlot("slot_n6"))
	ok1 := httptest.NewRecorder()
	s.proposeReschedule(ok1, withID(asRole(http.MethodPost, "/api/v1/bookings/"+id+"/reschedule",
		"usr_p", "provider", `{"new_slot_id":"slot_n5"}`), id))
	if ok1.Code != http.StatusOK {
		t.Fatalf("first propose failed: %s", ok1.Body.String())
	}
	ok2 := httptest.NewRecorder()
	s.proposeReschedule(ok2, withID(asRole(http.MethodPost, "/api/v1/bookings/"+id+"/reschedule",
		"usr_p", "provider", `{"new_slot_id":"slot_n6"}`), id))
	if ok2.Code != http.StatusOK {
		t.Fatalf("second propose failed: %s", ok2.Body.String())
	}
	prev, _ := s.slots.Get("slot_n5")
	if prev.State != "open" || prev.BookingID != "" {
		t.Fatalf("re-proposal must release the previous target slot: %+v", prev)
	}
}
