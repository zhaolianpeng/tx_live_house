package session

import (
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.0 时段占位：跨实例单写者 + 孤儿时段对账回收
//
// 之前 createBooking 是「读 state=open → Put(预约) → 改 state=booked」，
// 两处都能被并发穿透：两个请求都读到 open 就都能预约成功；中间崩了则
// 预约没落库、时段却已 booked —— 用户看不到、服务者接不到单，且毫无报错。
// ---------------------------------------------------------------------------

func TestClaimSlotOnlyOneWriterWins(t *testing.T) {
	s := New()
	s.slots.Put(openSlot("slot_race"))

	const workers = 50
	var won int32
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		bookingID := "bkg_" + string(rune('a'+i%26)) + string(rune('0'+i/26))
		go func(id string) {
			defer wg.Done()
			if _, ok := s.claimSlot("slot_race", id); ok {
				atomic.AddInt32(&won, 1)
			}
		}(bookingID)
	}
	wg.Wait()

	if won != 1 {
		t.Fatalf("同一时段只能被一个请求占到，实际 %d 次", won)
	}
	cur, _ := s.slots.Get("slot_race")
	if cur.State != "booked" || cur.BookingID == "" {
		t.Fatalf("占位后应为 booked 且带占位号，实际 %+v", cur)
	}
}

func TestClaimSlotRejectsClosedOrStarted(t *testing.T) {
	s := New()
	closed := openSlot("slot_closed")
	closed.State = "closed"
	s.slots.Put(closed)
	if _, ok := s.claimSlot("slot_closed", "bkg_1"); ok {
		t.Fatal("已下架时段不可占位")
	}

	past := openSlot("slot_past")
	past.Date = time.Now().Add(-24 * time.Hour).Format("2006-01-02")
	s.slots.Put(past)
	if _, ok := s.claimSlot("slot_past", "bkg_2"); ok {
		t.Fatal("已开始的时段不可占位")
	}

	if _, ok := s.claimSlot("slot_missing", "bkg_3"); ok {
		t.Fatal("不存在的时段不可占位")
	}
}

func TestReclaimReleasesSlotWhoseBookingNeverLanded(t *testing.T) {
	newAuditStub(t)
	s := New()
	slot := openSlot("slot_orphan")
	slot.State, slot.BookingID = "booked", "bkg_ghost"
	s.slots.Put(slot)

	s.sweep(backgroundRequest())

	cur, _ := s.slots.Get("slot_orphan")
	if cur.State != "open" || cur.BookingID != "" {
		t.Fatalf("占位后预约未落库的时段必须被回收，实际 %+v", cur)
	}
}

func TestReclaimKeepsLiveBooking(t *testing.T) {
	newAuditStub(t)
	s := New()
	slot := openSlot("slot_live")
	slot.State, slot.BookingID = "booked", "bkg_live"
	s.slots.Put(slot)
	s.bookings.Put(shared.Booking{ID: "bkg_live", SlotID: "slot_live", UserID: "usr_u",
		ProviderUserID: "usr_p", Status: "requested", Date: slot.Date,
		StartTime: slot.StartTime, EndTime: slot.EndTime, CreatedAt: shared.Now()})

	s.sweep(backgroundRequest())

	cur, _ := s.slots.Get("slot_live")
	if cur.State != "booked" || cur.BookingID != "bkg_live" {
		t.Fatalf("有效预约的占位不得被回收，实际 %+v", cur)
	}
}

func TestReclaimReleasesTerminalBookingSlot(t *testing.T) {
	newAuditStub(t)
	for _, status := range []string{"cancelled", "rejected", "expired", "no_show"} {
		s := New()
		id := "slot_" + status
		slot := openSlot(id)
		slot.State, slot.BookingID = "booked", "bkg_"+status
		s.slots.Put(slot)
		s.bookings.Put(shared.Booking{ID: "bkg_" + status, SlotID: id, UserID: "usr_u",
			Status: status, Date: slot.Date, StartTime: slot.StartTime, EndTime: slot.EndTime,
			CreatedAt: shared.Now()})

		s.sweep(backgroundRequest())

		cur, _ := s.slots.Get(id)
		if cur.State != "open" || cur.BookingID != "" {
			t.Fatalf("%s 的占位应被回收，实际 %+v", status, cur)
		}
	}
}

func TestReclaimClearsResidualBookingIDOnOpenSlot(t *testing.T) {
	newAuditStub(t)
	s := New()
	slot := openSlot("slot_residual")
	slot.BookingID = "bkg_residual" // state 已 open，但占位号残留
	s.slots.Put(slot)

	s.sweep(backgroundRequest())

	cur, _ := s.slots.Get("slot_residual")
	if cur.BookingID != "" {
		t.Fatalf("残留占位号应被清空，实际 %+v", cur)
	}
}

func TestReclaimNeverRevivesClosedSlot(t *testing.T) {
	newAuditStub(t)
	s := New()
	slot := openSlot("slot_closed_hold")
	slot.State, slot.BookingID = "closed", "bkg_closed"
	s.slots.Put(slot)

	s.sweep(backgroundRequest())

	cur, _ := s.slots.Get("slot_closed_hold")
	if cur.State != "closed" {
		t.Fatalf("主播下架的时段不得被自动复活，实际 %+v", cur)
	}
}

func TestReclaimIsIdempotent(t *testing.T) {
	newAuditStub(t)
	s := New()
	slot := openSlot("slot_idem")
	slot.State, slot.BookingID = "booked", "bkg_missing"
	s.slots.Put(slot)

	for i := 0; i < 3; i++ {
		s.sweep(backgroundRequest())
	}
	cur, _ := s.slots.Get("slot_idem")
	if cur.State != "open" || cur.BookingID != "" {
		t.Fatalf("重复回收结果应稳定，实际 %+v", cur)
	}
}

func TestExpireBookingsReleasesSlotAndIsIdempotent(t *testing.T) {
	newAuditStub(t)
	s := New()
	// 时段已结束 20 分钟 → 触发过期。
	date := time.Now().Add(-24 * time.Hour).Format("2006-01-02")
	slot := shared.Availability{ID: "slot_exp", ProviderID: "prv_001", ProviderUserID: "usr_p",
		Date: date, StartTime: "20:00", EndTime: "21:00", State: "booked", BookingID: "bkg_exp",
		CreatedAt: shared.Now()}
	s.slots.Put(slot)
	s.bookings.Put(shared.Booking{ID: "bkg_exp", SlotID: "slot_exp", UserID: "usr_u",
		ProviderUserID: "usr_p", Status: "confirmed", Date: date,
		StartTime: "20:00", EndTime: "21:00", CreatedAt: shared.Now()})

	s.sweep(backgroundRequest())
	b, _ := s.bookings.Get("bkg_exp")
	cur, _ := s.slots.Get("slot_exp")
	if b.Status != "expired" || cur.State != "open" {
		t.Fatalf("过期预约应释放时段，实际 booking=%s slot=%s", b.Status, cur.State)
	}

	s.sweep(backgroundRequest())
	if b2, _ := s.bookings.Get("bkg_exp"); b2.Status != "expired" {
		t.Fatalf("重复过期不应改动已终态预约，实际 %s", b2.Status)
	}
}

func TestCreateBookingClaimsSlotAndCancelReleasesIt(t *testing.T) {
	mockScheduleDeps(t)
	newAuditStub(t)
	s := New()
	s.slots.Put(openSlot("slot_flow"))

	rec, _ := doJSON(t, s.createBooking, http.MethodPost, "/api/v1/bookings",
		"usr_u", "user", `{"slot_id":"slot_flow"}`, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("预约应成功，实际 %d: %s", rec.Code, rec.Body.String())
	}
	bk := decodeBooking(t, rec)
	cur, _ := s.slots.Get("slot_flow")
	if cur.State != "booked" || cur.BookingID != bk.ID {
		t.Fatalf("预约成功后时段应被该预约占位，实际 %+v", cur)
	}

	rec, _ = doJSON(t, s.cancelBooking, http.MethodPost,
		"/api/v1/bookings/"+bk.ID+"/cancel", "usr_u", "user", `{"reason":"临时有事"}`, bk.ID)
	if rec.Code != http.StatusOK {
		t.Fatalf("取消预约应成功，实际 %d: %s", rec.Code, rec.Body.String())
	}
	cur, _ = s.slots.Get("slot_flow")
	if cur.State != "open" || cur.BookingID != "" {
		t.Fatalf("取消后时段应释放，实际 %+v", cur)
	}
}

func TestCreateBookingRejectsAlreadyClaimedSlot(t *testing.T) {
	mockScheduleDeps(t)
	newAuditStub(t)
	s := New()
	slot := openSlot("slot_taken")
	slot.State, slot.BookingID = "booked", "bkg_other"
	s.slots.Put(slot)
	s.bookings.Put(shared.Booking{ID: "bkg_other", SlotID: "slot_taken", UserID: "usr_other",
		Status: "requested", Date: slot.Date, StartTime: slot.StartTime,
		EndTime: slot.EndTime, CreatedAt: shared.Now()})

	rec, _ := doJSON(t, s.createBooking, http.MethodPost, "/api/v1/bookings",
		"usr_u", "user", `{"slot_id":"slot_taken"}`, "")
	if rec.Code != http.StatusConflict {
		t.Fatalf("已占位时段应 409，实际 %d: %s", rec.Code, rec.Body.String())
	}
	cur, _ := s.slots.Get("slot_taken")
	if cur.BookingID != "bkg_other" {
		t.Fatalf("被拒的预约不得改动既有占位，实际 %+v", cur)
	}
}
