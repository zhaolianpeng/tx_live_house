package session

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

// 预约相关 handler 会调用 provider（资质核验）、risk（前置风控）与 notify，
// 单测用一台 httptest 服务同时顶替这些依赖，保持业务状态机可独立验证。
func mockScheduleDeps(t *testing.T) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/internal/providers" {
			_, _ = io.WriteString(w, `{"code":0,"message":"ok","data":{"items":[{"id":"prv_001","user_id":"usr_p","review_status":"approved"}]}}`)
			return
		}
		_, _ = io.WriteString(w, `{"code":0,"message":"ok","data":{"decision":"allow"}}`)
	}))
	t.Setenv("SERVICE_PROVIDER_URL", srv.URL)
	t.Setenv("SERVICE_RISK_URL", srv.URL)
	t.Setenv("SERVICE_NOTIFY_URL", srv.URL)
	t.Cleanup(srv.Close)
}

func futureWindow() (string, string, string) {
	d := time.Now().Add(24 * time.Hour)
	return d.Format("2006-01-02"), "20:00", "21:00"
}

func openSlot(id string) shared.Availability {
	date, start, end := futureWindow()
	return shared.Availability{
		ID: id, ProviderID: "prv_001", ProviderUserID: "usr_p",
		Date: date, StartTime: start, EndTime: end, State: "open", CreatedAt: shared.Now(),
	}
}

func decodeBooking(t *testing.T, rec *httptest.ResponseRecorder) shared.Booking {
	t.Helper()
	var env struct {
		Data shared.Booking `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("bad booking response: %s", rec.Body.String())
	}
	return env.Data
}

func TestCreateSlotRequiresProviderAndApprovedProfile(t *testing.T) {
	mockScheduleDeps(t)
	s := New()
	date, start, end := futureWindow()
	body := fmt.Sprintf(`{"provider_id":"prv_001","date":"%s","start_time":"%s","end_time":"%s"}`, date, start, end)

	user := httptest.NewRecorder()
	s.createSlot(user, asRole(http.MethodPost, "/api/v1/availabilities", "usr_u", "user", body))
	if user.Code != http.StatusForbidden {
		t.Fatalf("user must not publish slots, got %d", user.Code)
	}
	// 冒用他人资质档案同样拒绝。
	other := httptest.NewRecorder()
	s.createSlot(other, asRole(http.MethodPost, "/api/v1/availabilities", "usr_x", "provider", body))
	if other.Code != http.StatusForbidden {
		t.Fatalf("profile ownership must be enforced, got %d", other.Code)
	}
	ok := httptest.NewRecorder()
	s.createSlot(ok, asRole(http.MethodPost, "/api/v1/availabilities", "usr_p", "provider", body))
	if ok.Code != http.StatusCreated {
		t.Fatalf("provider with approved profile should publish slot, got %d: %s", ok.Code, ok.Body.String())
	}
	if s.slots.Count() != 1 {
		t.Fatalf("expected 1 slot, got %d", s.slots.Count())
	}
}

func TestCreateSlotRejectsInvalidWindows(t *testing.T) {
	mockScheduleDeps(t)
	s := New()
	date, _, _ := futureWindow()
	cases := []struct{ name, body string }{
		{"too short", fmt.Sprintf(`{"provider_id":"prv_001","date":"%s","start_time":"20:00","end_time":"20:10"}`, date)},
		{"too long", fmt.Sprintf(`{"provider_id":"prv_001","date":"%s","start_time":"18:00","end_time":"21:00"}`, date)},
		{"end before start", fmt.Sprintf(`{"provider_id":"prv_001","date":"%s","start_time":"21:00","end_time":"20:00"}`, date)},
		{"bad clock", fmt.Sprintf(`{"provider_id":"prv_001","date":"%s","start_time":"25:99","end_time":"21:00"}`, date)},
		{"past date", `{"provider_id":"prv_001","date":"2020-01-01","start_time":"20:00","end_time":"21:00"}`},
	}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		s.createSlot(rec, asRole(http.MethodPost, "/api/v1/availabilities", "usr_p", "provider", c.body))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s should be 400, got %d: %s", c.name, rec.Code, rec.Body.String())
		}
	}
}

func TestBookingLifecycleReleasesSlotOnReject(t *testing.T) {
	mockScheduleDeps(t)
	s := New()
	slot := openSlot("slot_life")
	s.slots.Put(slot)

	rec := httptest.NewRecorder()
	s.createBooking(rec, asRole(http.MethodPost, "/api/v1/bookings", "usr_u", "user",
		`{"slot_id":"slot_life","note":"练习口语"}`))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create booking failed: %d %s", rec.Code, rec.Body.String())
	}
	b := decodeBooking(t, rec)
	if b.Status != "requested" || b.Minutes != 60 || b.ProviderID != "prv_001" {
		t.Fatalf("unexpected booking: %+v", b)
	}
	occupied, _ := s.slots.Get("slot_life")
	if occupied.State != "booked" || occupied.BookingID != b.ID {
		t.Fatalf("slot should be occupied: %+v", occupied)
	}

	// 用户不能替主播确认，主播不能替用户撤回。
	wrong := httptest.NewRecorder()
	s.confirmBooking(wrong, withID(asRole(http.MethodPost, "/api/v1/bookings/"+b.ID+"/confirm",
		"usr_u", "user", `{}`), b.ID))
	if wrong.Code != http.StatusForbidden {
		t.Fatalf("user must not confirm, got %d", wrong.Code)
	}

	reject := httptest.NewRecorder()
	s.rejectBooking(reject, withID(asRole(http.MethodPost, "/api/v1/bookings/"+b.ID+"/reject",
		"usr_p", "provider", `{"reason":"时段已排满"}`), b.ID))
	if reject.Code != http.StatusOK {
		t.Fatalf("reject failed: %s", reject.Body.String())
	}
	after, _ := s.bookings.Get(b.ID)
	released, _ := s.slots.Get("slot_life")
	if after.Status != "rejected" || released.State != "open" || released.BookingID != "" {
		t.Fatalf("reject must release slot: booking=%+v slot=%+v", after, released)
	}
}

func TestBookingConfirmCompleteAndCancelPaths(t *testing.T) {
	mockScheduleDeps(t)
	s := New()
	s.slots.Put(openSlot("slot_ok"))
	rec := httptest.NewRecorder()
	s.createBooking(rec, asRole(http.MethodPost, "/api/v1/bookings", "usr_u", "user", `{"slot_id":"slot_ok"}`))
	b := decodeBooking(t, rec)

	confirm := httptest.NewRecorder()
	s.confirmBooking(confirm, withID(asRole(http.MethodPost, "/api/v1/bookings/"+b.ID+"/confirm",
		"usr_p", "provider", `{}`), b.ID))
	if confirm.Code != http.StatusOK {
		t.Fatalf("confirm failed: %s", confirm.Body.String())
	}
	complete := httptest.NewRecorder()
	s.completeBooking(complete, withID(asRole(http.MethodPost, "/api/v1/bookings/"+b.ID+"/complete",
		"usr_p", "provider", `{}`), b.ID))
	if complete.Code != http.StatusOK {
		t.Fatalf("complete failed: %s", complete.Body.String())
	}
	done, _ := s.bookings.Get(b.ID)
	closedSlot, _ := s.slots.Get("slot_ok")
	if done.Status != "completed" || closedSlot.State != "closed" {
		t.Fatalf("complete should close slot: booking=%+v slot=%+v", done, closedSlot)
	}

	// 另一个时段走用户撤回路径。
	s.slots.Put(openSlot("slot_cancel"))
	rec2 := httptest.NewRecorder()
	s.createBooking(rec2, asRole(http.MethodPost, "/api/v1/bookings", "usr_u", "user", `{"slot_id":"slot_cancel"}`))
	b2 := decodeBooking(t, rec2)
	cancel := httptest.NewRecorder()
	s.cancelBooking(cancel, withID(asRole(http.MethodPost, "/api/v1/bookings/"+b2.ID+"/cancel",
		"usr_u", "user", `{}`), b2.ID))
	if cancel.Code != http.StatusOK {
		t.Fatalf("cancel failed: %s", cancel.Body.String())
	}
	freed, _ := s.slots.Get("slot_cancel")
	if freed.State != "open" {
		t.Fatalf("cancel must free slot: %+v", freed)
	}
}

func TestExpiredBookingReleasesSlot(t *testing.T) {
	s := New()
	past := time.Now().Add(-48 * time.Hour)
	b := shared.Booking{
		ID: "bkg_old", UserID: "usr_u", ProviderID: "prv_001", ProviderUserID: "usr_p",
		SlotID: "slot_old", Date: past.Format("2006-01-02"), StartTime: "10:00", EndTime: "11:00",
		Minutes: 60, Status: "requested", CreatedAt: shared.Now(),
	}
	s.bookings.Put(b)
	s.slots.Put(shared.Availability{
		ID: "slot_old", ProviderID: "prv_001", ProviderUserID: "usr_p",
		Date: b.Date, StartTime: b.StartTime, EndTime: b.EndTime,
		State: "booked", BookingID: b.ID, CreatedAt: shared.Now(),
	})
	s.expireBookings()
	got, _ := s.bookings.Get(b.ID)
	slot, _ := s.slots.Get("slot_old")
	if got.Status != "expired" || slot.State != "open" || slot.BookingID != "" {
		t.Fatalf("expired booking should release slot: booking=%+v slot=%+v", got, slot)
	}
}

// TestCreateBookingWithWardrobeSnapshot（v2.2）：随单衣橱快照通过受控校验后进入 Booking，
// 服务者确认前可见；非法类目 / 违规备注被整体拒绝。
func TestCreateBookingWithWardrobeSnapshot(t *testing.T) {
	mockScheduleDeps(t)
	s := New()
	s.slots.Put(openSlot("slot_wr"))

	rec := httptest.NewRecorder()
	s.createBooking(rec, asRole(http.MethodPost, "/api/v1/bookings", "usr_u", "user",
		`{"slot_id":"slot_wr","note":"想优化通勤搭配","wardrobe_snapshot":[
			{"category":"top","color":"藏蓝","fit":"合体"},
			{"category":"bottom","color":"深灰西裤","fit":"直筒"}]}`))
	if rec.Code != http.StatusCreated {
		t.Fatalf("booking with wardrobe snapshot failed: %d %s", rec.Code, rec.Body.String())
	}
	b := decodeBooking(t, rec)
	if len(b.WardrobeSnapshot) != 2 || b.WardrobeSnapshot[0].Category != "top" {
		t.Fatalf("snapshot must be stored: %+v", b.WardrobeSnapshot)
	}
	if b.MoodSnapshot != nil {
		t.Fatalf("mood snapshot must be nil for plain booking")
	}

	// 非法类目（贴身衣物结构上就被受控清单排除）整体拒绝。
	s.slots.Put(openSlot("slot_wr2"))
	bad := httptest.NewRecorder()
	s.createBooking(bad, asRole(http.MethodPost, "/api/v1/bookings", "usr_u", "user",
		`{"slot_id":"slot_wr2","wardrobe_snapshot":[{"category":"underwear","color":"黑"}]}`))
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("uncontrolled category must be 400, got %d", bad.Code)
	}
	// 违规备注拒绝。
	s.slots.Put(openSlot("slot_wr3"))
	risky := httptest.NewRecorder()
	s.createBooking(risky, asRole(http.MethodPost, "/api/v1/bookings", "usr_u", "user",
		`{"slot_id":"slot_wr3","wardrobe_snapshot":[{"category":"top","color":"红","note":"加我领取赌博网站彩金"}]}`))
	if risky.Code != http.StatusBadRequest {
		t.Fatalf("risky note must be 400, got %d", risky.Code)
	}
}

// TestCreateBookingWithMoodSnapshot（v2.2）：状态快照范围校验与备注安全。
func TestCreateBookingWithMoodSnapshot(t *testing.T) {
	mockScheduleDeps(t)
	s := New()
	s.slots.Put(openSlot("slot_mood"))

	rec := httptest.NewRecorder()
	s.createBooking(rec, asRole(http.MethodPost, "/api/v1/bookings", "usr_u", "user",
		`{"slot_id":"slot_mood","mood_snapshot":{"mood":2,"stress":4,"note":"近期工作压力大"}}`))
	if rec.Code != http.StatusCreated {
		t.Fatalf("booking with mood snapshot failed: %d %s", rec.Code, rec.Body.String())
	}
	b := decodeBooking(t, rec)
	if b.MoodSnapshot == nil || b.MoodSnapshot.Mood != 2 || b.MoodSnapshot.Stress != 4 {
		t.Fatalf("mood snapshot must be stored: %+v", b.MoodSnapshot)
	}
	if len(b.WardrobeSnapshot) != 0 {
		t.Fatalf("wardrobe snapshot must be empty")
	}

	for _, body := range []string{
		`{"slot_id":"slot_mood","mood_snapshot":{"mood":0,"stress":3}}`,
		`{"slot_id":"slot_mood","mood_snapshot":{"mood":3,"stress":6}}`,
	} {
		s.slots.Put(openSlot("slot_mood_b"))
		bad := httptest.NewRecorder()
		s.createBooking(bad, asRole(http.MethodPost, "/api/v1/bookings", "usr_u", "user", body))
		if bad.Code != http.StatusBadRequest {
			t.Fatalf("out-of-range mood must be 400, got %d", bad.Code)
		}
	}
}

// TestValidateWardrobeSnapshotLimits：随单快照最多 10 件。
func TestValidateWardrobeSnapshotLimits(t *testing.T) {
	items := make([]shared.WardrobeEntry, 11)
	for i := range items {
		items[i] = shared.WardrobeEntry{Category: "top", Color: "黑"}
	}
	if err := validateWardrobeSnapshot(items); err == nil {
		t.Fatalf("11 items must be rejected")
	}
	if err := validateWardrobeSnapshot(nil); err != nil {
		t.Fatalf("empty snapshot must pass: %v", err)
	}
}
