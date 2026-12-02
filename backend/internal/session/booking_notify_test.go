package session

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"liveplatform/internal/shared"
)

// v3.31：预约确认与提醒必须走多渠道出口，并把服务端算出的时间交给
// notify 生成 .ics。这里只断言「发给 notify 的报文」，不依赖真实服务商。
type bookingNotifyStub struct {
	mu      sync.Mutex
	bodies  []string
	contact int
}

func (s *bookingNotifyStub) last() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.bodies) == 0 {
		return ""
	}
	return s.bodies[len(s.bodies)-1]
}

func newBookingNotifyEnv(t *testing.T) (*Service, *bookingNotifyStub) {
	t.Helper()
	stub := &bookingNotifyStub{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasPrefix(r.URL.Path, "/internal/notifications") {
			b, _ := io.ReadAll(r.Body)
			stub.mu.Lock()
			stub.bodies = append(stub.bodies, string(b))
			stub.mu.Unlock()
		}
		_, _ = io.WriteString(w, `{"code":0,"data":{}}`)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("SERVICE_NOTIFY_URL", srv.URL)
	t.Setenv("SERVICE_RISK_URL", srv.URL)
	return New(), stub
}

func TestBookingConfirmSendsCalendarParams(t *testing.T) {
	s, stub := newBookingNotifyEnv(t)
	s.bookings.Put(shared.Booking{
		ID: "bk_1", UserID: "usr_u", ProviderUserID: "usr_p", ProviderID: "prv_1",
		Date: "2026-12-02", StartTime: "10:00", EndTime: "10:30", Minutes: 30,
		Status: "requested", CreatedAt: shared.Now(),
	})
	rec := httptest.NewRecorder()
	r := asRole(http.MethodPost, "/api/v1/bookings/bk_1/confirm", "usr_p", "provider", `{}`)
	r.SetPathValue("id", "bk_1")
	s.confirmBooking(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("confirm = %d %s", rec.Code, rec.Body.String())
	}
	raw := stub.last()
	for _, want := range []string{`"template":"booking.confirmed"`, `"channels":["inbox","push","email"]`,
		`"start_at":"2026-12-02T10:00:00+08:00"`, `"end_at":"2026-12-02T10:30:00+08:00"`, `"uid":"bk_1"`} {
		if !strings.Contains(raw, want) {
			t.Fatalf("notify 报文缺 %s：%s", want, raw)
		}
	}
	var payload map[string]any
	_ = json.Unmarshal([]byte(raw), &payload)
	if payload["user_id"] != "usr_u" {
		t.Fatalf("确认通知应发给用户，实际 %v", payload["user_id"])
	}
}

func TestBookingReminderSendsCalendarParams(t *testing.T) {
	s, stub := newBookingNotifyEnv(t)
	s.bookings.Put(shared.Booking{
		ID: "bk_2", UserID: "usr_u", ProviderUserID: "usr_p", ProviderID: "prv_1",
		Date: "2026-12-03", StartTime: "09:00", EndTime: "09:45", Minutes: 45,
		Status: "confirmed", CreatedAt: shared.Now(),
	})
	rec := httptest.NewRecorder()
	r := asRole(http.MethodPost, "/api/v1/bookings/bk_2/remind", "usr_u", "user", `{}`)
	r.SetPathValue("id", "bk_2")
	s.remindBooking(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("remind = %d %s", rec.Code, rec.Body.String())
	}
	raw := stub.last()
	for _, want := range []string{`"template":"booking.reminder"`,
		`"start_at":"2026-12-03T09:00:00+08:00"`, `"end_at":"2026-12-03T09:45:00+08:00"`} {
		if !strings.Contains(raw, want) {
			t.Fatalf("notify 报文缺 %s：%s", want, raw)
		}
	}
}

func TestBookingNotifyParamsRejectsBadTime(t *testing.T) {
	p := bookingNotifyParams(shared.Booking{ID: "bk_x", Date: "not-a-date", StartTime: "10:00", EndTime: "09:00"})
	if p != nil {
		t.Fatalf("坏数据不应生成日历参数：%v", p)
	}
}
