package session

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

func createdSession(id string) shared.Session {
	return shared.Session{
		ID: id, UserID: "usr_u", ProviderUserID: "usr_p", ProviderID: "prv_001",
		RoomID: "room_" + id, OrderID: "ord_" + id, State: "created",
		PlannedMinutes: 10, AmountFen: 1000, UserCameraOptIn: "unset",
		CreatedAt: shared.Now(),
	}
}

func doJSON(t *testing.T, h http.HandlerFunc, method, path, uid, role, body, id string) (*httptest.ResponseRecorder, shared.Envelope) {
	t.Helper()
	rec := httptest.NewRecorder()
	h(rec, withID(asRole(method, path, uid, role, body), id))
	return rec, envelope(t, rec)
}

func signConsentFor(t *testing.T, s *Service, id string) {
	t.Helper()
	rec := httptest.NewRecorder()
	s.signConsent(rec, withID(asRole(http.MethodPost, "/api/v1/sessions/"+id+"/consent",
		"usr_u", "user", `{"version":"`+ConsentVersion+`","agreed":true}`), id))
	if rec.Code != http.StatusCreated {
		t.Fatalf("sign consent failed: %d %s", rec.Code, rec.Body.String())
	}
}

func TestConsentIsMandatoryBeforeStart(t *testing.T) {
	s := New()
	s.sessions.Put(createdSession("ses_consent"))

	rec, _ := doJSON(t, s.start, http.MethodPost, "/api/v1/sessions/ses_consent/start",
		"usr_u", "user", `{}`, "ses_consent")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("start without consent must be 403, got %d: %s", rec.Code, rec.Body.String())
	}
	cur, _ := s.sessions.Get("ses_consent")
	if cur.State != "created" {
		t.Fatal("session must stay created when consent gate rejects")
	}

	rec, _ = doJSON(t, s.signConsent, http.MethodPost, "/api/v1/sessions/ses_consent/consent",
		"usr_u", "user", `{"agreed":false}`, "ses_consent")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("implicit consent must be rejected, got %d", rec.Code)
	}
	rec, _ = doJSON(t, s.signConsent, http.MethodPost, "/api/v1/sessions/ses_consent/consent",
		"usr_u", "user", `{"version":"stale","agreed":true}`, "ses_consent")
	if rec.Code != http.StatusConflict {
		t.Fatalf("stale consent version must be rejected, got %d", rec.Code)
	}

	signConsentFor(t, s, "ses_consent")
	rec, env := doJSON(t, s.start, http.MethodPost, "/api/v1/sessions/ses_consent/start",
		"usr_u", "user", `{}`, "ses_consent")
	if rec.Code != http.StatusOK || env.Code != 0 {
		t.Fatalf("start after consent should pass, got %d: %s", rec.Code, rec.Body.String())
	}
	cur, _ = s.sessions.Get("ses_consent")
	if cur.State != "active" {
		t.Fatalf("expected active session, got %s", cur.State)
	}
}

func TestCallRoleGatesAndAnswerRequiresConsent(t *testing.T) {
	s := New()
	s.sessions.Put(createdSession("ses_call"))

	rec, _ := doJSON(t, s.createCall, http.MethodPost, "/api/v1/sessions/ses_call/call",
		"usr_u", "user", `{}`, "ses_call")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("user must not be able to ring, got %d", rec.Code)
	}
	rec, env := doJSON(t, s.createCall, http.MethodPost, "/api/v1/sessions/ses_call/call",
		"usr_p", "provider", `{"ring_seconds":5}`, "ses_call")
	if rec.Code != http.StatusCreated {
		t.Fatalf("provider ring failed: %d %s", rec.Code, rec.Body.String())
	}
	callID := ""
	if d, ok := env.Data.(map[string]any); ok {
		if c, ok := d["call"].(map[string]any); ok {
			callID, _ = c["id"].(string)
		}
	}
	if callID == "" {
		t.Fatalf("ring response missing call id: %s", rec.Body.String())
	}

	rec, _ = doJSON(t, s.answerCall, http.MethodPost, "/api/v1/sessions/ses_call/call/answer",
		"usr_u", "user", `{}`, "ses_call")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("answer without consent must be 403, got %d", rec.Code)
	}

	signConsentFor(t, s, "ses_call")
	rec, _ = doJSON(t, s.answerCall, http.MethodPost, "/api/v1/sessions/ses_call/call/answer",
		"usr_u", "user", `{}`, "ses_call")
	if rec.Code != http.StatusOK {
		t.Fatalf("answer after consent should pass, got %d: %s", rec.Code, rec.Body.String())
	}
	cur, _ := s.sessions.Get("ses_call")
	if cur.State != "active" {
		t.Fatalf("answered call should start session, got %s", cur.State)
	}
	call, _ := s.calls.Get(callID)
	if call.State != "answered" {
		t.Fatalf("expected answered call, got %s", call.State)
	}
}

func TestDeclineCallIssuesRefundCompensation(t *testing.T) {
	s := New()
	s.sessions.Put(createdSession("ses_decline"))
	doJSON(t, s.createCall, http.MethodPost, "/api/v1/sessions/ses_decline/call",
		"usr_p", "provider", `{"ring_seconds":30}`, "ses_decline")

	rec, _ := doJSON(t, s.declineCall, http.MethodPost, "/api/v1/sessions/ses_decline/call/decline",
		"usr_u", "user", `{"reason":"暂不方便"}`, "ses_decline")
	if rec.Code != http.StatusOK {
		t.Fatalf("decline failed: %d %s", rec.Code, rec.Body.String())
	}
	comps := s.compensations.Find(func(v shared.Compensation) bool { return v.SessionID == "ses_decline" })
	if len(comps) != 1 || comps[0].Type != "refund" || comps[0].RefundFen != 1000 {
		t.Fatalf("expected one refund compensation, got %+v", comps)
	}
	if comps[0].OrderID != "ord_ses_decline" {
		t.Fatalf("compensation must carry the original order id, got %+v", comps[0])
	}
	call, _ := s.currentCall("ses_decline")
	if call.State != "declined" || call.CompensationID == "" {
		t.Fatalf("call not linked to compensation: %+v", call)
	}
}

func TestMissedCallAutoSettledByIdempotentSweep(t *testing.T) {
	s := New()
	s.sessions.Put(createdSession("ses_missed"))
	doJSON(t, s.createCall, http.MethodPost, "/api/v1/sessions/ses_missed/call",
		"usr_p", "provider", `{"ring_seconds":5}`, "ses_missed")
	call, _ := s.currentCall("ses_missed")
	_, _, _ = s.calls.Mutate(call.ID, func(v *shared.CallRecord) error {
		v.ExpiresAt = time.Now().Add(-time.Second).Format(time.RFC3339)
		return nil
	})

	req := backgroundRequest()
	s.sweep(req)
	s.sweep(req) // 幂等：重复补偿不得重复记账

	call, _ = s.currentCall("ses_missed")
	if call.State != "missed" {
		t.Fatalf("ringing call should settle as missed, got %s", call.State)
	}
	comps := s.compensations.Find(func(v shared.Compensation) bool { return v.SessionID == "ses_missed" })
	if len(comps) != 1 || comps[0].Type != "refund" {
		t.Fatalf("expected exactly one refund compensation, got %d: %+v", len(comps), comps)
	}
}

func TestNoShowCompensationHasNoFunds(t *testing.T) {
	s := New()
	b := shared.Booking{
		ID: "bkg_noshow", UserID: "usr_u", ProviderUserID: "usr_p", SlotID: "slot_1",
		Date: "2026-01-01", StartTime: "10:00", EndTime: "10:30", Minutes: 30,
		Status: "confirmed", CreatedAt: shared.Now(),
	}
	s.bookings.Put(b)
	slot := shared.Availability{ID: "slot_1", Date: b.Date, StartTime: b.StartTime,
		EndTime: b.EndTime, State: "booked", BookingID: b.ID}
	s.slots.Put(slot)

	rec, _ := doJSON(t, s.reportNoShow, http.MethodPost, "/api/v1/bookings/bkg_noshow/no-show",
		"usr_u", "user", `{"reason":"主播未按时开播"}`, "bkg_noshow")
	if rec.Code != http.StatusOK {
		t.Fatalf("no-show report failed: %d %s", rec.Code, rec.Body.String())
	}
	updated, _ := s.bookings.Get(b.ID)
	if updated.Status != "no_show" {
		t.Fatalf("booking should be no_show, got %s", updated.Status)
	}
	released, _ := s.slots.Get("slot_1")
	if released.State != "open" || released.BookingID != "" {
		t.Fatalf("slot should be released: %+v", released)
	}
	comps := s.compensations.Find(func(v shared.Compensation) bool { return v.BookingID == b.ID })
	if len(comps) != 1 || comps[0].Type != "priority_rebooking" || comps[0].RefundFen != 0 {
		t.Fatalf("no-show must never create funds: %+v", comps)
	}
}

func TestCompensationListIsPrivate(t *testing.T) {
	s := New()
	s.compensations.Put(shared.Compensation{ID: "cmp_1", UserID: "usr_u", Type: "refund", CreatedAt: shared.Now()})
	rec := httptest.NewRecorder()
	s.listCompensations(rec, asRole(http.MethodGet, "/api/v1/compensations", "usr_other", "user", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("list failed: %d", rec.Code)
	}
	env := envelope(t, rec)
	if items, ok := env.Data.(map[string]any)["items"].([]any); !ok || len(items) != 0 {
		t.Fatalf("other user must not see compensations: %s", rec.Body.String())
	}
}
