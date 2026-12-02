package session

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"liveplatform/internal/shared"
)

type captureStub struct {
	state string // done / dead / pending
}

func newCaptureStub(t *testing.T, state string) *captureStub {
	t.Helper()
	stub := &captureStub{state: state}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/internal/audit" || r.URL.Path == "/internal/notifications":
			_, _ = w.Write([]byte(`{"code":0,"data":{"id":"x"}}`))
		case strings.HasPrefix(r.URL.Path, "/internal/payments/capture-jobs/"):
			_, _ = w.Write([]byte(`{"code":0,"data":{"job":{"id":"cj_1","state":"` + stub.state + `"}}}`))
		default:
			_, _ = w.Write([]byte(`{"code":0,"data":{}}`))
		}
	}))
	t.Cleanup(srv.Close)
	for _, k := range []string{"SERVICE_BILLING_URL", "SERVICE_NOTIFY_URL", "SERVICE_RISK_URL"} {
		t.Setenv(k, srv.URL)
	}
	return stub
}

func captureInv(s *Service, state, payState string) {
	s.invitations.Put(shared.Invitation{
		ID: "inv_cap", UserID: "usr_u", ProviderUserID: "usr_p", BroadcastID: "brd_cap",
		OrderID: "ord_cap", AmountFen: 3000, State: state, PayWith: "preauth",
		PayState: payState, CaptureJobID: "cj_1", CreatedAt: shared.Now(),
	})
}

func TestResolveCaptureJobsDone(t *testing.T) {
	newCaptureStub(t, "done")
	s := New()
	captureInv(s, "pending", "retrying")
	req := httptest.NewRequest(http.MethodPost, "http://session-svc/internal/sweep", nil)
	s.resolveCaptureJobs(req)
	inv, _ := s.invitations.Get("inv_cap")
	if inv.PayState != "paid" || inv.CaptureJobID != "" || inv.State != "pending" {
		t.Fatalf("done 应转 paid 并清空 job：%+v", inv)
	}
}

func TestResolveCaptureJobsDead(t *testing.T) {
	newCaptureStub(t, "dead")
	s := New()
	captureInv(s, "pending", "retrying")
	req := httptest.NewRequest(http.MethodPost, "http://session-svc/internal/sweep", nil)
	s.resolveCaptureJobs(req)
	inv, _ := s.invitations.Get("inv_cap")
	if inv.PayState != "failed" || inv.CaptureJobID != "" || inv.State != "cancelled" {
		t.Fatalf("dead 应取消邀请且不退款：%+v", inv)
	}
}

func TestResolveCaptureJobsPendingStaysRetrying(t *testing.T) {
	newCaptureStub(t, "pending")
	s := New()
	captureInv(s, "pending", "retrying")
	req := httptest.NewRequest(http.MethodPost, "http://session-svc/internal/sweep", nil)
	s.resolveCaptureJobs(req)
	inv, _ := s.invitations.Get("inv_cap")
	if inv.PayState != "retrying" || inv.CaptureJobID != "cj_1" {
		t.Fatalf("pending 应保持 retrying：%+v", inv)
	}
}

func TestResolveCaptureJobsExpiredCancelsBillingTask(t *testing.T) {
	stub := newCaptureStub(t, "pending")
	cancelled := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasPrefix(r.URL.Path, "/internal/payments/capture-jobs/") && strings.HasSuffix(r.URL.Path, "/cancel") {
			cancelled++
		}
		_, _ = w.Write([]byte(`{"code":0,"data":{"job":{"id":"cj_1","state":"` + stub.state + `"}}}`))
	}))
	defer srv.Close()
	for _, k := range []string{"SERVICE_BILLING_URL", "SERVICE_NOTIFY_URL", "SERVICE_RISK_URL"} {
		t.Setenv(k, srv.URL)
	}

	s := New()
	s.invitations.Put(shared.Invitation{
		ID: "inv_expire", UserID: "usr_u", ProviderUserID: "usr_p", BroadcastID: "brd_cap",
		OrderID: "ord_cap", AmountFen: 3000, State: "pending", PayWith: "preauth",
		PayState: "retrying", CaptureJobID: "cj_1", CreatedAt: shared.Now(),
		ExpiresAt: "2020-01-01T00:00:00Z", // 已过期
	})
	req := httptest.NewRequest(http.MethodPost, "http://session-svc/internal/sweep", nil)
	s.resolveCaptureJobs(req)
	inv, _ := s.invitations.Get("inv_expire")
	if inv.PayState != "failed" || inv.CaptureJobID != "" || inv.State != "expired" {
		t.Fatalf("超时应取消邀请：%+v", inv)
	}
	if cancelled != 1 {
		t.Fatalf("超时须主动取消 billing 重试任务，实际调用 %d 次", cancelled)
	}
}

func TestAcceptInvitationRejectsRetryingPayment(t *testing.T) {
	newCaptureStub(t, "pending")
	s := New()
	s.broadcasts.Put(shared.Broadcast{
		ID: "brd_cap", UserID: "usr_p", ProviderID: "prv_1", State: "live",
		RatePerMinFen: 200, StartedAt: shared.Now(), CreatedAt: shared.Now(),
	})
	captureInv(s, "pending", "retrying")
	rec := httptest.NewRecorder()
	areq := asRole(http.MethodPost, "/api/v1/invitations/inv_cap/accept", "usr_p", "provider", `{}`)
	areq.SetPathValue("id", "inv_cap")
	s.acceptInvitation(rec, areq)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "请款处理中") {
		t.Fatalf("请款中应拒绝接麦，实际 %d %s", rec.Code, rec.Body.String())
	}
}

func TestExpirePendingSkipsRetryingInvitation(t *testing.T) {
	newCaptureStub(t, "pending")
	s := New()
	s.invitations.Put(shared.Invitation{
		ID: "inv_exp", UserID: "usr_u", ProviderUserID: "usr_p", BroadcastID: "brd_cap",
		OrderID: "ord_cap", AmountFen: 3000, State: "pending", PayWith: "preauth",
		PayState: "retrying", CaptureJobID: "cj_1", CreatedAt: shared.Now(),
		ExpiresAt: "2020-01-01T00:00:00Z", // 已过期
	})
	req := httptest.NewRequest(http.MethodPost, "http://session-svc/internal/sweep", nil)
	testInv, _ := s.invitations.Get("inv_exp")
	got := s.expirePending(req, &testInv)
	if got {
		t.Fatal("请款中的邀请不应被 expirePending 判为过期")
	}
	inv, _ := s.invitations.Get("inv_exp")
	if inv.State != "pending" || inv.PayState != "retrying" {
		t.Fatalf("请款中的邀请不应被 expirePending 误退款：%+v", inv)
	}
}
