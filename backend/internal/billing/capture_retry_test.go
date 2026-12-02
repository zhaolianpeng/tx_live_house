package billing

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

func capSeed(t *testing.T, s *Service, orderID, paID string) {
	t.Helper()
	s.orders.Put(shared.Order{ID: orderID, UserID: "usr_u", AmountFen: 3000, State: "frozen"})
	s.preauths.Put(shared.Preauthorization{
		ID: paID, UserID: "usr_u", OrderID: orderID, MethodID: "pm_1",
		AmountFen: 3000, State: "authorized", IdemKey: "pa:" + orderID,
		Provider: "mock", CreatedAt: shared.Now(), UpdatedAt: shared.Now(),
	})
}

func capBody(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var env shared.Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("响应不是合法 envelope：%s", rec.Body.String())
	}
	data, _ := env.Data.(map[string]any)
	return data
}

func TestCaptureTransientFailureEnqueuesAndRetries(t *testing.T) {
	// 机构先返回 500（瞬时），再返回 200（恢复）。
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "ok", "state": "ok"})
	}))
	defer srv.Close()
	t.Setenv("PAY_PROVIDER", "http")
	t.Setenv("PAY_ENDPOINT", srv.URL)
	t.Setenv("PAY_SECRET", "psecret")
	t.Setenv("CAPTURE_LEASE_SECONDS", "1")

	s := New()
	capSeed(t, s, "ord_cap1", "pre_cap1")

	rec := httptest.NewRecorder()
	s.capture(rec, payReq(http.MethodPost, "/internal/payments/capture", "",
		`{"preauth_id":"pre_cap1","order_id":"ord_cap1","amount_fen":3000,"idem_key":"cap:ord_cap1"}`))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("瞬时故障应返回 202，实际 %d %s", rec.Code, rec.Body.String())
	}
	data := capBody(t, rec)
	if data["retry"] != true {
		t.Fatalf("202 响应须带 retry=true：%v", data)
	}
	jobID, _ := data["job_id"].(string)
	if jobID == "" || jobID != captureJobID("pre_cap1") {
		t.Fatalf("job_id 应由 preauth_id 确定性派生，实际 %q", jobID)
	}
	// 瞬时失败后预授权保持 authorized、订单保持 frozen，邀请仍可建立。
	pa, _ := s.preauths.Get("pre_cap1")
	if pa.State != "authorized" {
		t.Fatalf("瞬时失败后预授权应保持 authorized，实际 %s", pa.State)
	}
	o, _ := s.orders.Get("ord_cap1")
	if o.State != "frozen" {
		t.Fatalf("瞬时失败后订单应保持 frozen，实际 %s", o.State)
	}
	jobs := s.captureJobs.List()
	if len(jobs) != 1 || jobs[0].State != captureStatePending {
		t.Fatalf("应有一条 pending 重试任务：%+v", jobs)
	}

	// sweeper 投递：第二次机构调用成功 → 任务 done、预授权 captured、订单 paid。
	req, _ := http.NewRequest(http.MethodPost, "http://billing-svc/internal/capture/sweep", nil)
	done, ok := s.deliverCaptureJob(req.Context(), jobID)
	if !ok || done.State != captureStateDone {
		t.Fatalf("重试应成功：%+v ok=%v", done, ok)
	}
	pa, _ = s.preauths.Get("pre_cap1")
	if pa.State != "captured" {
		t.Fatalf("成功后预授权应 captured，实际 %s", pa.State)
	}
	o, _ = s.orders.Get("ord_cap1")
	if o.State != "paid" || o.Channel != "preauth" {
		t.Fatalf("成功后订单应 paid(preauth)，实际 %s/%s", o.State, o.Channel)
	}
	if attempts != 2 {
		t.Fatalf("机构应被调用两次，实际 %d", attempts)
	}

	// 幂等：同一任务再投不再调用机构。
	_, ok = s.deliverCaptureJob(req.Context(), jobID)
	if ok || attempts != 2 {
		t.Fatalf("done 任务不得重投，attempts=%d", attempts)
	}
}

func TestCapturePermanentFailureGoesDeadAndVoids(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest) // 4xx：机构明确拒绝
		_ = json.NewEncoder(w).Encode(map[string]any{"message": "card declined"})
	}))
	defer srv.Close()
	t.Setenv("PAY_PROVIDER", "http")
	t.Setenv("PAY_ENDPOINT", srv.URL)
	t.Setenv("PAY_SECRET", "psecret")

	s := New()
	capSeed(t, s, "ord_cap2", "pre_cap2")

	rec := httptest.NewRecorder()
	s.capture(rec, payReq(http.MethodPost, "/internal/payments/capture", "",
		`{"preauth_id":"pre_cap2","order_id":"ord_cap2","amount_fen":3000,"idem_key":"cap:ord_cap2"}`))
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "不可重试") {
		t.Fatalf("4xx 应直接失败不入队，实际 %d %s", rec.Code, rec.Body.String())
	}
	if len(s.captureJobs.List()) != 0 {
		t.Fatal("机构明确拒绝不应入队重试")
	}

	// 5xx 入队后，重试仍 4xx → dead + void。
	t.Setenv("PAY_ENDPOINT", srv.URL)
	p := shared.Preauthorization{ID: "pre_cap3", UserID: "usr_u", OrderID: "ord_cap3", AmountFen: 3000,
		State: "authorized", IdemKey: "cap:ord_cap3"}
	s.orders.Put(shared.Order{ID: "ord_cap3", UserID: "usr_u", AmountFen: 3000, State: "frozen"})
	s.preauths.Put(p)
	job := s.enqueueCapture(payReq(http.MethodPost, "/internal/payments/capture", "", ""), p, "cap:ord_cap3", "5xx")
	req, _ := http.NewRequest(http.MethodPost, "http://billing-svc/internal/capture/sweep", nil)
	dead, ok := s.deliverCaptureJob(req.Context(), job.ID)
	if ok || dead.State != captureStateDead {
		t.Fatalf("重试遇到 4xx 应转 dead：%+v ok=%v", dead, ok)
	}
	pa, _ := s.preauths.Get("pre_cap3")
	if pa.State != "voided" {
		t.Fatalf("死信应反向 void 预授权，实际 %s", pa.State)
	}
	o, _ := s.orders.Get("ord_cap3")
	if o.State != "frozen" {
		t.Fatalf("void 不改订单状态，应仍 frozen，实际 %s", o.State)
	}
}

func TestCaptureBackoffAndMaxAttempts(t *testing.T) {
	if captureBackoff(1) != 5*time.Second || captureBackoff(2) != 15*time.Second || captureBackoff(3) != 45*time.Second {
		t.Fatalf("退避序列应为 5s/15s/45s，实际 %s/%s/%s",
			captureBackoff(1), captureBackoff(2), captureBackoff(3))
	}
	if captureBackoff(100) != 30*time.Minute {
		t.Fatalf("退避上限应 30m，实际 %s", captureBackoff(100))
	}
	if !permanentCaptureError(&shared.ServiceError{Status: http.StatusBadRequest}) {
		t.Fatal("4xx 应判永久错误")
	}
	if permanentCaptureError(&shared.ServiceError{Status: http.StatusTooManyRequests}) {
		t.Fatal("429 应判可重试")
	}
	if permanentCaptureError(fmt.Errorf("network")) {
		t.Fatal("网络错误应判可重试")
	}
}

func TestCaptureJobEndpointsRequireInternal(t *testing.T) {
	s := New()
	for _, tc := range []struct {
		name string
		fn   http.HandlerFunc
		path string
	}{
		{"list", s.listCaptureJobs, "/internal/payments/capture-jobs"},
		{"get", s.getCaptureJob, "/internal/payments/capture-jobs/cj_x"},
		{"retry", s.retryCaptureJob, "/internal/payments/capture-jobs/cj_x/retry"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, tc.path, nil) // 无内网令牌
			rec := httptest.NewRecorder()
			tc.fn(rec, r)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s 应拒绝外部访问，实际 %d", tc.name, rec.Code)
			}
		})
	}
}

func TestCancelCaptureJobVoidsPreauth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "ok", "state": "ok"})
	}))
	defer srv.Close()
	t.Setenv("PAY_PROVIDER", "http")
	t.Setenv("PAY_ENDPOINT", srv.URL)
	t.Setenv("PAY_SECRET", "psecret")

	s := New()
	p := shared.Preauthorization{ID: "pre_cancel", UserID: "usr_u", OrderID: "ord_cancel", AmountFen: 3000,
		State: "authorized", IdemKey: "cap:ord_cancel"}
	s.orders.Put(shared.Order{ID: "ord_cancel", UserID: "usr_u", AmountFen: 3000, State: "frozen"})
	s.preauths.Put(p)
	job := s.enqueueCapture(payReq(http.MethodPost, "/internal/payments/capture", "", ""), p, "cap:ord_cancel", "5xx")

	r := payReq(http.MethodPost, "/internal/payments/capture-jobs/"+job.ID+"/cancel", "", "")
	r.Header.Set("X-Internal-Token", shared.InternalToken())
	r.SetPathValue("id", job.ID)
	rec := httptest.NewRecorder()
	s.cancelCaptureJob(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("cancel = %d %s", rec.Code, rec.Body.String())
	}
	pa, _ := s.preauths.Get("pre_cancel")
	if pa.State != "voided" || pa.Reason != "invitation_expired" {
		t.Fatalf("cancel 应撤销预授权：%+v", pa)
	}
	o, _ := s.orders.Get("ord_cancel")
	if o.State != "frozen" {
		t.Fatalf("void 不改订单状态，实际 %s", o.State)
	}
	j, _ := s.captureJobs.Get(job.ID)
	if j.State != captureStateDead {
		t.Fatalf("取消后任务应 dead，实际 %s", j.State)
	}
	// 幂等：再次 cancel 仍 200。
	rec2 := httptest.NewRecorder()
	s.cancelCaptureJob(rec2, r)
	if rec2.Code != http.StatusOK {
		t.Fatalf("重复 cancel 应幂等，实际 %d", rec2.Code)
	}
}

func TestCaptureJobIdempotentEnqueue(t *testing.T) {
	s := New()
	p := shared.Preauthorization{ID: "pre_cap4", UserID: "usr_u", OrderID: "ord_cap4", AmountFen: 3000}
	r := payReq(http.MethodPost, "/internal/payments/capture", "", "")
	a := s.enqueueCapture(r, p, "cap:ord_cap4", "first")
	b := s.enqueueCapture(r, p, "cap:ord_cap4", "second") // 不应覆盖 last_error
	if a.ID != b.ID || b.LastError != "first" {
		t.Fatalf("同 preauth 应幂等登记且不覆盖终态/错误：%+v vs %+v", a, b)
	}
	if len(s.captureJobs.List()) != 1 {
		t.Fatalf("只应有一条任务，实际 %d", len(s.captureJobs.List()))
	}
}
