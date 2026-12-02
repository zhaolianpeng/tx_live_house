package session

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v2.9 资金出站任务：结算 / 退款不再 fire-and-forget
// ---------------------------------------------------------------------------

type billingStub struct {
	srv    *httptest.Server
	calls  int32
	status int32

	mu    sync.Mutex
	paths []string
	bodys []string
}

func newBillingStub(t *testing.T, status int) *billingStub {
	t.Helper()
	b := &billingStub{status: int32(status)}
	b.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&b.calls, 1)
		raw, _ := io.ReadAll(r.Body)
		b.mu.Lock()
		b.paths = append(b.paths, r.URL.Path)
		b.bodys = append(b.bodys, string(raw))
		b.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		code := int(atomic.LoadInt32(&b.status))
		w.WriteHeader(code)
		if code >= 400 {
			_, _ = w.Write([]byte(`{"code":1,"message":"stub failure"}`))
			return
		}
		_, _ = w.Write([]byte(`{"code":0,"message":"ok","data":{}}`))
	}))
	t.Cleanup(b.srv.Close)
	t.Setenv("SERVICE_BILLING_URL", b.srv.URL)
	return b
}

func (b *billingStub) setStatus(status int) { atomic.StoreInt32(&b.status, int32(status)) }

func (b *billingStub) callCount() int { return int(atomic.LoadInt32(&b.calls)) }

func (b *billingStub) lastPath() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.paths) == 0 {
		return ""
	}
	return b.paths[len(b.paths)-1]
}

// auditStub 记录审计链上的 action，用于断言「重试 / 转 dead」确实留痕。
type auditStub struct {
	srv     *httptest.Server
	mu      sync.Mutex
	actions []string
}

func newAuditStub(t *testing.T) *auditStub {
	t.Helper()
	a := &auditStub{}
	a.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Action string `json:"action"`
		}
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &in)
		a.mu.Lock()
		a.actions = append(a.actions, in.Action)
		a.mu.Unlock()
		_, _ = w.Write([]byte(`{"code":0,"message":"ok","data":{}}`))
	}))
	t.Cleanup(a.srv.Close)
	t.Setenv("SERVICE_RISK_URL", a.srv.URL)
	return a
}

func (a *auditStub) has(action string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, x := range a.actions {
		if x == action {
			return true
		}
	}
	return false
}

func forceDue(t *testing.T, s *Service, id string) {
	t.Helper()
	if _, _, err := s.moneyJobs.Mutate(id, func(v *shared.MoneyJob) error {
		v.NextAt = time.Now().Add(-time.Second).Format(time.RFC3339)
		return nil
	}); err != nil {
		t.Fatalf("force due failed: %v", err)
	}
}

func TestMoneyJobIDIsStablePerAction(t *testing.T) {
	same := moneyJobID(moneyKindRefund, "ord_1")
	if same != moneyJobID(moneyKindRefund, "ord_1") {
		t.Fatal("同一订单同一动作必须派生出同一个任务 ID（幂等键）")
	}
	if same == moneyJobID(moneyKindSettle, "ord_1") {
		t.Fatal("结算与退款是两件事，不能共用幂等键")
	}
	if !strings.HasPrefix(same, "mj_") {
		t.Fatalf("任务 ID 应带 mj_ 前缀，实际 %s", same)
	}
}

func TestMoneyBackoffGrowsExponentially(t *testing.T) {
	want := []time.Duration{
		5 * time.Second, 15 * time.Second, 45 * time.Second,
		135 * time.Second, 405 * time.Second, 1215 * time.Second,
		30 * time.Minute, // 撞上限后封顶
	}
	for i, w := range want {
		if got := moneyBackoff(i + 1); got != w {
			t.Fatalf("第 %d 次退避应为 %s，实际 %s", i+1, w, got)
		}
	}
	if moneyBackoff(0) != 5*time.Second {
		t.Fatal("非法 attempts 应回退到首档退避")
	}
}

func TestPermanentMoneyErrorClassifiesStatus(t *testing.T) {
	cases := []struct {
		err       error
		permanent bool
		why       string
	}{
		{&shared.ServiceError{Status: 400}, true, "参数错重试无意义"},
		{&shared.ServiceError{Status: 404}, true, "订单不存在重试无意义"},
		{&shared.ServiceError{Status: 409}, true, "状态冲突重试无意义"},
		{&shared.ServiceError{Status: 429}, false, "限流应稍后重试"},
		{&shared.ServiceError{Status: 408}, false, "超时可重试"},
		{&shared.ServiceError{Status: 503}, false, "上游不可用应重试"},
		{errors.New("dial tcp: connection refused"), false, "网络错误应重试"},
	}
	for _, c := range cases {
		if got := permanentMoneyError(c.err); got != c.permanent {
			t.Fatalf("%s：期望 permanent=%v，实际 %v（err=%v）", c.why, c.permanent, got, c.err)
		}
	}
}

func TestEnqueueMoneyIsIdempotentPerOrder(t *testing.T) {
	s := New()
	req := backgroundRequest()

	first := s.enqueueMoney(req, shared.MoneyJob{
		Kind: moneyKindRefund, OrderID: "ord_idem", Reason: "首次原因", AmountFen: 1000,
	})
	second := s.enqueueMoney(req, shared.MoneyJob{
		Kind: moneyKindRefund, OrderID: "ord_idem", Reason: "重复原因", AmountFen: 1000,
	})
	if n := s.moneyJobs.Count(); n != 1 {
		t.Fatalf("同一订单的退款只能有一条任务，实际 %d 条", n)
	}
	if second.ID != first.ID {
		t.Fatal("重复登记应返回同一条任务")
	}
	if second.Reason != "首次原因" {
		t.Fatalf("既有任务不应被后来的登记覆盖，实际 reason=%s", second.Reason)
	}
	if first.State != moneyStatePending || first.Attempts != 0 {
		t.Fatalf("新任务应为 pending/0，实际 %s/%d", first.State, first.Attempts)
	}
}

func TestEnqueueMoneySkipsEmptyOrder(t *testing.T) {
	stub := newBillingStub(t, 200)
	s := New()
	if job := s.refundOrder(backgroundRequest(), "", "ses_1", "", "无订单"); job.ID != "" {
		t.Fatalf("无订单不应建任务，实际 %+v", job)
	}
	if n := s.moneyJobs.Count(); n != 0 {
		t.Fatalf("无订单不应建任务，实际 %d 条", n)
	}
	if stub.callCount() != 0 {
		t.Fatal("无订单不应调用 billing")
	}
}

func TestRefundOrderDeliversImmediatelyAndMarksCompensation(t *testing.T) {
	stub := newBillingStub(t, 200)
	audit := newAuditStub(t)
	s := New()
	s.compensations.Put(shared.Compensation{ID: "cmp_1", UserID: "usr_u", Type: "refund", RefundFen: 1000,
		OrderID: "ord_ok", State: "issued", CreatedAt: shared.Now()})

	job := s.refundOrder(backgroundRequest(), "ord_ok", "ses_1", "cmp_1", "呼叫超时未接")
	if job.State != moneyStateDone {
		t.Fatalf("正常链路应一次投递成功，实际 %s（err=%s）", job.State, job.LastError)
	}
	if stub.callCount() != 1 || !strings.Contains(stub.lastPath(), "/internal/orders/ord_ok/refund") {
		t.Fatalf("应走内部退款端点且只调一次，实际 calls=%d path=%s", stub.callCount(), stub.lastPath())
	}
	comp, _ := s.compensations.Get("cmp_1")
	if comp.RefundState != moneyStateDone || comp.State != "applied" {
		t.Fatalf("补偿记录应回写退款已到账，实际 refund_state=%s state=%s", comp.RefundState, comp.State)
	}
	if !audit.has("refund.delivered") {
		t.Fatal("投递成功应写审计 refund.delivered")
	}
}

func TestRefundRetriesThenSucceeds(t *testing.T) {
	stub := newBillingStub(t, 503)
	audit := newAuditStub(t)
	s := New()
	req := backgroundRequest()

	job := s.refundOrder(req, "ord_retry", "ses_2", "", "拒麦退款")
	if job.State != moneyStatePending || job.Attempts != 1 {
		t.Fatalf("billing 503 后应保持 pending 且 attempts=1，实际 %s/%d", job.State, job.Attempts)
	}
	if job.LastError == "" {
		t.Fatal("失败原因必须落库，否则运维无从判断")
	}
	if !audit.has("refund.retry") {
		t.Fatal("重试应写审计 refund.retry")
	}
	if t2, err := time.Parse(time.RFC3339, job.NextAt); err != nil || !t2.After(time.Now()) {
		t.Fatalf("下次投递时间应在未来，实际 %s", job.NextAt)
	}

	// 未到重试时间不得重复调用上游。
	if _, ok := s.deliverMoney(req, job.ID); ok {
		t.Fatal("未到 next_at 不应投递成功")
	}
	if stub.callCount() != 1 {
		t.Fatalf("未到期不应再调用 billing，实际 %d 次", stub.callCount())
	}

	stub.setStatus(200)
	forceDue(t, s, job.ID)
	done, ok := s.deliverMoney(req, job.ID)
	if !ok || done.State != moneyStateDone {
		t.Fatalf("退避到期后应投递成功，实际 ok=%v state=%s err=%s", ok, done.State, done.LastError)
	}
	if stub.callCount() != 2 {
		t.Fatalf("应恰好投递两次，实际 %d 次", stub.callCount())
	}
}

func TestRefundGoesDeadOnPermanentError(t *testing.T) {
	stub := newBillingStub(t, 409)
	audit := newAuditStub(t)
	s := New()

	// 已结算订单不能自动退款：409 属永久失败，不该无限重试。
	job := s.refundOrder(backgroundRequest(), "ord_settled", "ses_3", "", "强制断流退款")
	if job.State != moneyStateDead {
		t.Fatalf("409 应直接转 dead，实际 %s", job.State)
	}
	if !audit.has("refund.dead") {
		t.Fatal("转 dead 必须写审计，否则资金缺口不可见")
	}
	forceDue(t, s, job.ID)
	if _, ok := s.deliverMoney(backgroundRequest(), job.ID); ok {
		t.Fatal("dead 任务不应再被投递")
	}
	if stub.callCount() != 1 {
		t.Fatalf("dead 后不应再调用 billing，实际 %d 次", stub.callCount())
	}
}

func TestRefundGoesDeadAfterMaxAttempts(t *testing.T) {
	t.Setenv("MONEY_MAX_ATTEMPTS", "2")
	stub := newBillingStub(t, 500)
	newAuditStub(t)
	s := New()
	req := backgroundRequest()

	job := s.refundOrder(req, "ord_dead", "ses_4", "", "持续失败")
	if job.State != moneyStatePending || job.Attempts != 1 {
		t.Fatalf("首次失败应 pending/1，实际 %s/%d", job.State, job.Attempts)
	}
	forceDue(t, s, job.ID)
	second, ok := s.deliverMoney(req, job.ID)
	if ok || second.State != moneyStateDead {
		t.Fatalf("超过重试上限应转 dead，实际 ok=%v state=%s", ok, second.State)
	}
	if second.Attempts != 2 {
		t.Fatalf("应记录 2 次尝试，实际 %d", second.Attempts)
	}
	if stub.callCount() != 2 {
		t.Fatalf("限次 2 应只调 2 次，实际 %d", stub.callCount())
	}
}

func TestSettleOrderDeliversWithAmount(t *testing.T) {
	stub := newBillingStub(t, 200)
	newAuditStub(t)
	s := New()

	job := s.settleOrder(backgroundRequest(), "ord_settle", "ses_5", 8000, 10)
	if job.State != moneyStateDone {
		t.Fatalf("结算应投递成功，实际 %s err=%s", job.State, job.LastError)
	}
	if !strings.Contains(stub.lastPath(), "/internal/orders/ord_settle/settle") {
		t.Fatalf("应走内部结算端点，实际 %s", stub.lastPath())
	}
	stub.mu.Lock()
	body := stub.bodys[len(stub.bodys)-1]
	stub.mu.Unlock()
	if !strings.Contains(body, "8000") || !strings.Contains(body, "10") {
		t.Fatalf("结算请求应带上金额与分钟数，实际 %s", body)
	}
}

func TestDispatchMoneyOnlyTouchesDuePendingJobs(t *testing.T) {
	stub := newBillingStub(t, 200)
	newAuditStub(t)
	s := New()
	req := backgroundRequest()

	s.moneyJobs.Put(shared.MoneyJob{
		ID: "mj_due", Kind: moneyKindRefund, OrderID: "ord_due", State: moneyStatePending,
		NextAt: time.Now().Add(-time.Minute).Format(time.RFC3339), CreatedAt: shared.Now(),
	})
	s.moneyJobs.Put(shared.MoneyJob{
		ID: "mj_later", Kind: moneyKindRefund, OrderID: "ord_later", State: moneyStatePending,
		NextAt: time.Now().Add(time.Hour).Format(time.RFC3339), CreatedAt: shared.Now(),
	})
	s.moneyJobs.Put(shared.MoneyJob{
		ID: "mj_done", Kind: moneyKindRefund, OrderID: "ord_done", State: moneyStateDone,
		NextAt: time.Now().Add(-time.Minute).Format(time.RFC3339), CreatedAt: shared.Now(),
	})

	s.dispatchMoney(req)

	if stub.callCount() != 1 {
		t.Fatalf("只应投递到期且未完成的任务，实际调用 %d 次", stub.callCount())
	}
	if cur, _ := s.moneyJobs.Get("mj_due"); cur.State != moneyStateDone {
		t.Fatalf("到期任务应完成，实际 %s", cur.State)
	}
	if cur, _ := s.moneyJobs.Get("mj_later"); cur.Attempts != 0 {
		t.Fatalf("未到期任务不应被认领，实际 attempts=%d", cur.Attempts)
	}
	if cur, _ := s.moneyJobs.Get("mj_done"); cur.Attempts != 0 {
		t.Fatalf("已完成任务不应被重投，实际 attempts=%d", cur.Attempts)
	}
}

func TestSettleCallRecordsRefundJobLink(t *testing.T) {
	newBillingStub(t, 200)
	newAuditStub(t)
	s := New()
	s.sessions.Put(shared.Session{
		ID: "ses_call", UserID: "usr_u", ProviderUserID: "usr_p", OrderID: "ord_call",
		RoomID: "room_call", State: "created", PlannedMinutes: 10, AmountFen: 1000,
	})
	s.calls.Put(shared.CallRecord{
		ID: "call_1", SessionID: "ses_call", CallerID: "usr_p", CalleeID: "usr_u",
		State: "ringing", ExpiresAt: time.Now().Add(-time.Second).Format(time.RFC3339),
		CreatedAt: shared.Now(),
	})

	s.sweep(backgroundRequest())

	cur, _ := s.calls.Get("call_1")
	if cur.State != "missed" {
		t.Fatalf("超时未接应置为 missed，实际 %s", cur.State)
	}
	comp, ok := s.compensations.Get(cur.CompensationID)
	if !ok {
		t.Fatal("未接呼叫应生成补偿记录")
	}
	if comp.RefundJobID == "" || comp.RefundState != moneyStateDone {
		t.Fatalf("补偿记录应关联资金任务且退款已到账，实际 job=%s state=%s", comp.RefundJobID, comp.RefundState)
	}
	job, ok := s.moneyJobs.Get(comp.RefundJobID)
	if !ok || job.State != moneyStateDone || job.OrderID != "ord_call" {
		t.Fatalf("资金任务应完成并指向本单，实际 %+v", job)
	}
	// 再扫一轮不得产生第二笔退款（幂等键 = 退款 + 订单号）。
	s.sweep(backgroundRequest())
	if n := s.moneyJobs.Count(); n != 1 {
		t.Fatalf("重复 sweep 不应新增资金任务，实际 %d 条", n)
	}
	if n := len(s.compensations.List()); n != 1 {
		t.Fatalf("重复 sweep 不应重复生成补偿，实际 %d 条", n)
	}
}
