package billing

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

// v2.8：支付机构回调。全部用 httptest 打桩，不依赖外部服务。

func newBillingForPay(t *testing.T) (*Service, *http.ServeMux) {
	t.Helper()
	// 审计走 risk 服务，桩掉以免测试打到本机真实端口。
	risk := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"code":0,"message":"ok","data":{"ok":true}}`))
	}))
	t.Cleanup(risk.Close)
	t.Setenv("SERVICE_RISK_URL", risk.URL)
	t.Setenv("PAY_SECRET", "pay-test-secret")
	t.Setenv("APP_ENV", "development")
	t.Setenv("ALLOW_MOCK_PAY", "")

	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	return s, mux
}

func newOrder(t *testing.T, s *Service, amountFen int) string {
	t.Helper()
	o := shared.Order{
		ID: shared.NewID("ord"), SessionID: "ses_1", UserID: "usr_1", ProviderID: "prv_1",
		AmountFen: amountFen, State: "frozen", Channel: "pending", CreatedAt: shared.Now(),
	}
	s.orders.Put(o)
	return o.ID
}

type payBody struct {
	OrderID   string `json:"order_id"`
	TradeNo   string `json:"trade_no"`
	AmountFen int    `json:"amount_fen"`
	Status    string `json:"status"`
	Channel   string `json:"channel"`
	PaidAt    string `json:"paid_at"`
}

// signPayLocal 在测试侧独立重算签名，不复用被测实现 ——
// 否则「错误签名」这类用例会因为两侧读同一个 env 而永远通过。
func signPayLocal(secret, ts, nonce string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "." + nonce + "."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func postCallback(t *testing.T, mux *http.ServeMux, in payBody, ts, nonce, signSecret string) (int, map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(in)
	if signSecret == "" {
		signSecret = "pay-test-secret"
	}
	sig := signPayLocal(signSecret, ts, nonce, raw)
	return call(t, mux, http.MethodPost, "/internal/payments/callback", string(raw), map[string]string{
		"X-Pay-Timestamp": ts, "X-Pay-Nonce": nonce, "X-Pay-Signature": sig,
	})
}

func nowTS() string { return strconv.FormatInt(time.Now().Unix(), 10) }

func TestPayCallbackConfirmsFrozenOrder(t *testing.T) {
	s, mux := newBillingForPay(t)
	id := newOrder(t, s, 12000)

	code, res := postCallback(t, mux, payBody{
		OrderID: id, TradeNo: "trade_001", AmountFen: 12000, Status: "paid",
		Channel: "wechat_pay", PaidAt: "2026-11-12T10:00:00+08:00",
	}, nowTS(), "nonce-1", "")

	if code != http.StatusOK {
		t.Fatalf("合法回调应成功，实际 %d：%v", code, res)
	}
	if res["idempotent"] != false {
		t.Fatalf("首次回调不应标记幂等，实际 %v", res["idempotent"])
	}
	order, _ := s.orders.Get(id)
	if order.State != "paid" || order.TradeNo != "trade_001" || order.Channel != "wechat_pay" {
		t.Fatalf("订单未正确落账：%+v", order)
	}
	if len(s.ledger.List()) != 1 || s.ledger.List()[0].Direction != "in" {
		t.Fatalf("应只产生一条收款流水，实际 %+v", s.ledger.List())
	}
}

func TestPayCallbackRejectsBadSignature(t *testing.T) {
	s, mux := newBillingForPay(t)
	id := newOrder(t, s, 5000)

	code, _ := postCallback(t, mux, payBody{
		OrderID: id, TradeNo: "t1", AmountFen: 5000, Status: "paid",
	}, nowTS(), "nonce-bad", "another-secret")

	if code != http.StatusUnauthorized {
		t.Fatalf("错误签名应 401，实际 %d", code)
	}
	if order, _ := s.orders.Get(id); order.State != "frozen" {
		t.Fatalf("验签失败不得改订单状态，实际 %s", order.State)
	}
	if len(s.ledger.List()) != 0 {
		t.Fatal("验签失败不得记账")
	}
}

func TestPayCallbackRejectsStaleTimestamp(t *testing.T) {
	s, mux := newBillingForPay(t)
	id := newOrder(t, s, 5000)
	old := strconv.FormatInt(time.Now().Add(-30*time.Minute).Unix(), 10)

	code, _ := postCallback(t, mux, payBody{
		OrderID: id, TradeNo: "t1", AmountFen: 5000, Status: "paid",
	}, old, "nonce-old", "")

	if code != http.StatusUnauthorized {
		t.Fatalf("超时窗报文应 401，实际 %d", code)
	}
	if order, _ := s.orders.Get(id); order.State != "frozen" {
		t.Fatal("时间窗不通过不得改订单状态")
	}
}

func TestPayCallbackRejectsAmountMismatch(t *testing.T) {
	s, mux := newBillingForPay(t)
	id := newOrder(t, s, 12000)

	// 经典篡改：1 分钱买 120 元服务。
	code, res := postCallback(t, mux, payBody{
		OrderID: id, TradeNo: "t-cheap", AmountFen: 1, Status: "paid",
	}, nowTS(), "nonce-cheap", "")

	if code != http.StatusBadRequest {
		t.Fatalf("金额不符应 400，实际 %d：%v", code, res)
	}
	if order, _ := s.orders.Get(id); order.State != "frozen" || order.TradeNo != "" {
		t.Fatalf("金额不符不得落账，实际 %+v", order)
	}
	if len(s.ledger.List()) != 0 {
		t.Fatal("金额不符不得记账")
	}
}

func TestPayCallbackIsIdempotentByTradeNo(t *testing.T) {
	s, mux := newBillingForPay(t)
	id := newOrder(t, s, 9000)
	body := payBody{OrderID: id, TradeNo: "trade_retry", AmountFen: 9000, Status: "paid"}

	if code, _ := postCallback(t, mux, body, nowTS(), "nonce-a", ""); code != http.StatusOK {
		t.Fatalf("首次回调应成功，实际 %d", code)
	}
	// 机构重试：同 trade_no、换 nonce（真实场景就是新报文重发）。
	code, res := postCallback(t, mux, body, nowTS(), "nonce-b", "")
	if code != http.StatusOK || res["idempotent"] != true {
		t.Fatalf("同 trade_no 重试应幂等成功，实际 %d %v", code, res)
	}
	if n := len(s.ledger.List()); n != 1 {
		t.Fatalf("幂等回调不得重复记账，实际流水 %d 条", n)
	}
}

func TestPayCallbackRejectsConflictingTradeNo(t *testing.T) {
	s, mux := newBillingForPay(t)
	id := newOrder(t, s, 9000)

	postCallback(t, mux, payBody{OrderID: id, TradeNo: "trade_first", AmountFen: 9000, Status: "paid"},
		nowTS(), "nonce-1", "")
	code, res := postCallback(t, mux, payBody{OrderID: id, TradeNo: "trade_second", AmountFen: 9000, Status: "paid"},
		nowTS(), "nonce-2", "")

	if code != http.StatusConflict {
		t.Fatalf("同一订单第二笔交易应 409，实际 %d：%v", code, res)
	}
	if order, _ := s.orders.Get(id); order.TradeNo != "trade_first" {
		t.Fatalf("原交易号不应被覆盖，实际 %q", order.TradeNo)
	}
}

func TestPayCallbackRejectsReplayedNonce(t *testing.T) {
	s, mux := newBillingForPay(t)
	id1 := newOrder(t, s, 3000)
	id2 := newOrder(t, s, 4000)

	ts, nonce := nowTS(), "nonce-replay"
	if code, _ := postCallback(t, mux, payBody{OrderID: id1, TradeNo: "t1", AmountFen: 3000, Status: "paid"},
		ts, nonce, ""); code != http.StatusOK {
		t.Fatalf("首次回调应成功，实际 %d", code)
	}
	// 同一 nonce 改投另一张订单：窗口内重放。
	code, _ := postCallback(t, mux, payBody{OrderID: id2, TradeNo: "t2", AmountFen: 4000, Status: "paid"},
		ts, nonce, "")
	if code != http.StatusConflict {
		t.Fatalf("重放 nonce 应 409，实际 %d", code)
	}
	if order, _ := s.orders.Get(id2); order.State != "frozen" {
		t.Fatal("重放报文不得影响第二张订单")
	}
}

func TestPayCallbackRejectsUnknownOrRefundedOrder(t *testing.T) {
	s, mux := newBillingForPay(t)

	code, _ := postCallback(t, mux, payBody{OrderID: "ord_missing", TradeNo: "t", AmountFen: 100, Status: "paid"},
		nowTS(), "nonce-missing", "")
	if code != http.StatusNotFound {
		t.Fatalf("订单不存在应 404，实际 %d", code)
	}

	id := newOrder(t, s, 7000)
	if _, _, err := s.orders.Mutate(id, func(v *shared.Order) error { v.State = "refunded"; return nil }); err != nil {
		t.Fatalf("prepare refunded order: %v", err)
	}
	code, _ = postCallback(t, mux, payBody{OrderID: id, TradeNo: "t-refund", AmountFen: 7000, Status: "paid"},
		nowTS(), "nonce-refund", "")
	if code != http.StatusConflict {
		t.Fatalf("已退款订单不得被回调改回已支付，实际 %d", code)
	}
}

func TestPayCallbackRejectsNonPaidStatus(t *testing.T) {
	s, mux := newBillingForPay(t)
	id := newOrder(t, s, 2000)

	code, _ := postCallback(t, mux, payBody{OrderID: id, TradeNo: "t", AmountFen: 2000, Status: "failed"},
		nowTS(), "nonce-failed", "")
	if code != http.StatusBadRequest {
		t.Fatalf("status != paid 应 400（不能静默 200），实际 %d", code)
	}
	if order, _ := s.orders.Get(id); order.State != "frozen" {
		t.Fatal("失败状态回调不得改订单")
	}
}

// 演示直付：可关闭，且只能给自己的订单付款。
func TestMockPayGuard(t *testing.T) {
	s, mux := newBillingForPay(t)
	id := newOrder(t, s, 5000)

	// 他人订单：即使开着演示直付也不能替别人付款。v3.71 起与退款、订单详情
	// 同口径返回 403（此前是 400，会把调用方引向排查请求参数）。
	code, _ := call(t, mux, http.MethodPost, "/api/v1/orders/"+id+"/pay", `{}`,
		map[string]string{"X-Gateway": "1", "X-User-ID": "usr_other", "X-User-Role": "user"})
	if code != http.StatusForbidden {
		t.Fatalf("他人订单应被拒绝（403），实际 %d", code)
	}
	if order, _ := s.orders.Get(id); order.State != "frozen" {
		t.Fatal("越权直付不得改订单状态")
	}

	// 本人订单：开发环境允许（演示路径）。
	code, _ = call(t, mux, http.MethodPost, "/api/v1/orders/"+id+"/pay", `{}`,
		map[string]string{"X-Gateway": "1", "X-User-ID": "usr_1", "X-User-Role": "user"})
	if code != http.StatusOK {
		t.Fatalf("本人订单演示直付应成功，实际 %d", code)
	}
	if order, _ := s.orders.Get(id); !strings.HasPrefix(order.Channel, "mock:") {
		t.Fatalf("演示直付应标 mock 渠道便于事后筛除，实际 %q", order.Channel)
	}

	// 关闭开关后一律拒绝。
	id2 := newOrder(t, s, 6000)
	t.Setenv("ALLOW_MOCK_PAY", "false")
	code, _ = call(t, mux, http.MethodPost, "/api/v1/orders/"+id2+"/pay", `{}`,
		map[string]string{"X-Gateway": "1", "X-User-ID": "usr_1", "X-User-Role": "user"})
	if code != http.StatusForbidden {
		t.Fatalf("关闭演示直付后应 403，实际 %d", code)
	}
}

// 审计是旁路：risk 不可用时不得影响资金主链路，但回调本身仍要落账。
func TestPayCallbackSurvivesAuditOutage(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	t.Setenv("SERVICE_RISK_URL", "http://127.0.0.1:1") // 必然连不上
	t.Setenv("PAY_SECRET", "pay-test-secret")

	id := newOrder(t, s, 1000)
	code, res := postCallback(t, mux, payBody{OrderID: id, TradeNo: "t-audit", AmountFen: 1000, Status: "paid"},
		nowTS(), "nonce-audit", "")
	if code != http.StatusOK {
		t.Fatalf("审计不可用不应阻断落账，实际 %d：%v", code, res)
	}
	if order, _ := s.orders.Get(id); order.State != "paid" {
		t.Fatal("审计故障时订单仍应落账")
	}
}

// v2.9：退款 / 结算的幂等语义。session-svc 的资金任务会重投，
// 「已经做过」必须返回成功，「做不了」才是失败——否则重投会把正常链路拖成 dead。
func TestRefundIsIdempotentAndSettleRejectsRefunded(t *testing.T) {
	s, mux := newBillingForPay(t)
	id := newOrder(t, s, 12000)
	s.orders.Put(shared.Order{ID: id, SessionID: "ses_1", UserID: "usr_1", ProviderID: "prv_1",
		AmountFen: 12000, State: "paid", Channel: "wechat_pay", CreatedAt: shared.Now()})

	internal := map[string]string{"X-Internal-Token": shared.InternalToken()}
	code, first := call(t, mux, http.MethodPost, "/internal/orders/"+id+"/refund", `{"reason":"未接呼叫"}`, internal)
	if code != http.StatusOK || first["idempotent"] != nil {
		t.Fatalf("首次退款应成功且不是幂等分支，实际 code=%d data=%+v", code, first)
	}
	code, again := call(t, mux, http.MethodPost, "/internal/orders/"+id+"/refund", `{"reason":"未接呼叫"}`, internal)
	if code != http.StatusOK || again["idempotent"] != true {
		t.Fatalf("重复退款应返回幂等成功，实际 code=%d data=%+v", code, again)
	}

	refunds := 0
	for _, e := range s.ledger.List() {
		if e.Direction == "refund" {
			refunds++
		}
	}
	if refunds != 1 {
		t.Fatalf("幂等重投不得重复记账，期望 1 条退款流水，实际 %d", refunds)
	}

	code, _ = call(t, mux, http.MethodPost, "/internal/orders/"+id+"/settle", `{"amount_fen":12000,"minutes":10}`)
	if code != http.StatusConflict {
		t.Fatalf("已退款订单不可再结算，应 409，实际 %d", code)
	}
}

func TestSettleRefusesRefundedOrder(t *testing.T) {
	s, mux := newBillingForPay(t)
	id := newOrder(t, s, 5000)
	s.orders.Put(shared.Order{ID: id, SessionID: "ses_2", UserID: "usr_1", ProviderID: "prv_1",
		AmountFen: 5000, State: "refunded", Channel: "wechat_pay", CreatedAt: shared.Now()})

	code, _ := call(t, mux, http.MethodPost, "/internal/orders/"+id+"/settle", `{"amount_fen":5000,"minutes":5}`)
	if code != http.StatusConflict {
		t.Fatalf("已退款订单不可结算，应 409，实际 %d", code)
	}
	if n := len(s.ledger.List()); n != 0 {
		t.Fatalf("被拒的结算不得写任何流水，实际 %d 条", n)
	}
}
