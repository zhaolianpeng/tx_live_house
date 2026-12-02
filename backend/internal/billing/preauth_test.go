package billing

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"liveplatform/internal/shared"
)

func payReq(method, path, uid, body string) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if uid != "" {
		r.Header.Set("X-Gateway", "1")
		r.Header.Set("X-User-ID", uid)
		r.Header.Set("X-User-Role", "user")
	}
	return r
}

func TestPaymentMethodNeverStoresCardNumber(t *testing.T) {
	t.Setenv("PAY_PROVIDER", "log")
	s := New()
	rec := httptest.NewRecorder()
	s.bindPaymentMethod(rec, payReq(http.MethodPost, "/api/v1/payments/methods", "usr_u",
		`{"token":"4111111111111111","brand":"visa","last4":"1111"}`))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("完整卡号应被拒，实际 %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	s.bindPaymentMethod(rec, payReq(http.MethodPost, "/api/v1/payments/methods", "usr_u",
		`{"token":"tok_live_abc123","brand":"visa","last4":"4242"}`))
	if rec.Code != http.StatusCreated {
		t.Fatalf("bind = %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "tok_live_abc123") {
		t.Fatalf("响应不得回显机构 token：%s", rec.Body.String())
	}
	items := s.methods.List()
	if len(items) != 1 || items[0].Token != "tok_live_abc123" {
		t.Fatalf("token 只应落在内部存储：%+v", items)
	}
}

func TestPreauthCaptureAndVoid(t *testing.T) {
	t.Setenv("PAY_PROVIDER", "mock")
	s := New()
	s.orders.Put(shared.Order{ID: "ord_pa", UserID: "usr_u", AmountFen: 3000, State: "frozen"})
	s.methods.Put(shared.PaymentMethod{ID: "pm_1", UserID: "usr_u", Token: "tok_abc12345",
		Brand: "visa", Last4: "4242", State: "active"})

	pre := httptest.NewRecorder()
	s.preauth(pre, payReq(http.MethodPost, "/internal/payments/preauth", "",
		`{"user_id":"usr_u","order_id":"ord_pa","amount_fen":3000,"method_id":"pm_1","idem_key":"pa-1"}`))
	if pre.Code != http.StatusCreated {
		t.Fatalf("preauth = %d %s", pre.Code, pre.Body.String())
	}
	var env shared.Envelope
	_ = json.Unmarshal(pre.Body.Bytes(), &env)
	pd, _ := env.Data.(map[string]any)
	pid, _ := pd["preauth"].(map[string]any)["id"].(string)
	if pid == "" {
		t.Fatalf("preauth 缺少 id：%v", pd)
	}
	again := httptest.NewRecorder()
	s.preauth(again, payReq(http.MethodPost, "/internal/payments/preauth", "",
		`{"user_id":"usr_u","order_id":"ord_pa","amount_fen":3000,"method_id":"pm_1","idem_key":"pa-1"}`))
	if again.Code != http.StatusOK || !strings.Contains(again.Body.String(), `"idempotent":true`) {
		t.Fatalf("同键预授权应回放：%d %s", again.Code, again.Body.String())
	}
	cap := httptest.NewRecorder()
	s.capture(cap, payReq(http.MethodPost, "/internal/payments/capture", "",
		`{"preauth_id":"`+pid+`","order_id":"ord_pa","amount_fen":3000,"idem_key":"cap-1"}`))
	if cap.Code != http.StatusOK {
		t.Fatalf("capture = %d %s", cap.Code, cap.Body.String())
	}
	o, _ := s.orders.Get("ord_pa")
	if o.State != "paid" || o.Channel != "preauth" {
		t.Fatalf("请款后订单应 paid(preauth)，实际 %s/%s", o.State, o.Channel)
	}
	v := httptest.NewRecorder()
	s.voidPreauth(v, payReq(http.MethodPost, "/internal/payments/void", "",
		`{"preauth_id":"`+pid+`","reason":"late","idem_key":"void-1"}`))
	if v.Code != http.StatusConflict {
		t.Fatalf("已请款不能撤销，应 409，实际 %d", v.Code)
	}

	// 另一条预授权在请款前撤销，订单仍保持 frozen。
	s.orders.Put(shared.Order{ID: "ord_pa2", UserID: "usr_u", AmountFen: 1000, State: "frozen"})
	pre2 := httptest.NewRecorder()
	s.preauth(pre2, payReq(http.MethodPost, "/internal/payments/preauth", "",
		`{"user_id":"usr_u","order_id":"ord_pa2","amount_fen":1000,"method_id":"pm_1","idem_key":"pa-2"}`))
	_ = json.Unmarshal(pre2.Body.Bytes(), &env)
	pd2, _ := env.Data.(map[string]any)
	pid2, _ := pd2["preauth"].(map[string]any)["id"].(string)
	void := httptest.NewRecorder()
	s.voidPreauth(void, payReq(http.MethodPost, "/internal/payments/void", "",
		`{"preauth_id":"`+pid2+`","reason":"user_cancel","idem_key":"void-2"}`))
	if void.Code != http.StatusOK {
		t.Fatalf("void = %d %s", void.Code, void.Body.String())
	}
	o2, _ := s.orders.Get("ord_pa2")
	if o2.State != "frozen" {
		t.Fatalf("撤销不应改订单状态，实际 %s", o2.State)
	}
}

func TestInstantRmbCapability(t *testing.T) {
	t.Setenv("PAY_PROVIDER", "log")
	t.Setenv("PAY_ENDPOINT", "")
	t.Setenv("PAY_SECRET", "pay-k3")
	if shared.InstantRmbReady() {
		t.Fatal("log 适配层不能宣称即时人民币可用")
	}
	s := New()
	rec := httptest.NewRecorder()
	s.paymentCapability(rec, payReq(http.MethodGet, "/api/v1/payments/capability", "", ""))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"instant_rmb_ready":false`) {
		t.Fatalf("capability 应如实返回 false：%s", rec.Body.String())
	}
	t.Setenv("PAY_PROVIDER", "http")
	t.Setenv("PAY_ENDPOINT", "https://pay.example.com/v1")
	if !shared.InstantRmbReady() {
		t.Fatal("http + endpoint + secret 应视为适配层就绪（不代表机构已接入）")
	}
}
