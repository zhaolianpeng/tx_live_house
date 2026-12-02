package billing

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func call(t *testing.T, mux *http.ServeMux, method, path, body string, headers ...map[string]string) (int, map[string]any) {
	t.Helper()
	var reader *strings.Reader
	if body == "" {
		reader = strings.NewReader("{}")
	} else {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Content-Type", "application/json")
	for _, h := range headers {
		for k, v := range h {
			req.Header.Set(k, v)
		}
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	var env struct {
		Code int            `json:"code"`
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("invalid envelope for %s %s: %v", method, path, err)
	}
	return rec.Code, env.Data
}

func TestOrderLifecycleIsAppendOnlyAndReconciled(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)

	code, created := call(t, mux, http.MethodPost, "/internal/orders",
		`{"session_id":"ses_1","user_id":"usr_1","provider_id":"prv_1","amount_fen":12000}`)
	if code != http.StatusCreated || created["state"] != "frozen" {
		t.Fatalf("create order failed: code=%d data=%+v", code, created)
	}
	id, _ := created["id"].(string)
	if id == "" {
		t.Fatal("order id missing")
	}

	// 演示直付现在要求「本人名下的订单」，因此带上可信身份头（等价于网关注入）。
	code, paid := call(t, mux, http.MethodPost, "/api/v1/orders/"+id+"/pay", `{"channel":"wechat_pay"}`,
		map[string]string{"X-Gateway": "1", "X-User-ID": "usr_1", "X-User-Role": "user"})
	if code != 200 || paid["state"] != "paid" {
		t.Fatalf("pay failed: code=%d data=%+v", code, paid)
	}

	code, settled := call(t, mux, http.MethodPost, "/internal/orders/"+id+"/settle", `{"amount_fen":8000,"minutes":10}`)
	if code != 200 || settled["platform_fee_fen"].(float64) != 1600 || settled["provider_payout_fen"].(float64) != 6400 {
		t.Fatalf("settle split incorrect: code=%d data=%+v", code, settled)
	}

	// 订单详情只对下单本人与管理员开放，因此同样带可信身份头。
	code, order := call(t, mux, http.MethodGet, "/api/v1/orders/"+id, "",
		map[string]string{"X-Gateway": "1", "X-User-ID": "usr_1", "X-User-Role": "user"})
	if code != 200 || order["state"] != "settled" || order["amount_fen"].(float64) != 8000 {
		t.Fatalf("order state incorrect: %+v", order)
	}

	entries := s.ledger.List()
	if len(entries) != 5 {
		t.Fatalf("expected 5 ledger entries (freeze/in/fee/payout/refund), got %d", len(entries))
	}
	directions := map[string]bool{}
	for _, e := range entries {
		directions[e.Direction] = true
		if e.Direction == "recharge" || e.Direction == "withdraw" || e.Direction == "commission" || e.Direction == "lottery" {
			t.Fatalf("forbidden direction present: %s", e.Direction)
		}
	}
	for _, want := range []string{"freeze", "in", "platform_fee", "payout", "refund"} {
		if !directions[want] {
			t.Fatalf("missing ledger direction %s", want)
		}
	}

	// v2.9：结算对「已结算」改为幂等成功——session-svc 的资金任务会重投，
	// 重复投递不该被当成失败，但绝不能重复加账。
	code, again := call(t, mux, http.MethodPost, "/internal/orders/"+id+"/settle", `{"amount_fen":8000}`)
	if code != 200 || again["idempotent"] != true {
		t.Fatalf("double settlement should be idempotent, got code=%d data=%+v", code, again)
	}
	if n := len(s.ledger.List()); n != 5 {
		t.Fatalf("幂等重投不得重复记账，期望 5 条流水，实际 %d", n)
	}
}

func TestRejectsOversizedOrder(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	code, _ := call(t, mux, http.MethodPost, "/internal/orders",
		`{"session_id":"s","user_id":"u","provider_id":"p","amount_fen":999999}`)
	if code != http.StatusBadRequest {
		t.Fatalf("oversized order should be rejected, got %d", code)
	}
}
