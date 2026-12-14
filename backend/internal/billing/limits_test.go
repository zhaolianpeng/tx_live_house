package billing

import (
	"fmt"
	"net/http"
	"testing"

	"liveplatform/internal/shared"
)

// v3.71：单笔消费上限只有 shared.MaxSingleSpendFen 一个来源。此前下单、付费邀请、
// 风控默认阈值各写一遍 50000，任何一处单独调整都会出现「入口放行、风控拒绝」。
func TestOrderAmountCapMatchesSharedLimit(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	order := func(amount int) int {
		code, _ := call(t, mux, http.MethodPost, "/internal/orders",
			fmt.Sprintf(`{"session_id":"ses_1","user_id":"usr_1","provider_id":"prv_1","amount_fen":%d}`, amount))
		return code
	}
	if code := order(shared.MaxSingleSpendFen); code != http.StatusCreated {
		t.Fatalf("恰好等于单笔上限的订单应可创建，实际 %d", code)
	}
	if code := order(shared.MaxSingleSpendFen + 1); code != http.StatusBadRequest {
		t.Fatalf("超出单笔上限 1 分的订单应 400，实际 %d", code)
	}
}

// 归属校验失败统一 403：模拟直付此前对「不是本人的订单」返回 400，与同文件的
// 退款（403）、订单详情（403）口径不一致——400 意味着「请求写错了」，会把
// 调用方引向排查参数。
func TestPayRejectsForeignOrderAsForbidden(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	as := func(uid string) map[string]string {
		return map[string]string{"X-Gateway": "1", "X-User-ID": uid, "X-User-Role": "user"}
	}
	code, created := call(t, mux, http.MethodPost, "/internal/orders",
		`{"session_id":"ses_1","user_id":"usr_1","provider_id":"prv_1","amount_fen":1200}`)
	if code != http.StatusCreated {
		t.Fatalf("create order failed: %d", code)
	}
	id, _ := created["id"].(string)

	code, _ = call(t, mux, http.MethodPost, "/api/v1/orders/"+id+"/pay", `{"channel":"wechat_pay"}`, as("usr_2"))
	if code != http.StatusForbidden {
		t.Fatalf("为他人订单付款应 403，实际 %d", code)
	}
	if o, ok := s.orders.Get(id); !ok || o.State != "frozen" {
		t.Fatalf("被拒绝的付款不得改变订单状态：%+v", o)
	}
	code, _ = call(t, mux, http.MethodPost, "/api/v1/orders/"+id+"/pay", `{"channel":"wechat_pay"}`, as("usr_1"))
	if code != http.StatusOK {
		t.Fatalf("本人付款应 200，实际 %d", code)
	}
}
