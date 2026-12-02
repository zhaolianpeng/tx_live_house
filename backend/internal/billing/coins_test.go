package billing

import (
	"context"
	"net/http"
	"testing"

	"liveplatform/internal/shared"
)

// 1 元 = 10 金币是本版唯一的产品口径，必须在一处钉死：
// 充值换算、消费扣减、退款退回、榜单展示全部走这两个函数。
func TestCoinRatioIsOneYuanTenCoins(t *testing.T) {
	cases := []struct {
		fen   int
		coins int
	}{
		{600, 60}, {3000, 300}, {6800, 680}, {12800, 1280}, {32800, 3280},
	}
	for _, c := range cases {
		if got := shared.CoinsFromFen(c.fen); got != c.coins {
			t.Fatalf("CoinsFromFen(%d)=%d want %d", c.fen, got, c.coins)
		}
		if got := shared.FenFromCoins(c.coins); got != c.fen {
			t.Fatalf("FenFromCoins(%d)=%d want %d", c.coins, got, c.fen)
		}
	}
	if shared.CoinsPerYuan != 10 || shared.FenPerCoin != 10 {
		t.Fatalf("ratio drift: %d / %d", shared.CoinsPerYuan, shared.FenPerCoin)
	}
	// 0 与负数不该产生金币（避免「免费充值」这类边界被利用）。
	if shared.CoinsFromFen(0) != 0 || shared.CoinsFromFen(-100) != 0 {
		t.Fatal("non-positive fen must yield 0 coins")
	}
}

// 充值：支付确认之前不入账；确认之后入账一次；重复确认不重复入账。
func TestCoinRechargeCreditsOnceAfterPayment(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	user := map[string]string{"X-Gateway": "1", "X-User-ID": "usr_c1", "X-User-Role": "user"}

	code, created := call(t, mux, http.MethodPost, "/api/v1/coins/recharge",
		`{"package_id":"pkg_68"}`, user)
	if code != http.StatusCreated {
		t.Fatalf("recharge create failed: code=%d data=%+v", code, created)
	}
	order, _ := created["order"].(map[string]any)
	orderID, _ := order["id"].(string)

	// 未支付时余额必须还是 0：入账只发生在支付确认之后。
	code, home := call(t, mux, http.MethodGet, "/api/v1/coins", "", user)
	if code != 200 {
		t.Fatalf("coin home failed: %d", code)
	}
	acc, _ := home["account"].(map[string]any)
	if acc["balance"].(float64) != 0 {
		t.Fatalf("balance must stay 0 before payment, got %v", acc["balance"])
	}

	code, _ = call(t, mux, http.MethodPost, "/api/v1/orders/"+orderID+"/pay", `{}`, user)
	if code != 200 {
		t.Fatalf("pay failed: %d", code)
	}
	_, home = call(t, mux, http.MethodGet, "/api/v1/coins", "", user)
	acc, _ = home["account"].(map[string]any)
	if acc["balance"].(float64) != 680 || acc["total_recharged"].(float64) != 680 {
		t.Fatalf("recharge not credited: %+v", acc)
	}
	// 流水必须能被本人查到：CoinEntry 漏填 UserID 时余额是对的、流水是空的，
	// 这种「钱到账但看不到账」的问题只能靠断言钉住。
	entries, _ := home["entries"].([]any)
	if len(entries) == 0 {
		t.Fatal("充值后流水为空（检查 CoinEntry.UserID 是否漏填）")
	}
	first, _ := entries[0].(map[string]any)
	if first["kind"] != "recharge" || first["user_id"] != "usr_c1" {
		t.Fatalf("unexpected ledger entry: %+v", first)
	}

	// 重复推进支付（模拟 at-least-once 重投）：余额不得翻倍。
	replayCredit(t, s, orderID)
	_, home = call(t, mux, http.MethodGet, "/api/v1/coins", "", user)
	acc, _ = home["account"].(map[string]any)
	if acc["balance"].(float64) != 680 {
		t.Fatalf("duplicate credit detected: %+v", acc)
	}
}

// replayCredit 模拟「同一充值单被重复确认」：两条入账路径各再走一次，
// 余额不得翻倍（幂等键 = 订单号）。
func replayCredit(t *testing.T, s *Service, orderID string) {
	t.Helper()
	o, _ := s.orders.Get(orderID)
	if err := s.creditRecharge(context.Background(), o); err != nil {
		t.Fatalf("replay creditRecharge failed: %v", err)
	}
	if _, _, err := s.creditCoins(o.UserID, o.Coins, "recharge", o.ID, "重复入账模拟"); err != nil {
		t.Fatalf("replay creditCoins failed: %v", err)
	}
}

// 扣币：余额不足要能被识别成「该去充值」；同一幂等键只扣一次。
func TestCoinSpendGuardsBalance(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	internal := map[string]string{"X-Internal-Token": shared.InternalToken()}

	code, out := call(t, mux, http.MethodPost, "/internal/coins/charge",
		`{"user_id":"usr_s1","coins":100,"ref":"r1"}`, internal)
	if code != http.StatusPaymentRequired {
		t.Fatalf("expected 402 on empty balance, got %d %+v", code, out)
	}

	// 先充值 60 金币，再扣 100 仍然要失败（不能扣成负数）。
	s.creditCoins("usr_s1", 60, "recharge", "ord_x", "测试充值")
	code, out = call(t, mux, http.MethodPost, "/internal/coins/charge",
		`{"user_id":"usr_s1","coins":100,"ref":"r2"}`, internal)
	if code != http.StatusPaymentRequired {
		t.Fatalf("expected 402 when balance < need, got %d %+v", code, out)
	}
	acc := s.coinAccount("usr_s1")
	if acc.Balance != 60 {
		t.Fatalf("failed charge must not move balance, got %d", acc.Balance)
	}

	// 成功的扣减，以及同 ref 的重投（幂等）。
	code, _ = call(t, mux, http.MethodPost, "/internal/coins/charge",
		`{"user_id":"usr_s1","coins":40,"ref":"r3"}`, internal)
	if code != 200 {
		t.Fatalf("charge failed: %d", code)
	}
	code, _ = call(t, mux, http.MethodPost, "/internal/coins/charge",
		`{"user_id":"usr_s1","coins":40,"ref":"r3"}`, internal)
	if code != 200 {
		t.Fatalf("idempotent charge should succeed: %d", code)
	}
	if acc := s.coinAccount("usr_s1"); acc.Balance != 20 || acc.TotalSpent != 40 {
		t.Fatalf("idempotency broken: %+v", acc)
	}
}

// 金币支付的邀请：拒麦退款要把金币退回余额，而不是再退一笔人民币。
func TestCoinPaidOrderRefundReturnsCoins(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)

	s.creditCoins("usr_r1", 1000, "recharge", "ord_rc", "测试充值")
	code, created := call(t, mux, http.MethodPost, "/internal/orders",
		`{"user_id":"usr_r1","provider_id":"prv_1","amount_fen":1200,"session_id":"pending"}`)
	if code != http.StatusCreated {
		t.Fatalf("order create failed: %d", code)
	}
	orderID, _ := created["id"].(string)

	// 扣 120 金币（1200 分），并以 coins 渠道标记已支付。
	code, _ = call(t, mux, http.MethodPost, "/internal/coins/charge",
		`{"user_id":"usr_r1","coins":120,"ref":"inv:1"}`, map[string]string{"X-Internal-Token": shared.InternalToken()})
	if code != 200 {
		t.Fatalf("charge failed: %d", code)
	}
	code, _ = call(t, mux, http.MethodPost, "/internal/orders/"+orderID+"/pay", `{"channel":"coins"}`,
		map[string]string{"X-Internal-Token": shared.InternalToken()})
	if code != 200 {
		t.Fatalf("internal pay failed: %d", code)
	}
	if acc := s.coinAccount("usr_r1"); acc.Balance != 880 || acc.TotalSpent != 120 {
		t.Fatalf("balance after charge wrong: %+v", acc)
	}

	code, refunded := call(t, mux, http.MethodPost, "/internal/orders/"+orderID+"/refund",
		`{"reason":"主播拒绝"}`, map[string]string{"X-Internal-Token": shared.InternalToken()})
	if code != 200 || refunded["state"] != "refunded" {
		t.Fatalf("refund failed: %d %+v", code, refunded)
	}
	acc := s.coinAccount("usr_r1")
	if acc.Balance != 1000 {
		t.Fatalf("coins not returned on refund: %+v", acc)
	}
	// 累计消费不因退款而回冲：它记录的是「发生过多少消费」，退款是另一条事实。
	if acc.TotalSpent != 120 {
		t.Fatalf("spent counter must not decrease on refund: %+v", acc)
	}

	// 重复退款（资金任务重投）不得二次退币。
	_, _ = call(t, mux, http.MethodPost, "/internal/orders/"+orderID+"/refund",
		`{"reason":"重复投递"}`, map[string]string{"X-Internal-Token": shared.InternalToken()})
	if acc := s.coinAccount("usr_r1"); acc.Balance != 1000 {
		t.Fatalf("duplicate refund credited twice: %+v", acc)
	}
}

// 结算差额：预估 10 分钟只用了 5 分钟，差额退回金币余额。
func TestCoinSettleReturnsUnusedCoins(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	internal := map[string]string{"X-Internal-Token": shared.InternalToken()}

	s.creditCoins("usr_u1", 1000, "recharge", "ord_rc2", "测试充值")
	_, created := call(t, mux, http.MethodPost, "/internal/orders",
		`{"user_id":"usr_u1","provider_id":"prv_1","amount_fen":1200,"session_id":"ses_x"}`)
	orderID, _ := created["id"].(string)
	call(t, mux, http.MethodPost, "/internal/coins/charge",
		`{"user_id":"usr_u1","coins":120,"ref":"inv:2"}`, internal)
	call(t, mux, http.MethodPost, "/internal/orders/"+orderID+"/pay", `{"channel":"coins"}`, internal)

	code, settled := call(t, mux, http.MethodPost, "/internal/orders/"+orderID+"/settle",
		`{"amount_fen":600,"minutes":5}`, internal)
	settledOrder, _ := settled["order"].(map[string]any)
	if code != 200 || settledOrder["state"] != "settled" {
		t.Fatalf("settle failed: %d %+v", code, settled)
	}
	acc := s.coinAccount("usr_u1")
	// 扣了 120，退了 60（600 分），余额应为 1000-120+60=940。
	if acc.Balance != 940 {
		t.Fatalf("unused coins not returned: %+v", acc)
	}
}

// 余额原路退现：扣余额 + 记一笔已退回订单 + TotalRefunded 增加。
func TestCoinBalanceRefundToCash(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	user := map[string]string{"X-Gateway": "1", "X-User-ID": "usr_b1", "X-User-Role": "user"}

	s.creditCoins("usr_b1", 500, "recharge", "ord_rc3", "测试充值")
	code, out := call(t, mux, http.MethodPost, "/api/v1/coins/refund", `{"coins":200,"reason":"不需要了"}`, user)
	if code != 200 {
		t.Fatalf("balance refund failed: %d %+v", code, out)
	}
	if out["refunded_fen"].(float64) != 2000 {
		t.Fatalf("200 coins should be 2000 fen, got %v", out["refunded_fen"])
	}
	acc := s.coinAccount("usr_b1")
	if acc.Balance != 300 || acc.TotalRefunded != 200 {
		t.Fatalf("balance refund accounting wrong: %+v", acc)
	}
	// 超出余额的退款要被拒绝，且不动余额。
	code, _ = call(t, mux, http.MethodPost, "/api/v1/coins/refund", `{"coins":9999}`, user)
	if code != http.StatusBadRequest {
		t.Fatalf("over-refund must be rejected, got %d", code)
	}
	if acc := s.coinAccount("usr_b1"); acc.Balance != 300 {
		t.Fatalf("rejected refund must not move balance: %+v", acc)
	}
}

// 榜单：按服务者聚合、用户去重、金额转金币、收入取分账流水；
// 用户端拿不到榜单（排行榜对消费者就是攀比诱导）。
func TestCoinLeaderboardAggregatesProviders(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	internal := map[string]string{"X-Internal-Token": shared.InternalToken()}

	// 两个服务者、三个用户；prv_a 收到两笔（不同用户），prv_b 收到一笔。
	orders := []struct {
		user, provider string
		fen            int
	}{
		{"usr_1", "prv_a", 1200}, {"usr_2", "prv_a", 600}, {"usr_1", "prv_b", 3000},
	}
	for i, o := range orders {
		s.creditCoins(o.user, shared.CoinsFromFen(o.fen), "recharge", "ord_lb"+string(rune('a'+i)), "测试充值")
		_, created := call(t, mux, http.MethodPost, "/internal/orders",
			`{"user_id":"`+o.user+`","provider_id":"`+o.provider+`","amount_fen":`+itoa(o.fen)+`}`)
		id, _ := created["id"].(string)
		call(t, mux, http.MethodPost, "/internal/orders/"+id+"/pay", `{"channel":"coins"}`, internal)
		call(t, mux, http.MethodPost, "/internal/orders/"+id+"/settle",
			`{"amount_fen":`+itoa(o.fen)+`,"minutes":10}`, internal)
	}

	admin := map[string]string{"X-Gateway": "1", "X-User-ID": "adm_1", "X-User-Role": "admin"}
	code, out := call(t, mux, http.MethodGet, "/api/v1/coins/leaderboard?days=30", "", admin)
	if code != 200 {
		t.Fatalf("leaderboard failed: %d", code)
	}
	rows, _ := out["rows"].([]any)
	if len(rows) != 2 {
		t.Fatalf("expected 2 provider rows, got %d: %+v", len(rows), rows)
	}
	top, _ := rows[0].(map[string]any)
	if top["provider_id"] != "prv_b" || top["coins_consumed"].(float64) != 300 {
		t.Fatalf("排序应为消费金币降序：%+v", top)
	}
	// prv_a：2 个不同用户、2 笔、180 金币；收入按 80% 分账 = 1440 分。
	var prvA map[string]any
	for _, row := range rows {
		r, _ := row.(map[string]any)
		if r["provider_id"] == "prv_a" {
			prvA = r
		}
	}
	if prvA == nil {
		t.Fatal("prv_a missing")
	}
	if prvA["connected_users"].(float64) != 2 || prvA["sessions"].(float64) != 2 ||
		prvA["coins_consumed"].(float64) != 180 || prvA["income_fen"].(float64) != 1440 {
		t.Fatalf("prv_a 聚合不对：%+v", prvA)
	}

	// 用户端：403（榜单不对消费者开放）。
	user := map[string]string{"X-Gateway": "1", "X-User-ID": "usr_1", "X-User-Role": "user"}
	code, _ = call(t, mux, http.MethodGet, "/api/v1/coins/leaderboard", "", user)
	if code != http.StatusForbidden {
		t.Fatalf("user must not read leaderboard, got %d", code)
	}

	// 单服务者活跃度是公开口径（不含收入），用于服务者主页。
	code, act := call(t, mux, http.MethodGet, "/api/v1/coins/providers/prv_a", "", user)
	if code != 200 || act["connected_users"].(float64) != 2 || act["coins_consumed"].(float64) != 180 {
		t.Fatalf("provider activity wrong: %d %+v", code, act)
	}
	if _, hasIncome := act["income_fen"]; hasIncome {
		// 收入只给本人与管理员：公开活跃度里不能出现金额。
		t.Fatalf("provider activity must not expose income: %+v", act)
	}
}
