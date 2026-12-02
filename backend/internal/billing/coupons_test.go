package billing

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

// 券是「抽奖」与「邀请返现」的合规替代，因此必须证明三件事：
// 面额固定且发放确定、不可变现、只有一层且受上限约束。
func TestCouponWelcomeIsDeterministicAndSingle(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	user := map[string]string{"X-Gateway": "1", "X-User-ID": "usr_cp1", "X-User-Role": "user"}

	code, first := call(t, mux, http.MethodPost, "/api/v1/coupons/welcome", `{}`, user)
	if code != http.StatusCreated {
		t.Fatalf("claim failed: %d %+v", code, first)
	}
	c1, _ := first["coupon"].(map[string]any)
	if c1["amount_fen"].(float64) != float64(couponWelcomeFen) {
		t.Fatalf("面额必须固定为 %d 分，got %v", couponWelcomeFen, c1["amount_fen"])
	}
	if first["created"] != true {
		t.Fatalf("首次领取应 created=true: %+v", first)
	}
	// 重复领取幂等：同一张券，不会因为多点几次就多几张。
	_, second := call(t, mux, http.MethodPost, "/api/v1/coupons/welcome", `{}`, user)
	c2, _ := second["coupon"].(map[string]any)
	if c2["id"] != c1["id"] || second["created"] != false {
		t.Fatalf("重复领取必须幂等: %+v", second)
	}
	// 券包里只有一张可用券。
	_, home := call(t, mux, http.MethodGet, "/api/v1/coupons", "", user)
	summary, _ := home["summary"].(map[string]any)
	if summary["active"].(float64) != 1 {
		t.Fatalf("应只有 1 张可用券: %+v", summary)
	}
}

// 抵扣上限 = 订单金额的 90%：既不能出现零元单（结算/退款失去金额凭证），
// 也不能让一张券把服务变成免费。
func TestCouponDiscountCapsAtNinetyPercent(t *testing.T) {
	s := New()
	c, _ := s.grantCoupon("usr_cp2", "welcome", "welcome|usr_cp2", 500, 0)
	discount, why := s.couponUsable(c, "usr_cp2", 1000)
	if why != "" || discount != 500 {
		t.Fatalf("满额抵扣应等于面额: %d %s", discount, why)
	}
	// 订单只有 2 元时，最多抵 1.8 元，实付至少 0.2 元。
	discount, why = s.couponUsable(c, "usr_cp2", 200)
	if why != "" || discount != 180 {
		t.Fatalf("90%% 上限失效: %d %s", discount, why)
	}
	// 别人的券不能用。
	if _, why := s.couponUsable(c, "usr_other", 1000); why == "" {
		t.Fatal("券不应允许跨账号使用")
	}
}

// 券与订单原子绑定：一单只能用一次；未成单可释放；退款（服务未发生）退回可用。
func TestCouponIsBoundToOrderAndRestoredOnRefund(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	internal := map[string]string{"X-Internal-Token": shared.InternalToken()}
	user := map[string]string{"X-Gateway": "1", "X-User-ID": "usr_cp3", "X-User-Role": "user"}

	_, claimed := call(t, mux, http.MethodPost, "/api/v1/coupons/welcome", `{}`, user)
	coupon, _ := claimed["coupon"].(map[string]any)
	couponID := coupon["id"].(string)

	code, created := call(t, mux, http.MethodPost, "/internal/orders",
		`{"user_id":"usr_cp3","provider_id":"prv_1","provider_user_id":"usr_prov","amount_fen":2000,"session_id":"pending","coupon_id":"`+couponID+`"}`,
		internal)
	if code != http.StatusCreated {
		t.Fatalf("用券下单失败: %d %+v", code, created)
	}
	order := created // /internal/orders 直接返回订单对象本身
	if order["discount_fen"].(float64) != 500 {
		t.Fatalf("订单应记抵扣 500 分: %+v", order)
	}
	if order["amount_fen"].(float64) != 1500 {
		t.Fatalf("订单金额应为净额 1500 分: %+v", order)
	}
	orderID := order["id"].(string)

	// 同一张券再下一单必须被拒（不能双花）。
	code, _ = call(t, mux, http.MethodPost, "/internal/orders",
		`{"user_id":"usr_cp3","provider_id":"prv_1","amount_fen":2000,"session_id":"pending","coupon_id":"`+couponID+`"}`,
		internal)
	if code != http.StatusBadRequest {
		t.Fatalf("重复用券应 400，got %d", code)
	}

	// 服务未发生 → 退款 → 券回到可用状态。
	code, _ = call(t, mux, http.MethodPost, "/internal/orders/"+orderID+"/refund",
		`{"reason":"主播拒麦"}`, internal)
	if code != 200 {
		t.Fatalf("退款失败: %d", code)
	}
	got, _ := s.coupons.Get(couponID)
	if got.Status != "active" || got.UsedOrderID != "" {
		t.Fatalf("退款后券应退回可用: %+v", got)
	}
}

// 邀请是单层且有月度上限：只奖励一层，奖励形式是券（不是现金/金币）。
func TestReferralRewardsSingleLevelCoupons(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	internal := map[string]string{"X-Internal-Token": shared.InternalToken()}
	referrer := "usr_ref_a"
	invitees := []string{"usr_ref_b1", "usr_ref_b2", "usr_ref_b3"}

	for _, invitee := range invitees {
		hdr := map[string]string{"X-Gateway": "1", "X-User-ID": invitee, "X-User-Role": "user"}
		code, _ := call(t, mux, http.MethodPost, "/api/v1/coupons/referral/bind",
			`{"code":"`+referrer+`"}`, hdr)
		if code != http.StatusCreated {
			t.Fatalf("绑定邀请关系失败: %d", code)
		}
	}

	// 第一个被邀请人完成首次服务 → 双方各得一张券。
	_, created := call(t, mux, http.MethodPost, "/internal/orders",
		`{"user_id":"usr_ref_b1","provider_id":"prv_2","provider_user_id":"usr_prov2","amount_fen":4000,"session_id":"s1"}`, internal)
	order := created // /internal/orders 直接返回订单对象本身
	orderID := order["id"].(string)
	if code, _ := call(t, mux, http.MethodPost, "/internal/orders/"+orderID+"/pay", `{}`, internal); code != 200 {
		t.Fatalf("支付失败")
	}
	if code, _ := call(t, mux, http.MethodPost, "/internal/orders/"+orderID+"/settle", `{"amount_fen":4000,"minutes":40}`, internal); code != 200 {
		t.Fatalf("结算失败")
	}
	if n := len(s.coupons.Find(func(c shared.Coupon) bool { return c.UserID == referrer })); n != 1 {
		t.Fatalf("邀请人应得 1 张券，got %d", n)
	}
	if n := len(s.coupons.Find(func(c shared.Coupon) bool { return c.UserID == "usr_ref_b1" })); n != 1 {
		t.Fatalf("被邀请人应得 1 张券，got %d", n)
	}

	// 第二、三个被邀请人：邀请人累计达到月度上限后不再发券。
	for _, id := range []string{"usr_ref_b2", "usr_ref_b3"} {
		_, created := call(t, mux, http.MethodPost, "/internal/orders",
			`{"user_id":"`+id+`","provider_id":"prv_2","provider_user_id":"usr_prov2","amount_fen":4000,"session_id":"s_`+id+`"}`, internal)
		o := created // /internal/orders 直接返回订单对象本身
		oid := o["id"].(string)
		call(t, mux, http.MethodPost, "/internal/orders/"+oid+"/pay", `{}`, internal)
		call(t, mux, http.MethodPost, "/internal/orders/"+oid+"/settle", `{"amount_fen":4000,"minutes":40}`, internal)
	}
	if n := len(s.coupons.Find(func(c shared.Coupon) bool { return c.UserID == referrer })); n != couponReferralMonthlyCap {
		t.Fatalf("邀请人月度上限应为 %d，got %d", couponReferralMonthlyCap, n)
	}
	// 二层关系不存在：被邀请人自己邀请人拿到的是同一套规则，但**邀请人的邀请人**不受益。
	if _, ok := s.referrals.Get("usr_ref_b1"); !ok {
		t.Fatal("被邀请人自己的绑定关系应独立存在（单层，不向上传递奖励）")
	}
}

// 「主播提现」是红线：接口必须不存在。结算单只读 + 开票，没有可提现余额。
func TestNoProviderWithdrawAndSettlementStatement(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	internal := map[string]string{"X-Internal-Token": shared.InternalToken()}
	provider := map[string]string{"X-Gateway": "1", "X-User-ID": "usr_prov9", "X-User-Role": "provider"}

	// 探测提现接口：路由不存在 → 404（这是「无提现」的结构性证据）。
	// 注意 404 是 mux 的纯文本响应，不能用 call 解信封，这里直接发请求。
	rawReq := httptest.NewRequest(http.MethodPost, "/api/v1/provider/withdraw", strings.NewReader(`{"amount_fen":100}`))
	rawReq.Header.Set("X-Gateway", "1")
	rawReq.Header.Set("X-User-ID", "usr_prov9")
	rawReq.Header.Set("X-User-Role", "provider")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, rawReq)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("不应存在提现接口，got %d", rec.Code)
	}

	_, created := call(t, mux, http.MethodPost, "/internal/orders",
		`{"user_id":"usr_cp9","provider_id":"prv_9","provider_user_id":"usr_prov9","amount_fen":10000,"session_id":"s9"}`, internal)
	order := created // /internal/orders 直接返回订单对象本身
	orderID := order["id"].(string)
	call(t, mux, http.MethodPost, "/internal/orders/"+orderID+"/pay", `{}`, internal)
	if code, _ := call(t, mux, http.MethodPost, "/internal/orders/"+orderID+"/settle", `{"amount_fen":10000,"minutes":100}`, internal); code != 200 {
		t.Fatalf("结算失败: %d", code)
	}

	code, list := call(t, mux, http.MethodGet, "/api/v1/provider/settlements", "", provider)
	if code != 200 {
		t.Fatalf("结算单读取失败: %d", code)
	}
	if list["no_withdraw"] != true {
		t.Fatalf("结算单必须声明 no_withdraw=true: %+v", list)
	}
	items, _ := list["items"].([]any)
	if len(items) == 0 {
		t.Fatal("结算单应有 1 个周期")
	}
	period := items[0].(map[string]any)
	// 10000 分：平台服务费 2000，服务者 8000。
	if period["payout_fen"].(float64) != 8000 || period["platform_fee_fen"].(float64) != 2000 {
		t.Fatalf("结算金额错误: %+v", period)
	}

	// 明细逐笔能对上订单号。
	p := period["period"].(string)
	_, detail := call(t, mux, http.MethodGet, "/api/v1/provider/settlements/"+p, "", provider)
	lines, _ := detail["lines"].([]any)
	if len(lines) != 1 || lines[0].(map[string]any)["order_id"] != orderID {
		t.Fatalf("结算明细应对应订单 %s: %+v", orderID, lines)
	}

	// 开票申请：金额由服务端按结算单确定，不接受前端传值。
	code, inv := call(t, mux, http.MethodPost, "/api/v1/provider/settlements/"+p+"/invoice",
		`{"title":"某某工作室","tax_no":"91110000XXXX"}`, provider)
	if code != http.StatusCreated {
		t.Fatalf("开票申请失败: %d %+v", code, inv)
	}
	invObj, _ := inv["invoice"].(map[string]any)
	if invObj["amount_fen"].(float64) != 8000 {
		t.Fatalf("开票金额应等于应结金额: %+v", invObj)
	}
	// 重复申请幂等。
	code, again := call(t, mux, http.MethodPost, "/api/v1/provider/settlements/"+p+"/invoice",
		`{"title":"某某工作室","tax_no":"91110000XXXX"}`, provider)
	if code != 200 || again["created"] != false {
		t.Fatalf("重复开票应幂等: %d %+v", code, again)
	}
	// 空抬头必须拒绝（对公开票信息不全等于无法结算）。
	if code, _ := call(t, mux, http.MethodPost, "/api/v1/provider/settlements/"+p+"/invoice",
		`{"title":"","tax_no":""}`, provider); code != http.StatusBadRequest {
		t.Fatalf("空开票信息应 400，got %d", code)
	}
}

// 管理端口径：券发放与核销要能算清成本。
func TestCouponOverviewCountsIssueAndRedeem(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	internal := map[string]string{"X-Internal-Token": shared.InternalToken()}
	user := map[string]string{"X-Gateway": "1", "X-User-ID": "usr_cp5", "X-User-Role": "user"}

	_, claimed := call(t, mux, http.MethodPost, "/api/v1/coupons/welcome", `{}`, user)
	couponID := claimed["coupon"].(map[string]any)["id"].(string)
	call(t, mux, http.MethodPost, "/internal/orders",
		`{"user_id":"usr_cp5","provider_id":"prv_5","amount_fen":2000,"session_id":"p","coupon_id":"`+couponID+`"}`,
		internal)

	_, ov := call(t, mux, http.MethodGet, "/internal/coupons/overview", "", internal)
	if ov["issued"].(float64) != 1 || ov["used"].(float64) != 1 {
		t.Fatalf("券口径错误: %+v", ov)
	}
	if ov["used_amount_fen"].(float64) != float64(couponWelcomeFen) {
		t.Fatalf("核销面额应等于券面额: %+v", ov)
	}
	if ov["redeem_rate_percent"].(float64) != 100 {
		t.Fatalf("核销率应为 100%%: %+v", ov)
	}
	// 过期券不计入可用面额：手动造一张过期券验证惰性过期。
	c, _ := s.grantCoupon("usr_cp5", "care", "care|manual|1", 300, 0)
	_, _, _ = s.coupons.Mutate(c.ID, func(v *shared.Coupon) error {
		v.ExpiresAt = time.Now().Add(-time.Hour).Format(time.RFC3339)
		return nil
	})
	_, ov = call(t, mux, http.MethodGet, "/internal/coupons/overview", "", internal)
	if ov["expired"].(float64) != 1 {
		t.Fatalf("过期券应计入 expired: %+v", ov)
	}
	if ov["active_amount_fen"].(float64) != 0 {
		t.Fatalf("过期券不应计入可用面额: %+v", ov)
	}
}
