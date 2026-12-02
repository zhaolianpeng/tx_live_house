package billing

import (
	"net/http"
	"testing"

	"liveplatform/internal/shared"
)

// 对账工具的第一要求不是「能返回 ok」，而是**能抓到人造的错误**。
// 因此这组用例先跑一遍真实链路（下单 → 用券 → 支付 → 结算 → 退款 → 充值），
// 确认干净账返回 ok；然后逐一破坏四处不变量，确认每一处都被定位到单号。
func TestReconcileDetectsTamperedLedgerAndAccounts(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	internal := map[string]string{"X-Internal-Token": shared.InternalToken()}
	user := map[string]string{"X-Gateway": "1", "X-User-ID": "usr_rec", "X-User-Role": "user"}

	// 干净链路：一张券 + 一笔结算 + 一笔充值。
	_, claimed := call(t, mux, http.MethodPost, "/api/v1/coupons/welcome", `{}`, user)
	couponID := claimed["coupon"].(map[string]any)["id"].(string)
	_, order := call(t, mux, http.MethodPost, "/internal/orders",
		`{"user_id":"usr_rec","provider_id":"prv_rec","provider_user_id":"usr_prec","amount_fen":4000,"session_id":"s","coupon_id":"`+couponID+`"}`,
		internal)
	orderID := order["id"].(string)
	call(t, mux, http.MethodPost, "/internal/orders/"+orderID+"/pay", `{}`, internal)
	call(t, mux, http.MethodPost, "/internal/orders/"+orderID+"/settle",
		`{"amount_fen":3000,"minutes":30}`, internal)

	_, rc := call(t, mux, http.MethodPost, "/api/v1/coins/recharge", `{"package_id":"pkg_30"}`, user)
	rechargeOrder := rc["order"].(map[string]any)["id"].(string)
	call(t, mux, http.MethodPost, "/api/v1/orders/"+rechargeOrder+"/pay", `{}`, user)

	code, clean := call(t, mux, http.MethodGet, "/internal/reconcile", "", internal)
	if code != 200 {
		t.Fatalf("reconcile 读取失败: %d", code)
	}
	if clean["ok"] != true {
		t.Fatalf("干净账必须 ok: %v", clean["issues"])
	}
	checked, _ := clean["checked"].(map[string]any)
	if checked["orders"].(float64) < 2 {
		t.Fatalf("对账覆盖面不对: %+v", checked)
	}

	// ① 改一条分账流水金额 → 订单分账不等于结算额。
	var feeID string
	for _, e := range s.ledger.List() {
		if e.OrderID == orderID && e.Direction == "platform_fee" {
			feeID = e.ID
		}
	}
	if feeID == "" {
		t.Fatal("找不到平台服务费流水")
	}
	_, _, _ = s.ledger.Mutate(feeID, func(v *shared.LedgerEntry) error {
		v.AmountFen += 100
		return nil
	})
	_, dirty := call(t, mux, http.MethodGet, "/internal/reconcile", "", internal)
	if dirty["ok"] != false || !hasCode(dirty, "settled_order_split_mismatch") {
		t.Fatalf("分账被改动却未检出: %+v", dirty["issues"])
	}
	if !issueRefers(dirty, "settled_order_split_mismatch", orderID) {
		t.Fatalf("差异必须定位到订单号: %+v", dirty["issues"])
	}
	_, _, _ = s.ledger.Mutate(feeID, func(v *shared.LedgerEntry) error {
		v.AmountFen -= 100
		return nil
	})

	// ② 改金币账户余额 → 与流水累加不一致（这是最容易被「修数据」掩盖的错）。
	acc, _ := s.accounts.Get("usr_rec")
	_, _, _ = s.accounts.Mutate("usr_rec", func(v *shared.CoinAccount) error {
		v.Balance += 50
		return nil
	})
	_, dirty = call(t, mux, http.MethodGet, "/internal/reconcile", "", internal)
	if !hasCode(dirty, "coin_balance_mismatch") {
		t.Fatalf("账户余额被改动却未检出: %+v", dirty["issues"])
	}
	_, _, _ = s.accounts.Mutate("usr_rec", func(v *shared.CoinAccount) error {
		v.Balance = acc.Balance
		return nil
	})

	// ③ 把已核销的券改回 active（模拟「券被重复放出」）。
	_, _, _ = s.coupons.Mutate(couponID, func(v *shared.Coupon) error {
		v.Status = "active"
		return nil
	})
	_, dirty = call(t, mux, http.MethodGet, "/internal/reconcile", "", internal)
	if !hasCode(dirty, "coupon_active_has_order") || !hasCode(dirty, "order_coupon_not_consumed") {
		t.Fatalf("券状态被改动却未检出: %+v", dirty["issues"])
	}
	_, _, _ = s.coupons.Mutate(couponID, func(v *shared.Coupon) error {
		v.Status = "used"
		return nil
	})

	// ④ 删掉充值入账流水 → 已支付充值单没有金币入账。
	for _, e := range s.coinLedger.List() {
		if e.Ref == rechargeOrder {
			s.coinLedger.Delete(e.ID)
		}
	}
	_, dirty = call(t, mux, http.MethodGet, "/internal/reconcile", "", internal)
	if !hasCode(dirty, "recharge_credit_missing") {
		t.Fatalf("充值入账缺失却未检出: %+v", dirty["issues"])
	}
	// 汇总要能按 code 聚合，便于告警分级（不是只给人看的一坨文本）。
	byCode, _ := dirty["by_code"].(map[string]any)
	if byCode["recharge_credit_missing"].(float64) != 1 {
		t.Fatalf("by_code 聚合错误: %+v", byCode)
	}
}

// 对账端点必须只对内网开放：它是全量账本视图，公网可达等于把资金结构暴露出去。
func TestReconcileRejectsNonInternalCaller(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	code, _ := call(t, mux, http.MethodGet, "/internal/reconcile", "",
		map[string]string{"X-Gateway": "1", "X-User-ID": "usr_x", "X-User-Role": "admin"})
	if code != http.StatusForbidden {
		t.Fatalf("非内网调用应 403，got %d", code)
	}
}

func hasCode(out map[string]any, code string) bool {
	byCode, _ := out["by_code"].(map[string]any)
	_, ok := byCode[code]
	return ok
}

func issueRefers(out map[string]any, code, ref string) bool {
	items, _ := out["issues"].([]any)
	for _, raw := range items {
		it, _ := raw.(map[string]any)
		if it["code"] == code && it["ref"] == ref {
			return true
		}
	}
	return false
}

// 全额退款是最常见的终态（拒麦 / 撤回 / 超时 / 强制关播都走它），
// 但它和「部分消耗结算后退差额」的账形不一样：后者 AmountFen 被改写成实耗，
// 前者保持原额。把两者混用一个等式会造出假告警——本用例就是为那次误报立的。
func TestReconcileAcceptsFullRefundOrder(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	internal := map[string]string{"X-Internal-Token": shared.InternalToken()}

	_, order := call(t, mux, http.MethodPost, "/internal/orders",
		`{"user_id":"usr_fr","provider_id":"prv_fr","provider_user_id":"usr_pfr","amount_fen":5000,"session_id":"s"}`, internal)
	orderID := order["id"].(string)
	call(t, mux, http.MethodPost, "/internal/orders/"+orderID+"/pay", `{}`, internal)
	call(t, mux, http.MethodPost, "/internal/orders/"+orderID+"/refund", `{"reason":"主播拒麦"}`, internal)

	_, rec := call(t, mux, http.MethodGet, "/internal/reconcile", "", internal)
	if rec["ok"] != true {
		t.Fatalf("全额退款的账必须自洽，否则对账只会制造假告警: %+v", rec["issues"])
	}
}

// 用券下单后被全额退款：券退回可用、订单保留 coupon_id。
// 这不是不一致，而是「服务未发生」的正确结果——对账必须认这个状态，
// 否则每次拒麦都会在资金看板上留一条假差异。
func TestReconcileAcceptsCouponReturnedAfterRefund(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	internal := map[string]string{"X-Internal-Token": shared.InternalToken()}
	user := map[string]string{"X-Gateway": "1", "X-User-ID": "usr_rc2", "X-User-Role": "user"}

	_, claimed := call(t, mux, http.MethodPost, "/api/v1/coupons/welcome", `{}`, user)
	couponID := claimed["coupon"].(map[string]any)["id"].(string)
	_, order := call(t, mux, http.MethodPost, "/internal/orders",
		`{"user_id":"usr_rc2","provider_id":"prv_rc2","amount_fen":3000,"session_id":"s","coupon_id":"`+couponID+`"}`,
		internal)
	orderID := order["id"].(string)
	call(t, mux, http.MethodPost, "/internal/orders/"+orderID+"/pay", `{}`, internal)
	call(t, mux, http.MethodPost, "/internal/orders/"+orderID+"/refund", `{"reason":"主播拒麦"}`, internal)

	_, rec := call(t, mux, http.MethodGet, "/internal/reconcile", "", internal)
	if rec["ok"] != true {
		t.Fatalf("拒麦退券不是差异，对账不应报警: %+v", rec["issues"])
	}
	// 反向保护：如果退款后券没退回（仍挂在这张单上），必须报出来。
	_, _, _ = s.coupons.Mutate(couponID, func(v *shared.Coupon) error {
		v.Status, v.UsedOrderID = "used", orderID
		return nil
	})
	_, dirty := call(t, mux, http.MethodGet, "/internal/reconcile", "", internal)
	if !hasCode(dirty, "refunded_order_coupon_still_used") {
		t.Fatalf("退款后券未退回却未检出: %+v", dirty["issues"])
	}
}
