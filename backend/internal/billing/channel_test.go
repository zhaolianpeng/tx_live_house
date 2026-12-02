package billing

import (
	"net/http"
	"testing"

	"liveplatform/internal/shared"
)

// v3.26 渠道对账（T+1）。
//
// v3.25 的四组不变量证明「本地账自洽」，但自洽不等于真实：本地把一笔没收到的
// 钱记成已收款，四组不变量依然全绿。这组用例要证明渠道核销**真的能抓到这类错**，
// 而不只是能返回一个 ok。

func internalHdr() map[string]string {
	return map[string]string{"X-Internal-Token": shared.InternalToken()}
}

// paidOrder 造一笔经真实回调确认、带 trade_no 与渠道名的已支付订单。
func paidOrder(t *testing.T, s *Service, mux *http.ServeMux, amount int, trade string) string {
	t.Helper()
	return paidOrderOn(t, s, mux, amount, trade, "2026-11-16T10:00:00+08:00")
}

func paidOrderOn(t *testing.T, s *Service, mux *http.ServeMux, amount int, trade, paidAt string) string {
	t.Helper()
	id := newOrder(t, s, amount)
	code, res := postCallback(t, mux, payBody{
		OrderID: id, TradeNo: trade, AmountFen: amount, Status: "paid",
		Channel: "wechat_pay", PaidAt: paidAt,
	}, nowTS(), "nonce-"+trade, "")
	if code != http.StatusOK {
		t.Fatalf("收款回调失败 %d: %v", code, res)
	}
	return id
}

func batchOf(t *testing.T, out map[string]any) map[string]any {
	t.Helper()
	b, ok := out["batch"].(map[string]any)
	if !ok {
		t.Fatalf("响应缺少 batch: %+v", out)
	}
	return b
}

func numOf(t *testing.T, m map[string]any, key string) int {
	t.Helper()
	v, ok := m[key].(float64)
	if !ok {
		t.Fatalf("字段 %s 不是数字: %+v", key, m)
	}
	return int(v)
}

// 对账单与本地完全一致：全部 matched，长短款为 0。
func TestChannelReconcileMatchesCleanStatement(t *testing.T) {
	s, mux := newBillingForPay(t)
	paidOrder(t, s, mux, 3000, "trade_ok_a")
	paidOrder(t, s, mux, 5000, "trade_ok_b")

	body := `{"channel":"wechat_pay","date":"2026-11-16","entries":[
		{"trade_no":"trade_ok_a","amount_fen":3000,"status":"success"},
		{"trade_no":"trade_ok_b","amount_fen":5000,"status":"success"}]}`
	code, out := call(t, mux, http.MethodPost, "/internal/reconcile/channel", body, internalHdr())
	if code != http.StatusCreated {
		t.Fatalf("导入应成功，实际 %d: %+v", code, out)
	}
	b := batchOf(t, out)
	if out["created"] != true {
		t.Fatalf("首次导入必须 created=true: %+v", out)
	}
	if numOf(t, b, "matched") != 2 || numOf(t, b, "missing_in_channel") != 0 ||
		numOf(t, b, "missing_local") != 0 || numOf(t, b, "amount_mismatch") != 0 ||
		numOf(t, b, "status_mismatch") != 0 {
		t.Fatalf("干净对账单结论错误: %+v", b)
	}
	if numOf(t, b, "diff_fen") != 0 {
		t.Fatalf("一致时长短款必须为 0: %+v", b)
	}
}

// 五类结果必须各自可判：这是对账工具的全部价值所在。
func TestChannelReconcileFlagsAllFourDifferences(t *testing.T) {
	s, mux := newBillingForPay(t)
	paidOrder(t, s, mux, 3000, "trade_a")        // 一致
	paidOrder(t, s, mux, 5000, "trade_short")    // 长短款
	paidOrder(t, s, mux, 7000, "trade_refunded") // 渠道说失败
	paidOrder(t, s, mux, 9000, "trade_ghost")    // 本地记了收款，渠道没有

	body := `{"channel":"wechat_pay","date":"2026-11-16","entries":[
		{"trade_no":"trade_a","amount_fen":3000,"status":"success"},
		{"trade_no":"trade_short","amount_fen":4000,"status":"success"},
		{"trade_no":"trade_refunded","amount_fen":7000,"status":"refund"},
		{"trade_no":"trade_only_in_channel","amount_fen":2000,"status":"success"}]}`
	code, out := call(t, mux, http.MethodPost, "/internal/reconcile/channel", body, internalHdr())
	if code != http.StatusCreated {
		t.Fatalf("导入失败 %d: %+v", code, out)
	}
	b := batchOf(t, out)
	if numOf(t, b, "matched") != 1 {
		t.Fatalf("matched 应为 1: %+v", b)
	}
	if numOf(t, b, "amount_mismatch") != 1 {
		t.Fatalf("长短款未检出: %+v", b)
	}
	if numOf(t, b, "status_mismatch") != 1 {
		t.Fatalf("状态差异未检出: %+v", b)
	}
	// 反向漏单：本地有收款、渠道对账单没有 → 这一段最容易漏写。
	if numOf(t, b, "missing_in_channel") != 1 {
		t.Fatalf("本地有收款但渠道无记录未检出: %+v", b)
	}
	// 正向漏单：渠道收了钱、本地没单 → 用户付了钱却没服务。
	if numOf(t, b, "missing_local") != 1 {
		t.Fatalf("渠道有收款但本地无单未检出: %+v", b)
	}

	// 差异明细必须能定位到单号/交易号，否则人工核账还是要翻库。
	issues, _ := b["issues"].([]any)
	if len(issues) != 4 {
		t.Fatalf("差异明细条数应为 4，实际 %d: %+v", len(issues), issues)
	}
	wantCode := map[string]bool{}
	for _, raw := range issues {
		it, _ := raw.(map[string]any)
		wantCode[it["code"].(string)] = true
		if it["trade_no"] == "" || it["trade_no"] == nil {
			t.Fatalf("差异明细缺少交易号: %+v", it)
		}
	}
	for _, c := range []string{"amount_mismatch", "status_mismatch", "missing_in_channel", "missing_local"} {
		if !wantCode[c] {
			t.Fatalf("缺少差异类型 %s: %+v", c, issues)
		}
	}
}

// 反向漏单只能查「收款日期 = 批次日期」的订单。
// 用全量订单去查会让每天的对账单都报出前几个月所有订单 —— 一片红的看板
// 第一次之后就不会有人再看，于是真差异也被淹掉。
func TestChannelReconcileIgnoresOtherDaysOrders(t *testing.T) {
	s, mux := newBillingForPay(t)
	paidOrderOn(t, s, mux, 3000, "trade_today", "2026-11-16T09:00:00+08:00")
	paidOrderOn(t, s, mux, 8000, "trade_yesterday", "2026-11-15T23:50:00+08:00")

	body := `{"channel":"wechat_pay","date":"2026-11-16","entries":[
		{"trade_no":"trade_today","amount_fen":3000,"status":"success"}]}`
	_, out := call(t, mux, http.MethodPost, "/internal/reconcile/channel", body, internalHdr())
	b := batchOf(t, out)
	if numOf(t, b, "matched") != 1 {
		t.Fatalf("当日订单应 matched: %+v", b)
	}
	if numOf(t, b, "missing_in_channel") != 0 {
		t.Fatalf("跨日订单被误判为本日缺失（假告警）: %+v", b["issues"])
	}
	// 昨天的批次里，昨天那笔才是「本地有、渠道没有」。
	body2 := `{"channel":"wechat_pay","date":"2026-11-15","entries":[
		{"trade_no":"trade_unrelated","amount_fen":100,"status":"success"}]}`
	_, out2 := call(t, mux, http.MethodPost, "/internal/reconcile/channel", body2, internalHdr())
	b2 := batchOf(t, out2)
	if numOf(t, b2, "missing_in_channel") != 1 {
		t.Fatalf("昨日的本地收款应在昨日批次里被标记: %+v", b2)
	}
	found := false
	for _, raw := range b2["issues"].([]any) {
		it := raw.(map[string]any)
		if it["code"] == "missing_in_channel" && it["trade_no"] == "trade_yesterday" {
			found = true
		}
	}
	if !found {
		t.Fatalf("差异必须定位到 trade_yesterday: %+v", b2["issues"])
	}
}

// 同一份文件重复导入（运营手抖、脚本重试）只应产生一批结论。
func TestChannelReconcileIsIdempotentByContent(t *testing.T) {
	s, mux := newBillingForPay(t)
	paidOrder(t, s, mux, 3000, "trade_idem")
	body := `{"channel":"wechat_pay","date":"2026-11-16","entries":[
		{"trade_no":"trade_idem","amount_fen":3000,"status":"success"}]}`

	_, first := call(t, mux, http.MethodPost, "/internal/reconcile/channel", body, internalHdr())
	firstID := batchOf(t, first)["id"].(string)
	code, second := call(t, mux, http.MethodPost, "/internal/reconcile/channel", body, internalHdr())
	if code != http.StatusOK {
		t.Fatalf("重复导入应返回既有结论（200），实际 %d", code)
	}
	if second["created"] != false {
		t.Fatalf("重复导入不应新建批次: %+v", second)
	}
	if batchOf(t, second)["id"].(string) != firstID {
		t.Fatalf("重复导入应命中同一批次: %s vs %s", batchOf(t, second)["id"], firstID)
	}
	if s.channelBatches.Count() != 1 {
		t.Fatalf("批次表应只有 1 条，实际 %d", s.channelBatches.Count())
	}

	// 明细体量可能很大，列表接口只回摘要。
	code, list := call(t, mux, http.MethodGet, "/internal/reconcile/channel", "", internalHdr())
	if code != http.StatusOK || numOf(t, list, "total") != 1 {
		t.Fatalf("批次列表异常 %d: %+v", code, list)
	}
	item := list["items"].([]any)[0].(map[string]any)
	if _, has := item["issues"]; has {
		t.Fatalf("列表不应带差异明细（应单独取）: %+v", item)
	}
	code, detail := call(t, mux, http.MethodGet, "/internal/reconcile/channel/"+firstID, "", internalHdr())
	if code != http.StatusOK {
		t.Fatalf("明细读取失败 %d", code)
	}
	if numOf(t, batchOf(t, detail), "matched") != 1 {
		t.Fatalf("明细结论与导入不一致: %+v", detail)
	}
}

// 脏对账单必须被拒绝：文件本身不干净时得出的结论没有意义，
// 宁可 400 也不要给一个「看起来正常」的绿灯。
func TestChannelReconcileRejectsDirtyStatement(t *testing.T) {
	_, mux := newBillingForPay(t)
	cases := map[string]string{
		"缺渠道标识":  `{"date":"2026-11-16","entries":[{"trade_no":"t","amount_fen":100,"status":"success"}]}`,
		"日期格式非法": `{"channel":"wechat_pay","date":"2026/11/16","entries":[{"trade_no":"t","amount_fen":100,"status":"success"}]}`,
		"空对账单":   `{"channel":"wechat_pay","date":"2026-11-16","entries":[]}`,
		"缺交易号":   `{"channel":"wechat_pay","date":"2026-11-16","entries":[{"amount_fen":100,"status":"success"}]}`,
		"文件内重复交易号": `{"channel":"wechat_pay","date":"2026-11-16","entries":[
			{"trade_no":"dup","amount_fen":100,"status":"success"},
			{"trade_no":"dup","amount_fen":100,"status":"success"}]}`,
		"负金额": `{"channel":"wechat_pay","date":"2026-11-16","entries":[{"trade_no":"neg","amount_fen":-1,"status":"success"}]}`,
	}
	for name, body := range cases {
		code, out := call(t, mux, http.MethodPost, "/internal/reconcile/channel", body, internalHdr())
		if code != http.StatusBadRequest {
			t.Fatalf("%s 应 400，实际 %d: %+v", name, code, out)
		}
	}
}

// 渠道对账是全量交易视图，公网可达等于把渠道流水暴露出去。
func TestChannelReconcileRejectsNonInternalCaller(t *testing.T) {
	_, mux := newBillingForPay(t)
	admin := map[string]string{"X-Gateway": "1", "X-User-ID": "usr_x", "X-User-Role": "admin"}
	for _, c := range []struct{ method, path, body string }{
		{http.MethodPost, "/internal/reconcile/channel", `{"channel":"c","date":"2026-11-16","entries":[{"trade_no":"t","amount_fen":1}]}`},
		{http.MethodGet, "/internal/reconcile/channel", ""},
		{http.MethodGet, "/internal/reconcile/channel/rc_x", ""},
	} {
		code, _ := call(t, mux, c.method, c.path, c.body, admin)
		if code != http.StatusForbidden {
			t.Fatalf("%s %s 非内网应 403，实际 %d", c.method, c.path, code)
		}
	}
}

// 按日分片：余额是全时点视图，按日切片无法与流水累加比较。
// 窗口模式必须**主动跳过**账户聚合，否则每天的对账都会报一堆假差异。
func TestReconcileWindowSkipsBalanceAggregation(t *testing.T) {
	s, mux := newBillingForPay(t)
	day := todayDate()

	// 人为造一个「账户余额与流水不一致」的坏账，全量对账必须报出来。
	s.accounts.Put(shared.CoinAccount{UserID: "usr_win", Balance: 50})

	_, full := call(t, mux, http.MethodGet, "/internal/reconcile", "", internalHdr())
	if full["ok"] != false || !hasCode(full, "coin_balance_mismatch") {
		t.Fatalf("全量对账必须检出余额差异: %+v", full["issues"])
	}

	code, windowed := call(t, mux, http.MethodGet,
		"/internal/reconcile?since="+day+"&until="+day, "", internalHdr())
	if code != http.StatusOK {
		t.Fatalf("窗口对账失败 %d", code)
	}
	w, _ := windowed["window"].(map[string]any)
	if w == nil || w["windowed"] != true || w["since"] != day {
		t.Fatalf("窗口信息未回显: %+v", windowed["window"])
	}
	if windowed["ok"] != true {
		t.Fatalf("窗口模式不应报账户聚合差异（假告警）: %+v", windowed["issues"])
	}

	// 反向：这次查询没有窗口时仍然是全量口径，不能被上一次的窗口污染。
	_, again := call(t, mux, http.MethodGet, "/internal/reconcile", "", internalHdr())
	if again["ok"] != false {
		t.Fatalf("全量口径被窗口查询污染: %+v", again)
	}
}
