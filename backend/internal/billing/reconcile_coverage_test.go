package billing

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

// v3.27 对账覆盖闭环。v3.25/v3.26 各留下一条诚实边界：
//   ① session 侧资金任务队列（money_jobs）的死信没并入——dead 意味着
//      结算/退款**永久失败**，流水在投递失败那一刻根本没写，只看账本发现不了；
//   ② 「没导入渠道对账单」本身不产生任何告警——对账流程悄悄停了，
//      四组不变量依然每天全绿。
// 这组用例证明两条边界都被关上，且 session 不可达时**降级而不伪装**。

// stubSessionMoneyJobs 造一个扮演 session-svc 的桩（只实现 money-jobs 端点）。
func stubSessionMoneyJobs(t *testing.T, jobs []shared.MoneyJob) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/money-jobs" {
			http.NotFound(w, r)
			return
		}
		pending, done, dead := 0, 0, 0
		for _, j := range jobs {
			switch j.State {
			case "pending":
				pending++
			case "done":
				done++
			case "dead":
				dead++
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 0, "message": "ok",
			"data": map[string]any{
				"items": jobs, "total": len(jobs),
				"pending": pending, "done": done, "dead": dead,
			},
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func stubEnv(t *testing.T, url string) {
	t.Helper()
	t.Setenv("SERVICE_SESSION_URL", url)
}

// dead 任务必须翻 ok：退款永久失败 = 用户的钱没退回去，这不是「稍后重试」。
func TestReconcileFlagsDeadMoneyJob(t *testing.T) {
	stubEnv(t, stubSessionMoneyJobs(t, []shared.MoneyJob{{
		ID: "mj_refund_dead", Kind: "refund", OrderID: "ord_dead1",
		State: "dead", Attempts: 3, LastError: "billing 5xx: connection refused",
		CreatedAt: shared.Now(), NextAt: shared.Now(),
	}}).URL)

	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	_, rec := call(t, mux, http.MethodGet, "/internal/reconcile", "", internalHdr())
	if rec["ok"] != false {
		t.Fatalf("存在死信任务时 ok 必须为 false: %+v", rec["by_code"])
	}
	if !hasCode(rec, "money_job_dead") {
		t.Fatalf("死信未检出: %+v", rec["issues"])
	}
	// 差异要能定位到任务与订单，并带上失败原因——否则人工核账还是要翻服务日志。
	found := false
	for _, raw := range rec["issues"].([]any) {
		it := raw.(map[string]any)
		if it["code"] == "money_job_dead" &&
			it["ref"] == "mj_refund_dead" &&
			strings.Contains(it["detail"].(string), "ord_dead1") &&
			strings.Contains(it["detail"].(string), "connection refused") {
			found = true
		}
	}
	if !found {
		t.Fatalf("死信差异必须带任务号 / 订单号 / 失败原因: %+v", rec["issues"])
	}
}

// session 不可达时必须如实说「没查到」，而不是伪造一个 ok——
// 覆盖面降级本身要可见，否则「检查过」和「没查成」在报告里长得一样。
func TestReconcileDegradesWhenSessionUnreachable(t *testing.T) {
	// 一个确定没人监听的端口：连接被拒，模拟 session-svc 宕机。
	stubEnv(t, "http://127.0.0.1:1")

	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	_, rec := call(t, mux, http.MethodGet, "/internal/reconcile", "", internalHdr())
	if rec["ok"] != true {
		t.Fatalf("session 不可达不应伪造账本差异: %+v", rec["issues"])
	}
	cover, _ := rec["coverage"].(map[string]any)
	if cover == nil || cover["session_money_jobs"] != "unreachable" {
		t.Fatalf("覆盖面必须如实标注 unreachable: %+v", rec["coverage"])
	}
}

// 本地有收款、对应日期却从未核销过渠道对账单 → advisory（不翻 ok，但必须被看见）；
// 补导该日期的批次后 advisory 消失。滞留的 pending 任务同属 advisory。
func TestReconcileAdvisesStatementGapAndJobBacklog(t *testing.T) {
	// postCallback 的测试签名固定用 pay-test-secret（与被测实现解耦）。
	t.Setenv("PAY_SECRET", "pay-test-secret")
	yesterday := time.Now().AddDate(0, 0, -1).Format("2006-01-02")
	staleCreated := time.Now().Add(-20 * time.Minute).Format(time.RFC3339)
	stubEnv(t, stubSessionMoneyJobs(t, []shared.MoneyJob{{
		ID: "mj_settle_stale", Kind: "settle", OrderID: "ord_stale1", AmountFen: 3000,
		State: "pending", Attempts: 1, CreatedAt: staleCreated, NextAt: shared.Now(),
	}}).URL)

	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	internal := internalHdr()

	// 昨天收款的一笔真实订单：它的 T+1 文件今天该到、还没导。
	// 走 /internal/orders 建单（会记冻结流水），否则对账会报「收款 ≠ 冻结」。
	code, created := call(t, mux, http.MethodPost, "/internal/orders",
		`{"user_id":"usr_gap","provider_id":"prv_gap","provider_user_id":"usr_pgap","amount_fen":5000,"session_id":"s"}`, internal)
	if code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("建单失败 %d: %+v", code, created)
	}
	id := created["id"].(string)
	code, res := postCallback(t, mux, payBody{
		OrderID: id, TradeNo: "trade_gap_yd", AmountFen: 5000, Status: "paid",
		Channel: "wechat_pay", PaidAt: yesterday + "T20:00:00+08:00",
	}, nowTS(), "nonce-gap", "")
	if code != http.StatusOK {
		t.Fatalf("收款回调失败 %d: %v", code, res)
	}

	_, rec := call(t, mux, http.MethodGet, "/internal/reconcile", "", internal)
	if rec["ok"] != true {
		t.Fatalf("流程缺口不是账本差异，ok 应仍为 true: %+v", rec["issues"])
	}
	advs, _ := rec["advisories"].([]any)
	gapFound, backlogFound := false, false
	for _, raw := range advs {
		it := raw.(map[string]any)
		if it["code"] == "channel_statement_gap" && it["ref"] == yesterday {
			gapFound = true
		}
		if it["code"] == "money_job_backlog" && it["ref"] == "mj_settle_stale" {
			backlogFound = true
		}
	}
	if !gapFound {
		t.Fatalf("昨日收款但无核销批次，缺 advisory: %+v", advs)
	}
	if !backlogFound {
		t.Fatalf("滞留任务缺 advisory: %+v", advs)
	}

	// 今天收款的订单**不该**产生缺口：T+1 文件本来就没到，报了就是假告警。
	code, created2 := call(t, mux, http.MethodPost, "/internal/orders",
		`{"user_id":"usr_gap","provider_id":"prv_gap","provider_user_id":"usr_pgap","amount_fen":3000,"session_id":"s2"}`, internal)
	if code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("建单失败 %d: %+v", code, created2)
	}
	idToday := created2["id"].(string)
	postCallback(t, mux, payBody{
		OrderID: idToday, TradeNo: "trade_gap_today", AmountFen: 3000, Status: "paid",
		Channel: "wechat_pay", PaidAt: todayDate() + "T09:00:00+08:00",
	}, nowTS(), "nonce-gap2", "")
	_, rec2 := call(t, mux, http.MethodGet, "/internal/reconcile", "", internal)
	for _, raw := range rec2["advisories"].([]any) {
		if raw.(map[string]any)["ref"] == todayDate() {
			t.Fatalf("当日收款被误报为对账缺口（T+1 文件未到是正常的）: %+v", rec2["advisories"])
		}
	}

	// 补导昨日的批次（内容与本地一致）→ 缺口消除。
	body := `{"channel":"wechat_pay","date":"` + yesterday + `","entries":[
		{"trade_no":"trade_gap_yd","amount_fen":5000,"status":"success"}]}`
	code, out := call(t, mux, http.MethodPost, "/internal/reconcile/channel", body, internal)
	if code != http.StatusCreated {
		t.Fatalf("导入昨日对账单失败 %d: %+v", code, out)
	}
	_, rec3 := call(t, mux, http.MethodGet, "/internal/reconcile", "", internal)
	for _, raw := range rec3["advisories"].([]any) {
		if raw.(map[string]any)["ref"] == yesterday {
			t.Fatalf("补导后缺口仍存在: %+v", rec3["advisories"])
		}
	}
}
