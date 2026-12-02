package billing

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// v3.29 资金告警出口的触发侧验证：
//   · 对账同步只在「新发现 / 复发 / 有账本差异」时叫人——每次同步都叫是噪声；
//   · 渠道漏单（missing_local / missing_in_channel）是最高优先级告警；
//   · 幂等重导不再叫人（结论在台账与批次里看得见）。
// 投递侧（notify）与外推失败的可观测性在 notify 包内验证。

type notifyStub struct {
	srv    *httptest.Server
	mu     sync.Mutex
	calls  int
	bodies []string
}

func newNotifyStub(t *testing.T) *notifyStub {
	t.Helper()
	n := &notifyStub{}
	n.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/alerts" {
			raw := make([]byte, 8192)
			c, _ := r.Body.Read(raw)
			n.mu.Lock()
			n.calls++
			n.bodies = append(n.bodies, string(raw[:c]))
			n.mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"code":0,"message":"ok","data":{}}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code":0,"message":"ok","data":{}}`))
	}))
	t.Cleanup(n.srv.Close)
	t.Setenv("SERVICE_NOTIFY_URL", n.srv.URL)
	return n
}

func (n *notifyStub) count() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.calls
}

func (n *notifyStub) lastAlert(t *testing.T) map[string]any {
	t.Helper()
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.bodies) == 0 {
		t.Fatal("notify 未收到任何告警")
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(n.bodies[len(n.bodies)-1]), &m); err != nil {
		t.Fatalf("告警报文不是 JSON: %v", err)
	}
	return m
}

// 对账同步：新发现 / 复发才告警；纯更新（seen_count 累加）不叫人。
func TestReconcileSyncFiresAlertOnNewFindings(t *testing.T) {
	notify := newNotifyStub(t)
	s, mux := findingsSetup(t, deadAndStaleJobs())
	internal := internalHdr()

	call(t, mux, http.MethodPost, "/internal/reconcile", `{}`, internal)
	if notify.count() != 1 {
		t.Fatalf("首次同步应发 1 条告警，实际 %d", notify.count())
	}
	a := notify.lastAlert(t)
	if a["kind"] != "reconcile" || a["source"] != "billing" {
		t.Fatalf("告警 kind/source 不正确: %+v", a)
	}
	// 死信是账本差异 → critical（不是 warn）。
	if a["sev"] != "critical" {
		t.Fatalf("存在账本差异时必须是 critical: %+v", a)
	}

	// 二次同步：死信仍在（问题还没被处理）→ 必须继续叫人。
	// 「账本差异持续存在」不是噪声——每次对账都该重新叫醒；
	// 噪声抑制只作用于 advisory 的纯更新（流程缺口由台账与首次告警承载）。
	call(t, mux, http.MethodPost, "/internal/reconcile", `{}`, internal)
	if notify.count() != 2 {
		t.Fatalf("账本差异持续存在时应继续告警，实际 %d", notify.count())
	}

	// 差异消失（死信被人工重放）→ 不再叫人；台账自动收口可见。
	stubEnv(t, stubSessionMoneyJobs(t, nil).URL)
	call(t, mux, http.MethodPost, "/internal/reconcile", `{}`, internal)
	if notify.count() != 2 {
		t.Fatalf("差异消失后不应再告警，实际 %d", notify.count())
	}
	_ = s
}

// 渠道漏单：missing_local（用户付了钱没服务）必须发 critical 告警；
// 同一份文件幂等重导不再叫人。
func TestChannelReconcileFiresAlertOnMissing(t *testing.T) {
	notify := newNotifyStub(t)
	s, mux := newBillingForPay(t)
	paidOrder(t, s, mux, 3000, "trade_alert_ok")
	internal := internalHdr()

	body := `{"channel":"wechat_pay","date":"2026-11-16","entries":[
		{"trade_no":"trade_alert_ok","amount_fen":3000,"status":"success"},
		{"trade_no":"trade_alert_ghost","amount_fen":1888,"status":"success"}]}`
	code, out := call(t, mux, http.MethodPost, "/internal/reconcile/channel", body, internal)
	if code != http.StatusCreated {
		t.Fatalf("导入失败 %d: %+v", code, out)
	}
	if notify.count() != 1 {
		t.Fatalf("漏单应发 1 条告警，实际 %d", notify.count())
	}
	a := notify.lastAlert(t)
	if a["kind"] != "channel_reconcile" || a["sev"] != "critical" {
		t.Fatalf("漏单告警应为 critical/channel_reconcile: %+v", a)
	}
	if !containsStr(a["body"], "1888") || !containsStr(a["title"], "本地缺单 1") {
		t.Fatalf("告警标题应带缺单数、正文应带金额: %+v", a)
	}

	// 幂等重导：不产生新告警。
	call(t, mux, http.MethodPost, "/internal/reconcile/channel", body, internal)
	if notify.count() != 1 {
		t.Fatalf("幂等重导不应告警，实际 %d", notify.count())
	}
}

func containsStr(v any, sub string) bool {
	s, _ := v.(string)
	return strings.Contains(s, sub)
}
