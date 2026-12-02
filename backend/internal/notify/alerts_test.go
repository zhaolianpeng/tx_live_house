package notify

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"liveplatform/internal/shared"
)

func callNotify(t *testing.T, mux *http.ServeMux, method, path, body string, internal bool) (int, map[string]any) {
	t.Helper()
	var reader *strings.Reader
	if body == "" {
		reader = strings.NewReader("{}")
	} else {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Content-Type", "application/json")
	if internal {
		req.Header.Set("X-Internal-Token", shared.InternalToken())
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	var env struct {
		Code int            `json:"code"`
		Data map[string]any `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &env)
	return rec.Code, env.Data
}

// webhookStub 捕获告警外推的报文。
type webhookStub struct {
	srv  *httptest.Server
	mu   sync.Mutex
	body string
}

func newWebhookStub(t *testing.T) *webhookStub {
	t.Helper()
	w := &webhookStub{}
	w.srv = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		raw := make([]byte, 8192)
		n, _ := r.Body.Read(raw)
		w.mu.Lock()
		w.body = string(raw[:n])
		w.mu.Unlock()
		rw.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(w.srv.Close)
	return w
}

func (w *webhookStub) payload() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.body
}

// 配置了 webhook 的告警必须真的送出去，且报文字段完整。
func TestAlertWebhookDelivers(t *testing.T) {
	hook := newWebhookStub(t)
	t.Setenv("ALERT_WEBHOOK_URL", hook.srv.URL)

	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	code, out := callNotify(t, mux, http.MethodPost, "/internal/alerts",
		`{"sev":"critical","source":"billing","kind":"money_job_dead","title":"退款任务转死信","body":"ord_x","ref":"mj_1"}`,
		true)
	if code != http.StatusCreated {
		t.Fatalf("告警登记应 201，实际 %d: %+v", code, out)
	}
	if out["webhook_state"] != "delivered" {
		t.Fatalf("webhook 应已送达: %+v", out)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(hook.payload()), &payload); err != nil {
		t.Fatalf("webhook 报文不是合法 JSON: %v / %s", err, hook.payload())
	}
	if payload["kind"] != "money_job_dead" || payload["sev"] != "critical" ||
		payload["source"] != "billing" || payload["title"] != "退款任务转死信" {
		t.Fatalf("webhook 报文字段不完整: %+v", payload)
	}
}

// 外推失败必须如实记录在告警上（failed + 错误原因），但登记本身仍成功——
// 告警通道故障不能反过来制造业务故障，也不能静默丢失。
func TestAlertWebhookFailureIsRecorded(t *testing.T) {
	// 一个确定没人监听的端口：模拟 webhook 对端宕机。
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadURL := "http://" + l.Addr().String()
	l.Close()
	t.Setenv("ALERT_WEBHOOK_URL", deadURL)

	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	code, out := callNotify(t, mux, http.MethodPost, "/internal/alerts",
		`{"sev":"warn","source":"billing","kind":"reconcile","title":"对账有差异"}`, true)
	if code != http.StatusCreated {
		t.Fatalf("外推失败时登记仍应 201（不阻塞业务），实际 %d", code)
	}
	if out["webhook_state"] != "failed" || out["webhook_error"] == "" {
		t.Fatalf("失败必须可见（state=failed + 错误原因）: %+v", out)
	}
}

// 未配置出口时如实记 disabled——不是假装送出去了。
func TestAlertDisabledWithoutWebhook(t *testing.T) {
	t.Setenv("ALERT_WEBHOOK_URL", "")
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	code, out := callNotify(t, mux, http.MethodPost, "/internal/alerts",
		`{"sev":"warn","source":"billing","kind":"reconcile","title":"对账有差异"}`, true)
	if code != http.StatusCreated || out["webhook_state"] != "disabled" {
		t.Fatalf("未配置应 disabled: %d %+v", code, out)
	}
	// 台账可观测：列表要标注 webhook 是否配置、失败了多少条。
	code, list := callNotify(t, mux, http.MethodGet, "/internal/alerts", "", true)
	if code != http.StatusOK {
		t.Fatalf("台账读取失败 %d", code)
	}
	if list["webhook_configured"] != false {
		t.Fatalf("台账应如实标注未配置: %+v", list)
	}
}

// 告警入口是内网端点（可包含差异摘要与单号）。
func TestAlertRejectsNonInternalCaller(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	for _, c := range []struct{ method, path, body string }{
		{http.MethodPost, "/internal/alerts", `{"title":"x"}`},
		{http.MethodGet, "/internal/alerts", ""},
	} {
		code, _ := callNotify(t, mux, c.method, c.path, c.body, false)
		if code != http.StatusForbidden {
			t.Fatalf("%s %s 非内网应 403，实际 %d", c.method, c.path, code)
		}
	}
	code, _ := callNotify(t, mux, http.MethodPost, "/internal/alerts", `{"body":"no title"}`, true)
	if code != http.StatusBadRequest {
		t.Fatalf("缺标题应 400，实际 %d", code)
	}
}
