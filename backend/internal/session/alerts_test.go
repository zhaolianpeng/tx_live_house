package session

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// v3.29：资金任务转死信必须主动叫醒值班（webhook 告警），
// 站内信之外的对告警出口。死信 = 退款没退出去 / 结算没结出去，
// 用户和平台都在等这笔钱，通知不能只停留在要人登录才看得到的站内信里。

type notifyStub struct {
	srv    *httptest.Server
	mu     sync.Mutex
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

func (n *notifyStub) alertByRef(ref string) map[string]any {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, b := range n.bodies {
		var m map[string]any
		if json.Unmarshal([]byte(b), &m) == nil && m["ref"] == ref {
			return m
		}
	}
	return nil
}

func TestMoneyJobDeadFiresAlert(t *testing.T) {
	notify := newNotifyStub(t)
	newBillingStub(t, 409) // 409 属永久失败 → 直接转 dead
	newAuditStub(t)
	s := New()

	job := s.refundOrder(backgroundRequest(), "ord_settled_alert", "ses_alert", "", "强制断流退款")
	if job.State != moneyStateDead {
		t.Fatalf("前置：409 应直接转 dead，实际 %s", job.State)
	}
	a := notify.alertByRef(job.ID)
	if a == nil {
		t.Fatal("转死信必须发告警（退款没退出去，用户在等这笔钱）")
	}
	if a["kind"] != "money_job_dead" || a["sev"] != "critical" || a["source"] != "session" {
		t.Fatalf("死信告警字段不正确: %+v", a)
	}
	title, _ := a["title"].(string)
	body, _ := a["body"].(string)
	if !strings.Contains(title, "ord_settled_alert") || !strings.Contains(body, "409") {
		t.Fatalf("告警标题应带订单号、正文应带失败原因: %+v", a)
	}
}
