package notify

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// 统一告警出口（v3.29）
//
// 此前资金域的告警只有站内信（要人登录才看得到），死信、对账差异、
// 渠道漏单这些「必须有人被叫醒」的事件没有一个主动外推的出口。
// 本文件提供：告警台账（可观测）+ webhook 外推（可接入 IM / 短信网关 / 电话）。
//
// 立场：
//   · webhook 是 best-effort：失败重试一次后如实记录 failed + 错误原因，
//     绝不阻塞调用方——告警通道自身故障不能反过来制造业务故障；
//   · 未配置 ALERT_WEBHOOK_URL 时如实记 disabled（不是假装送出去了）；
//   · 每条告警都落台账：哪怕外推失败，事件本身也丢不了。
// ---------------------------------------------------------------------------

var alertHTTP = &http.Client{Timeout: 3 * time.Second}

type alertIn struct {
	Sev    string `json:"sev"`
	Source string `json:"source"`
	Kind   string `json:"kind"`
	Title  string `json:"title"`
	Body   string `json:"body"`
	Ref    string `json:"ref"`
}

// createAlert 登记一条告警并 best-effort 外推。
func (s *Service) createAlert(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "告警入口只对内网服务开放")
		return
	}
	var in alertIn
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(in.Title) == "" {
		shared.Fail(w, r, http.StatusBadRequest, "告警必须带标题")
		return
	}
	if in.Sev == "" {
		in.Sev = "warn"
	}
	if in.Source == "" {
		in.Source = "unknown"
	}
	a := shared.Alert{
		ID: shared.NewID("alt"), Sev: in.Sev, Source: in.Source, Kind: in.Kind,
		Title: in.Title, Body: in.Body, Ref: in.Ref,
		WebhookState: "disabled", CreatedAt: shared.Now(),
	}
	deliver(&a)
	s.alerts.Put(a)
	shared.Created(w, r, a)
}

// deliver 外推一条告警。重试一次：webhook 对端抖动很常见，
// 但无限重试会把 3 秒超时放大成业务阻塞——一次足够表达诚意。
func deliver(a *shared.Alert) {
	url := strings.TrimSpace(os.Getenv("ALERT_WEBHOOK_URL"))
	if url == "" {
		a.WebhookState = "disabled"
		return
	}
	payload, _ := json.Marshal(map[string]any{
		"sev": a.Sev, "source": a.Source, "kind": a.Kind,
		"title": a.Title, "body": a.Body, "ref": a.Ref, "at": a.CreatedAt,
	})
	var lastErr string
	for attempt := 0; attempt < 2; attempt++ {
		resp, err := alertHTTP.Post(url, "application/json", bytes.NewReader(payload))
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				a.WebhookState = "delivered"
				return
			}
			lastErr = "webhook 返回 " + itoa(resp.StatusCode)
		} else {
			lastErr = err.Error()
		}
		time.Sleep(200 * time.Millisecond)
	}
	a.WebhookState = "failed"
	a.WebhookError = lastErr
	log.Printf("[alert] webhook delivery failed: kind=%s ref=%s err=%s", a.Kind, a.Ref, lastErr)
}

// itoa 避免 notify 侧再引 strconv 全套（与 billing 同款小工具）。
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// listAlerts 告警台账（可观测）：按时间倒序，默认最近 50 条。
// webhook 外推失败在这里看得见——「告警没送出去」本身必须可被检查。
func (s *Service) listAlerts(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "告警台账只对内网服务开放")
		return
	}
	source := strings.TrimSpace(r.URL.Query().Get("source"))
	items := s.alerts.List()
	// 时间倒序
	for i := 0; i < len(items); i++ {
		for j := i + 1; j < len(items); j++ {
			if items[j].CreatedAt > items[i].CreatedAt {
				items[i], items[j] = items[j], items[i]
			}
		}
	}
	out := make([]shared.Alert, 0, 50)
	failed := 0
	for _, a := range items {
		if a.WebhookState == "failed" {
			failed++
		}
		if source != "" && a.Source != source {
			continue
		}
		if len(out) < 50 {
			out = append(out, a)
		}
	}
	shared.OK(w, r, map[string]any{
		"items": out, "total": len(out), "webhook_failed": failed,
		"webhook_configured": strings.TrimSpace(os.Getenv("ALERT_WEBHOOK_URL")) != "",
	})
}
