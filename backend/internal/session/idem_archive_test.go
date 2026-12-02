package session

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

func idemAlertReset() {
	idemAlertMu.Lock()
	idemLastAlertAt = time.Time{}
	idemLastAlertLvl = 0
	idemAlertMu.Unlock()
}

func TestIdemCapacitySeverity(t *testing.T) {
	t.Setenv("IDEM_CAPACITY_ALERT", "10")
	if idemCapacitySev(9) != "" {
		t.Fatal("阈值下不应告警")
	}
	if idemCapacitySev(10) != "warning" {
		t.Fatal("达到阈值应 warning")
	}
	if idemCapacitySev(20) != "critical" {
		t.Fatal("达到 2 倍阈值应 critical")
	}
}

func TestIdemAlertThrottle24h(t *testing.T) {
	idemAlertReset()
	now := time.Now()
	if !idemAlertShouldFire("warning", now) {
		t.Fatal("首次告警应放行")
	}
	if idemAlertShouldFire("warning", now.Add(12*time.Hour)) {
		t.Fatal("24h 内同级不应重复告警")
	}
	if !idemAlertShouldFire("critical", now.Add(18*time.Hour)) {
		t.Fatal("状态升级（warning→critical）应放行")
	}
	if idemAlertShouldFire("critical", now.Add(20*time.Hour)) {
		t.Fatal("升级后同级不应重复告警")
	}
	if !idemAlertShouldFire("critical", now.Add(43*time.Hour)) { // 距上次告警（+18h）已过 24h
		t.Fatal("超 24h 后应放行")
	}
}

func TestIdemStatusRequiresInternal(t *testing.T) {
	s := New()
	rec := httptest.NewRecorder()
	s.idemStatus(rec, httptest.NewRequest(http.MethodGet, "/internal/idem/status", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("状态端点应拒绝外部访问，实际 %d", rec.Code)
	}
	r := httptest.NewRequest(http.MethodGet, "/internal/idem/status", nil)
	r.Header.Set("X-Internal-Token", shared.InternalToken())
	rec2 := httptest.NewRecorder()
	s.idemStatus(rec2, r)
	if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), `"retention_hours":72`) {
		t.Fatalf("状态端点应返回保留期快照：%d %s", rec2.Code, rec2.Body.String())
	}
}

// 容量超阈值时一轮归档触发一次告警，第二轮被 24h 节流挡住。
func TestArchiveIdemKeysFiresCapacityAlertOnce(t *testing.T) {
	idemAlertReset()
	t.Setenv("IDEM_CAPACITY_ALERT", "3")
	var alertCalls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/alerts" {
			atomic.AddInt32(&alertCalls, 1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0,"data":{"id":"x"}}`))
	}))
	defer srv.Close()
	t.Setenv("SERVICE_NOTIFY_URL", srv.URL)
	t.Setenv("SERVICE_RISK_URL", srv.URL)

	s := New()
	done := s.idem.Wrap(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	for i := 0; i < 4; i++ { // 4 条 done > 阈值 3
		r := asRole(http.MethodPost, fmt.Sprintf("/api/v1/idem-seed/%d", i), "usr_seed", "user", `{}`)
		r.Header.Set("Idempotency-Key", fmt.Sprintf("seed-%d", i))
		done(httptest.NewRecorder(), r)
	}
	if atomic.LoadInt32(&alertCalls) != 0 {
		t.Fatal("归档器未运行时不应告警")
	}

	ctx := httptest.NewRequest(http.MethodPost, "/internal/idem/sweep", nil).Context()
	s.archiveIdemKeys(ctx)
	if atomic.LoadInt32(&alertCalls) != 1 {
		t.Fatalf("超阈值一轮应触发 1 次告警，实际 %d", atomic.LoadInt32(&alertCalls))
	}
	s.archiveIdemKeys(ctx)
	if atomic.LoadInt32(&alertCalls) != 1 {
		t.Fatal("第二轮应被 24h 节流挡住，不得重复告警")
	}
	active, _ := s.idem.IdemStats()
	if active < 3 {
		t.Fatalf("刚完成的键未超保留期，应仍在活跃表：active=%d", active)
	}
	_ = context.Background
}
