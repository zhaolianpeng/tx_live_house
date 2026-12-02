package user

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// v3.9：撞库告警。判据是「同一网段、窗口内被锁定的不同账号数」：
//   - 正常用户偶尔输错不会把多个账号锁掉；撞库脚本每试满一个号就留下一个锁定记录；
//   - 同网段同窗口只告警一次（否则脚本能刷出上万条告警把真信号埋掉）。

func newGuardService(t *testing.T) (*httptest.Server, *stubDownstream, *Service) {
	t.Helper()
	st := newStub(t)
	t.Setenv("SERVICE_NOTIFY_URL", st.srv.URL)
	t.Setenv("PASSWORD_ARGON2_MEMORY", "8192")
	t.Setenv("PASSWORD_ARGON2_ITERATIONS", "1")
	t.Setenv("PASSWORD_ARGON2_PARALLELISM", "1")
	svc := New()
	mux := http.NewServeMux()
	svc.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, st, svc
}

// failLoginFrom 用指定 X-Forwarded-For 制造一次登录失败（网段聚合靠它）。
func failLoginFrom(t *testing.T, srv *httptest.Server, phone, ip string) int {
	t.Helper()
	raw, _ := json.Marshal(map[string]string{"phone": phone, "password": "Wrong@99999"})
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/auth/login", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-For", ip)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

// lockAccounts 把 n 个不同手机号在同一网段上各锁一次（阈值默认 5 次/号）。
func lockAccounts(t *testing.T, srv *httptest.Server, ip string, phones []string) {
	t.Helper()
	for _, phone := range phones {
		for i := 0; i < 5; i++ {
			failLoginFrom(t, srv, phone, ip)
		}
	}
}

func TestSubnetAlertTriggersAfterThreshold(t *testing.T) {
	freezeClock(t)
	t.Setenv("LOGIN_ALERT_SUBNET_LOCKS", "5")
	srv, st, svc := newGuardService(t)

	phones := []string{"13800001001", "13800001002", "13800001003", "13800001004"}
	lockAccounts(t, srv, "203.0.113.9", phones)
	if svc.guardAlerts.Count() != 0 {
		t.Fatalf("4 个账号锁定不应告警（阈值 5），实际 %d 条", svc.guardAlerts.Count())
	}

	lockAccounts(t, srv, "203.0.113.9", []string{"13800001005"})
	if svc.guardAlerts.Count() != 1 {
		t.Fatalf("第 5 个账号锁定应触发告警，实际 %d 条", svc.guardAlerts.Count())
	}
	alerts := svc.guardAlertsView()
	if len(alerts) != 1 || alerts[0]["net"] != "203.0.x.x" || alerts[0]["locks"] != 5 {
		t.Fatalf("告警内容不符：%v", alerts)
	}

	// 审计与管理员通知都发出。
	st.mu.Lock()
	paths := append([]string(nil), st.paths...)
	st.mu.Unlock()
	hasAudit, hasNotify := false, false
	for _, p := range paths {
		if p == "/internal/audit" {
			hasAudit = true
		}
		if p == "/internal/notifications" {
			hasNotify = true
		}
	}
	if !hasAudit {
		t.Fatal("告警应写审计链")
	}
	if !hasNotify {
		t.Fatal("告警应主动通知管理员（站内信）")
	}
	if n, _ := alerts[0]["notified"].(int); n < 1 {
		t.Fatalf("告警应记录已通知人数，实际 %v", alerts[0]["notified"])
	}
}

func TestSubnetAlertDeduplicatesWithinWindow(t *testing.T) {
	freezeClock(t)
	t.Setenv("LOGIN_ALERT_SUBNET_LOCKS", "2")
	srv, _, svc := newGuardService(t)

	lockAccounts(t, srv, "203.0.113.9", []string{"13800002001", "13800002002"})
	if svc.guardAlerts.Count() != 1 {
		t.Fatalf("应产生 1 条告警，实际 %d", svc.guardAlerts.Count())
	}
	// 同网段同窗口继续锁号：不重复告警（否则脚本能刷屏）。
	lockAccounts(t, srv, "203.0.113.9", []string{"13800002003", "13800002004"})
	if svc.guardAlerts.Count() != 1 {
		t.Fatalf("同网段同窗口应只有 1 条告警，实际 %d", svc.guardAlerts.Count())
	}
}

func TestSubnetAlertSeparatesNets(t *testing.T) {
	freezeClock(t)
	t.Setenv("LOGIN_ALERT_SUBNET_LOCKS", "3")
	srv, _, svc := newGuardService(t)

	// 两个网段各 2 个账号：都不到阈值 3，不应告警。
	lockAccounts(t, srv, "203.0.113.9", []string{"13800003001", "13800003002"})
	lockAccounts(t, srv, "198.51.100.7", []string{"13800003003", "13800003004"})
	if svc.guardAlerts.Count() != 0 {
		t.Fatalf("两个网段都未达阈值，不应告警，实际 %d", svc.guardAlerts.Count())
	}
	// 203.0 网段补到 3 个：只该有该网段的一条告警。
	lockAccounts(t, srv, "203.0.113.9", []string{"13800003005"})
	alerts := svc.guardAlertsView()
	if len(alerts) != 1 || alerts[0]["net"] != "203.0.x.x" {
		t.Fatalf("应只有 203.0 网段的告警：%v", alerts)
	}
}

func TestGuardSnapshotIncludesAlertsWithoutPlaintext(t *testing.T) {
	freezeClock(t)
	t.Setenv("LOGIN_ALERT_SUBNET_LOCKS", "2")
	srv, _, svc := newGuardService(t)
	phones := []string{"13800004001", "13800004002"}
	lockAccounts(t, srv, "203.0.113.9", phones)

	snap := svc.loginGuardSnapshot()
	alerts, _ := snap["alerts"].([]map[string]any)
	if len(alerts) != 1 {
		t.Fatalf("快照应含 1 条告警，实际 %v", snap["alerts"])
	}
	raw, _ := json.Marshal(snap)
	for _, p := range phones {
		if strings.Contains(string(raw), p) {
			t.Fatalf("快照不得包含明文手机号 %s：%s", p, raw)
		}
	}
	policy, _ := snap["policy"].(map[string]any)
	if policy["alert_subnet_locks"] == nil || policy["alert_window"] == nil {
		t.Fatalf("快照应暴露告警口径：%v", policy)
	}
}

// 网段无从判断（非法 X-Forwarded-For）时不聚合，避免把所有人算进同一个桶。
func TestSubnetAlertIgnoresUnknownNet(t *testing.T) {
	freezeClock(t)
	t.Setenv("LOGIN_ALERT_SUBNET_LOCKS", "2")
	srv, _, svc := newGuardService(t)
	lockAccounts(t, srv, "not-an-ip", []string{"13800005001", "13800005002", "13800005003"})
	if svc.guardAlerts.Count() != 0 {
		t.Fatalf("未知网段不应告警，实际 %d", svc.guardAlerts.Count())
	}
}
