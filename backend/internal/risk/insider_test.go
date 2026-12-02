package risk

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// v3.49 内部人操作异常检测。
//
// 审计「留痕」只是记录，「发现」才是安全——没人盯的审计流等于没有审计。
// 本组测试钉住四件事：
//  1. **阈值语义**：窗口内第 N-1 次不告、第 N 次告，告警本身入链（可追责）；
//  2. **告警幂等**：同一 (actor, action) 同一窗口只告一次，不把站内信变成轰炸；
//  3. **主体区分**：内网服务与 system 是管道不是操作者，高频写入是正常运转；
//     不同管理员分开计数——一人刷满阈值不能替另一人触发；
//  4. **窗口过期**：滑窗滚过后计数从零开始。
//
// 检测只「叫人」不「动手」：RiskEvent 的 Decision 是 alert 不是 deny/ban——
// 封禁管理员本身是高危操作，交给自动化等于把双人复核变成单机自动。
// ---------------------------------------------------------------------------

func insiderEventCount(t *testing.T, s *Service, actor, scene string) int {
	t.Helper()
	n := 0
	for _, e := range s.events.List() {
		if e.UserID == actor && e.Scene == scene {
			n++
		}
	}
	return n
}

// insiderOnce 直接触发一次检测（绕开 HTTP 层，构造最小请求）。
func insiderOnce(s *Service, actor, action, target string) {
	req := httptest.NewRequest(http.MethodPost, "/internal/audit", nil)
	s.checkInsider(req, actor, action, target)
}

func auditHasAlert(s *Service, target string) bool {
	for _, l := range s.audits.List() {
		if l.Action == "insider.alert" && l.Target == target {
			return true
		}
	}
	return false
}

func TestInsiderThresholdAndAlert(t *testing.T) {
	s := New()

	// evidence.access 阈值 10：前 9 次不告。
	for i := 0; i < 9; i++ {
		insiderOnce(s, "usr_admin", "evidence.access", "cas_x")
	}
	if n := insiderEventCount(t, s, "usr_admin", "insider.anomaly"); n != 0 {
		t.Fatalf("未达阈值不应产生内部人事件，实际 %d", n)
	}

	// 第 10 次：告警（RiskEvent + insider.alert 审计）。
	insiderOnce(s, "usr_admin", "evidence.access", "cas_10th")
	if n := insiderEventCount(t, s, "usr_admin", "insider.anomaly"); n != 1 {
		t.Fatalf("达到阈值应告警一次，实际 %d", n)
	}
	if !auditHasAlert(s, "usr_admin") {
		t.Fatal("告警本身应入审计链（insider.alert）")
	}

	// 同窗口继续操作：不再重复告警（幂等）。
	for i := 0; i < 5; i++ {
		insiderOnce(s, "usr_admin", "evidence.access", "cas_more")
	}
	if n := insiderEventCount(t, s, "usr_admin", "insider.anomaly"); n != 1 {
		t.Fatalf("同窗口不应重复告警，实际 %d", n)
	}
}

func TestInsiderSeparatesActorsAndSystem(t *testing.T) {
	s := New()

	// 两个管理员各自调阅 6 次：分开计数，都不达阈值（10）。
	for i := 0; i < 6; i++ {
		insiderOnce(s, "usr_admin", "evidence.access", "cas_x")
		insiderOnce(s, "usr_admin2", "evidence.access", "cas_y")
	}
	if insiderEventCount(t, s, "usr_admin", "insider.anomaly") != 0 ||
		insiderEventCount(t, s, "usr_admin2", "insider.anomaly") != 0 {
		t.Fatal("不同主体的计数应分开，6 次各自不达阈值")
	}
	// usr_admin 再调 4 次（共 10）告警；usr_admin2 保持 6 次不告。
	for i := 0; i < 4; i++ {
		insiderOnce(s, "usr_admin", "evidence.access", "cas_x")
	}
	if insiderEventCount(t, s, "usr_admin", "insider.anomaly") != 1 {
		t.Fatal("usr_admin 达阈值应告警")
	}
	if insiderEventCount(t, s, "usr_admin2", "insider.anomaly") != 0 {
		t.Fatal("usr_admin2 未达阈值不应被牵连")
	}

	// 内网服务与 system：高频是正常运转，不计数不告警。
	for i := 0; i < 30; i++ {
		insiderOnce(s, "system", "evidence.access", "cas_sys")
		insiderOnce(s, "safety-svc", "appeal.decide", "apl_sys")
	}
	if insiderEventCount(t, s, "system", "insider.anomaly") != 0 ||
		insiderEventCount(t, s, "safety-svc", "insider.anomaly") != 0 {
		t.Fatal("内网主体不应参与异常计数")
	}
}

func TestInsiderAlertNotifiesOtherAdmins(t *testing.T) {
	// 告警通知发给除当事人外的全部管理员——查证不能只听当事人一面之词。
	notified := make(chan string, 64)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/users/admins" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"code":0,"data":{"items":[{"id":"usr_admin"},{"id":"usr_admin2"}]}}`))
			return
		}
		if r.URL.Path == "/internal/notifications" {
			raw, _ := io.ReadAll(r.Body)
			notified <- string(raw)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"code":0,"data":{"id":"ntf_x"}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	st := httptest.NewServer(handler)
	t.Cleanup(st.Close)
	for _, name := range []string{"user", "notify"} {
		t.Setenv("SERVICE_"+strings.ToUpper(name)+"_URL", st.URL)
	}

	s := New()
	for i := 0; i < 2; i++ { // admin.mfa.disable 阈值 2——高危动作低容忍
		insiderOnce(s, "usr_admin", "admin.mfa.disable", "usr_demo")
	}
	close(notified)
	other, self := false, false
	for body := range notified {
		if strings.Contains(body, "usr_admin2") {
			other = true
		}
		if strings.Contains(body, `"user_id":"usr_admin"`) {
			self = true
		}
	}
	if !other {
		t.Fatal("应通知除当事人外的管理员")
	}
	if self {
		t.Fatal("不应通知当事人本人")
	}
}

func TestInsiderWindowExpires(t *testing.T) {
	c := newInsiderCounter()
	now := time.Now()
	// 窗口外（2 小时前）的历史不参与计数。
	old := []time.Time{}
	for i := 0; i < 9; i++ {
		old = append(old, now.Add(-2*time.Hour))
	}
	c.hits["usr_a|evidence.access"] = old
	count, alert := c.record("usr_a", "evidence.access", now)
	if alert || count != 1 {
		t.Fatalf("窗口过期后应从 1 重新计数，实际 count=%d alert=%v", count, alert)
	}
}

func TestInsiderViewEndpoint(t *testing.T) {
	s := New()
	for i := 0; i < 3; i++ {
		insiderOnce(s, "usr_admin", "evidence.access", "cas_x")
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/risk/insider", nil)
	req.Header.Set("X-Gateway", "1")
	req.Header.Set("X-User-ID", "usr_admin")
	req.Header.Set("X-User-Role", "admin")
	rec := httptest.NewRecorder()
	s.listInsider(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"count":3`) {
		t.Fatalf("聚合视图应返回窗口计数 3，实际 %d %s", rec.Code, rec.Body.String())
	}

	// 普通用户不可见。
	req2 := httptest.NewRequest(http.MethodGet, "/api/v1/risk/insider", nil)
	req2.Header.Set("X-Gateway", "1")
	req2.Header.Set("X-User-ID", "usr_u")
	req2.Header.Set("X-User-Role", "user")
	rec2 := httptest.NewRecorder()
	s.listInsider(rec2, req2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("普通用户应 403，实际 %d", rec2.Code)
	}
}
