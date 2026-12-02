package safety

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.47 申诉工单：SLA 时限 + 撤销类结论的双人复核。
//
// 要证明的不是「复核能不能通过」（decideAppeal 的基本链路已有冒烟覆盖），
// 而是三个安全属性：
//  1. **单人不能撤销安全处置**：第一个管理员提交 overturn 只登记不生效，
//     第二个**不同**管理员提交才生效；同一人重复提交被拒；
//  2. **第二人意见即终局**：第二人提交维持/不予受理 = 拒绝撤销（双人复核
//     防的是「一个人推翻安全处置」，不是拖慢保守方向的结论）；
//  3. **SLA 超时必须被看见**：超时未复核的申诉在管理员触点惰性告警，
//     每单只告一次（幂等），不会把站内信变成噪声。
// ---------------------------------------------------------------------------

func newAppealStub(t *testing.T) http.Handler {
	t.Helper()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		ok := func(data any) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "message": "ok", "data": data})
		}
		switch {
		case strings.HasPrefix(r.URL.Path, "/internal/sessions/"):
			ok(map[string]any{
				"id":      strings.TrimPrefix(r.URL.Path, "/internal/sessions/"),
				"user_id": "usr_demo", "provider_user_id": "usr_provider_demo",
				"state": "terminated",
			})
		case r.URL.Path == "/internal/users/admins":
			ok(map[string]any{"items": []map[string]any{{"id": "usr_admin"}, {"id": "usr_admin2"}}})
		case r.URL.Path == "/internal/notifications":
			ok(map[string]any{"id": "ntf_x"})
		case r.URL.Path == "/internal/audit":
			ok(map[string]any{"ok": true})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
		_ = raw
	})
	st := httptest.NewServer(handler)
	t.Cleanup(st.Close)
	for _, name := range []string{"session", "user", "notify", "risk"} {
		t.Setenv("SERVICE_"+strings.ToUpper(name)+"_URL", st.URL)
	}
	return handler
}

func asAdmin(method, path, uid, body string) *http.Request {
	req := httptest.NewRequest(method, path, nil)
	if body != "" {
		req.Body = io.NopCloser(strings.NewReader(body))
	}
	req.Header.Set("X-Gateway", "1")
	req.Header.Set("X-User-ID", uid)
	req.Header.Set("X-User-Role", "admin")
	req.Header.Set("Content-Type", "application/json")
	return req
}

func callAppeal(t *testing.T, s *Service, method, path, uid, body string) (int, map[string]any) {
	t.Helper()
	req := asAdmin(method, path, uid, body)
	if strings.Contains(path, "{id}") || !strings.Contains(path, "/appeals/") {
		t.Fatalf("path must contain appeal id: %s", path)
	}
	parts := strings.Split(path, "/")
	req.SetPathValue("id", parts[len(parts)-2]) // .../appeals/{id}/decision → 取倒数第二段
	rec := httptest.NewRecorder()
	s.decideAppeal(rec, req)
	var env struct {
		Code    int            `json:"code"`
		Message string         `json:"message"`
		Data    map[string]any `json:"data"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&env)
	if env.Data == nil {
		env.Data = map[string]any{}
	}
	return rec.Code, map[string]any{"code": env.Code, "message": env.Message, "data": env.Data}
}

func createTestAppeal(t *testing.T, s *Service) shared.Appeal {
	t.Helper()
	req := asAdmin(http.MethodPost, "/api/v1/appeals", "usr_demo",
		`{"session_id":"ses_x","reason":"申诉理由足够长的一段话"}`)
	rec := httptest.NewRecorder()
	s.createAppeal(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create appeal failed: %d %s", rec.Code, rec.Body.String())
	}
	var env struct {
		Data shared.Appeal `json:"data"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&env)
	return env.Data
}

func TestAppealOverturnRequiresTwoAdmins(t *testing.T) {
	newAppealStub(t)
	s := New()
	a := createTestAppeal(t, s)
	if a.SLADueAt == "" {
		t.Fatal("受理时应落 SLA 时限")
	}
	if due, err := time.Parse(time.RFC3339, a.SLADueAt); err != nil ||
		due.Sub(time.Now()) < 71*time.Hour || due.Sub(time.Now()) > 73*time.Hour {
		t.Fatalf("SLA 时限应为受理 +72h 左右，实际 %v", a.SLADueAt)
	}

	// ① 第一名管理员提交撤销：只登记，不生效。
	code, out := callAppeal(t, s, http.MethodPost, "/api/v1/appeals/"+a.ID+"/decision",
		"usr_admin", `{"decision":"overturn","note":"处置依据不足"}`)
	if code != 200 || out["data"].(map[string]any)["second_review_required"] != true {
		t.Fatalf("第一人的撤销应登记待第二确认，实际 %d %+v", code, out)
	}
	cur, _ := s.appeals.Get(a.ID)
	if cur.State != "pending" || cur.FirstReviewer != "usr_admin" {
		t.Fatalf("第一确认应登记且不生效，实际 state=%s first=%s", cur.State, cur.FirstReviewer)
	}

	// ② 同一人重复提交：必须被拒——双人复核防的是「一个人推翻安全处置」。
	code, out = callAppeal(t, s, http.MethodPost, "/api/v1/appeals/"+a.ID+"/decision",
		"usr_admin", `{"decision":"overturn","note":"再提一次"}`)
	if code != http.StatusConflict {
		t.Fatalf("同一人重复提交撤销应 409，实际 %d %+v", code, out)
	}

	// ③ 第二名不同管理员确认：撤销生效，审计留两人。
	code, out = callAppeal(t, s, http.MethodPost, "/api/v1/appeals/"+a.ID+"/decision",
		"usr_admin2", `{"decision":"overturn","note":"同意撤销"}`)
	if code != 200 {
		t.Fatalf("第二人确认撤销应生效，实际 %d %+v", code, out)
	}
	final, _ := s.appeals.Get(a.ID)
	if final.State != "overturned" || !strings.Contains(final.Reviewer, "2nd") {
		t.Fatalf("撤销应生效并留双人痕迹，实际 state=%s reviewer=%s", final.State, final.Reviewer)
	}
}

func TestAppealSecondOpinionRejectsOverturn(t *testing.T) {
	newAppealStub(t)
	s := New()
	a := createTestAppeal(t, s)

	// 第一人要撤销。
	if code, _ := callAppeal(t, s, http.MethodPost, "/api/v1/appeals/"+a.ID+"/decision",
		"usr_admin", `{"decision":"overturn","note":"想撤销"}`); code != 200 {
		t.Fatal("第一人撤销应登记")
	}
	// ② 第二人提交维持：即终局，拒绝撤销（不生效 overturned）。
	code, _ := callAppeal(t, s, http.MethodPost, "/api/v1/appeals/"+a.ID+"/decision",
		"usr_admin2", `{"decision":"uphold","note":"处置依据充分"}`)
	if code != 200 {
		t.Fatalf("第二人维持应终局生效，实际 %d", code)
	}
	final, _ := s.appeals.Get(a.ID)
	if final.State != "upheld" {
		t.Fatalf("第二人拒绝撤销应生效 upheld，实际 %s", final.State)
	}
}

func TestAppealConservativeDecisionsSingleAdmin(t *testing.T) {
	newAppealStub(t)
	s := New()
	a := createTestAppeal(t, s)
	// 维持原处置是保守方向（不推翻安全处置），单名管理员即可生效——
	// 双人复核只加在「撤销」这个危险方向上。
	code, out := callAppeal(t, s, http.MethodPost, "/api/v1/appeals/"+a.ID+"/decision",
		"usr_admin", `{"decision":"uphold","note":"维持"}`)
	if code != 200 || out["data"].(map[string]any)["state"] != "upheld" {
		t.Fatalf("维持原处置应单人即生效，实际 %d %+v", code, out)
	}
}

func TestAppealSLABreachAlertsOnce(t *testing.T) {
	inner := newAppealStub(t)
	// 统计通知投递次数：超时告警必须幂等（每单只告一次）。
	var mu sync.Mutex
	notified := 0
	st2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/notifications" {
			mu.Lock()
			notified++
			mu.Unlock()
		}
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(st2.Close)
	t.Setenv("SERVICE_NOTIFY_URL", st2.URL)
	t.Setenv("SERVICE_USER_URL", st2.URL)

	s := New()
	overdue := shared.Appeal{
		ID: "apl_late", SessionID: "ses_x", UserID: "usr_u", Reason: "超时申诉",
		State: "pending", CreatedAt: shared.Now(),
		SLADueAt: time.Now().Add(-1 * time.Hour).Format(time.RFC3339),
	}
	s.appeals.Put(overdue)

	// 管理员拉列表触发惰性检查。
	req := asAdmin(http.MethodGet, "/api/v1/appeals?scope=all", "usr_admin", "")
	req.Header.Set("X-Internal-Token", shared.InternalToken())
	rec := httptest.NewRecorder()
	s.listAppeals(rec, req)
	if rec.Code != 200 {
		t.Fatalf("list failed: %d", rec.Code)
	}
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	n1 := notified
	mu.Unlock()
	if n1 < 2 {
		t.Fatalf("超时应通知全部管理员（≥2），实际 %d", n1)
	}
	late, _ := s.appeals.Get("apl_late")
	if late.AlertedAt == "" {
		t.Fatal("告警后应登记 AlertedAt")
	}

	// 第二次触点：不再重复告警（每单一次）。
	rec = httptest.NewRecorder()
	s.listAppeals(rec, req)
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	n2 := notified
	mu.Unlock()
	if n2 != n1 {
		t.Fatalf("同一申诉不得重复告警，两次通知数 %d vs %d", n1, n2)
	}
}
