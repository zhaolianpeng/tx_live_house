package safety

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"liveplatform/internal/shared"
)

// 危机工单只建立人工介入，绝不触发自动断流：危机中的用户需要的是连线支持。
func TestCrisisIntakeCreatesCaseWithoutTermination(t *testing.T) {
	s := New()
	rec := httptest.NewRecorder()
	req := asInternal(http.MethodPost, "/internal/safety/crisis",
		`{"session_id":"ses_x","user_id":"usr_u","reason":"自伤自杀风险（轻生）"}`)
	s.crisisIntake(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("crisis intake failed: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Data struct {
			Case         shared.SafetyCase `json:"case"`
			Terminated   bool              `json:"terminated"`
			Intervention bool              `json:"intervention"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("bad response: %v", err)
	}
	c := out.Data.Case
	if c.ID == "" || c.Source != "crisis" || c.Category != "危机干预" || c.Severity != "high" {
		t.Fatalf("crisis case fields wrong: %+v", c)
	}
	if c.Decision != "pending" || out.Data.Terminated {
		t.Fatalf("crisis intake must NOT auto-terminate: decision=%s terminated=%v", c.Decision, out.Data.Terminated)
	}
	if _, ok := s.cases.Get(c.ID); !ok {
		t.Fatalf("crisis case must be persisted")
	}
	if s.evidence.Count() < 1 {
		t.Fatalf("crisis evidence digest must be recorded")
	}
}

// 非内部调用方（网关之外）不能直接写入危机工单。
func TestCrisisIntakeRejectsNonInternalCaller(t *testing.T) {
	s := New()
	rec := httptest.NewRecorder()
	s.crisisIntake(rec, httptest.NewRequest(http.MethodPost, "/internal/safety/crisis", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-internal caller must be rejected, got %d", rec.Code)
	}
}

func asInternal(method, target, body string) *http.Request {
	req := httptest.NewRequest(method, target, nil)
	if body != "" {
		req.Body = io.NopCloser(strings.NewReader(body))
	}
	req.Header.Set("X-Internal-Token", shared.InternalToken())
	return req
}
