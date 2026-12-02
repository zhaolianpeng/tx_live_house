package risk

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"liveplatform/internal/shared"
)

func decodeEnvelope(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var env struct {
		Code int            `json:"code"`
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("invalid envelope: %v body=%s", err, rec.Body.String())
	}
	if env.Code != 0 {
		t.Fatalf("unexpected code %d: %s", env.Code, rec.Body.String())
	}
	return env.Data
}

func verifyChain(t *testing.T, s *Service) map[string]any {
	t.Helper()
	rec := httptest.NewRecorder()
	s.verifyAudit(rec, httptest.NewRequest(http.MethodGet, "/api/v1/risk/audit-verify", nil))
	return decodeEnvelope(t, rec)
}

func TestAuditChainVerifies(t *testing.T) {
	s := New()
	s.writeAudit("admin", "provider.review", "prv_1", "approve")
	s.writeAudit("safety-svc", "safety.terminate", "ses_1", "涉黄低俗")
	s.writeAudit("user", "session.create", "ses_2", "minutes=15")

	data := verifyChain(t, s)
	if data["valid"] != true || data["checked"].(float64) != 3 {
		t.Fatalf("chain should be valid with 3 entries: %+v", data)
	}
	if data["head_hash"] == "" {
		t.Fatal("missing head hash")
	}
}

func TestAuditChainDetectsTampering(t *testing.T) {
	s := New()
	s.writeAudit("admin", "user.ban", "usr_1", "spam")
	s.writeAudit("admin", "user.unban", "usr_1", "appeal approved")

	logs := s.audits.List()
	for _, l := range logs {
		if l.Seq == 1 {
			l.Payload = "tampered-payload"
			s.audits.Put(l)
		}
	}
	data := verifyChain(t, s)
	if data["valid"] != false {
		t.Fatalf("tampered record not detected: %+v", data)
	}
}

func TestAuditChainDetectsDeletion(t *testing.T) {
	s := New()
	s.writeAudit("a", "act1", "t1", "p1")
	s.writeAudit("b", "act2", "t2", "p2")
	s.writeAudit("c", "act3", "t3", "p3")
	for _, l := range s.audits.List() {
		if l.Seq == 2 {
			s.audits.Delete(l.ID)
		}
	}
	data := verifyChain(t, s)
	if data["valid"] != false {
		t.Fatalf("deleted record not detected: %+v", data)
	}
}

func TestAuditChainSurvivesRestartLikeState(t *testing.T) {
	s := New()
	s.writeAudit("a", "act1", "t1", "p1")
	// 模拟进程重启：仅保留持久化数据，内存中的 lastHash 丢失。
	restored := New()
	restored.audits = s.audits
	restored.writeAudit("b", "act2", "t2", "p2")
	data := verifyChain(t, restored)
	if data["valid"] != true || data["checked"].(float64) != 2 {
		t.Fatalf("chain head not restored: %+v", data)
	}
}

func TestDefaultRulesAreComplianceOriented(t *testing.T) {
	s := New()
	rules := s.rules.List()
	if len(rules) < 5 {
		t.Fatalf("expected compliance rules, got %d", len(rules))
	}
	found := false
	for _, r := range rules {
		if r.ID == "rule_kyc" && r.Action == "deny" && r.Enabled {
			found = true
		}
	}
	if !found {
		t.Fatal("KYC deny rule missing or disabled")
	}
}

func TestHashChainHelper(t *testing.T) {
	if shared.HashChain("a", "b") == shared.HashChain("b", "a") {
		t.Fatal("hash chain must be order sensitive")
	}
}
