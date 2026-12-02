package session

import (
	"net/http"
	"strings"
	"testing"

	"liveplatform/internal/shared"
)

func TestConsentPolicyIsStableAndExplicit(t *testing.T) {
	s := New()
	rec, env := doJSON(t, s.consentPolicy, http.MethodGet, "/api/v1/consents/policy",
		"usr_u", "user", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("policy failed: %d %s", rec.Code, rec.Body.String())
	}
	p, ok := env.Data.(map[string]any)
	if !ok || p["version"] != ConsentVersion || p["content_hash"] != consentHash() {
		t.Fatalf("policy mismatch: %s", rec.Body.String())
	}
	text, _ := p["text"].(string)
	if text == "" || len([]rune(text)) < 100 {
		t.Fatal("consent text must be substantive")
	}
	if p["required_before"] != "session.start / call.answer" {
		t.Fatalf("missing explicit gate declaration: %+v", p)
	}
}

func TestMaterialsAreModeratedAndHiddenFromPeer(t *testing.T) {
	s := New()
	s.sessions.Put(createdSession("ses_mat"))

	rec, env := doJSON(t, s.postMaterial, http.MethodPost, "/api/v1/sessions/ses_mat/materials",
		"usr_u", "user", `{"title":"问题清单","body":"我们加微信私下转账吧"}`, "ses_mat")
	if rec.Code != http.StatusCreated {
		t.Fatalf("post material failed: %d %s", rec.Code, rec.Body.String())
	}
	data := env.Data.(map[string]any)
	if data["blocked"] != true {
		t.Fatalf("high-risk material should be blocked: %s", rec.Body.String())
	}

	// 对端只看到占位说明，不能看到被拦截的原文。
	rec, env = doJSON(t, s.listMaterials, http.MethodGet, "/api/v1/sessions/ses_mat/materials",
		"usr_p", "provider", "", "ses_mat")
	if rec.Code != http.StatusOK {
		t.Fatalf("list materials failed: %d", rec.Code)
	}
	items := env.Data.(map[string]any)["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("expected one material, got %d", len(items))
	}
	m := items[0].(map[string]any)
	if m["state"] != "blocked" || m["body"] == "我们加微信私下转账吧" {
		t.Fatalf("blocked original leaked to peer: %+v", m)
	}

	// 正常资料正常投递。
	rec, _ = doJSON(t, s.postMaterial, http.MethodPost, "/api/v1/sessions/ses_mat/materials",
		"usr_p", "provider", `{"title":"课前提纲","body":"先复习第三章的时态用法"}`, "ses_mat")
	if rec.Code != http.StatusCreated {
		t.Fatalf("normal material rejected: %d %s", rec.Code, rec.Body.String())
	}
}

func TestSummaryOnlyProviderAfterSessionEnds(t *testing.T) {
	s := New()
	s.sessions.Put(createdSession("ses_sum"))

	rec, _ := doJSON(t, s.putSummary, http.MethodPost, "/api/v1/sessions/ses_sum/summary",
		"usr_u", "user", `{"content":"越权填写"}`, "ses_sum")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("user must not write summary, got %d", rec.Code)
	}
	rec, _ = doJSON(t, s.putSummary, http.MethodPost, "/api/v1/sessions/ses_sum/summary",
		"usr_p", "provider", `{"content":"未结束不可写"}`, "ses_sum")
	if rec.Code != http.StatusConflict {
		t.Fatalf("summary before end must be rejected, got %d", rec.Code)
	}

	sess, _ := s.sessions.Get("ses_sum")
	sess.State = "ended"
	s.sessions.Put(sess)
	rec, env := doJSON(t, s.putSummary, http.MethodPost, "/api/v1/sessions/ses_sum/summary",
		"usr_p", "provider", `{"content":"本次讲解了时态与从句","follow_up":"课后完成练习三"}`, "ses_sum")
	if rec.Code != http.StatusOK {
		t.Fatalf("provider summary failed: %d %s", rec.Code, rec.Body.String())
	}
	if env.Data.(map[string]any)["blocked"] != false {
		t.Fatal("normal summary should be approved")
	}

	// 覆盖写：一个会话只保留一份小结，不形成多余留痕。
	doJSON(t, s.putSummary, http.MethodPost, "/api/v1/sessions/ses_sum/summary",
		"usr_p", "provider", `{"content":"修订后的小结","follow_up":""}`, "ses_sum")
	if n := s.summaries.Count(); n != 1 {
		t.Fatalf("summary must be upserted, got %d records", n)
	}
	rec, env = doJSON(t, s.getSummary, http.MethodGet, "/api/v1/sessions/ses_sum/summary",
		"usr_u", "user", "", "ses_sum")
	if rec.Code != http.StatusOK || env.Data.(map[string]any)["found"] != true {
		t.Fatalf("user should see the summary: %d %s", rec.Code, rec.Body.String())
	}
}

func TestConsentCannotBeSignedByAnotherUser(t *testing.T) {
	s := New()
	s.sessions.Put(createdSession("ses_own"))
	rec, _ := doJSON(t, s.signConsent, http.MethodPost, "/api/v1/sessions/ses_own/consent",
		"usr_stranger", "user", `{"agreed":true}`, "ses_own")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("foreign consent must be rejected, got %d", rec.Code)
	}
	if s.consents.Count() != 0 {
		t.Fatal("rejected consent must not be stored")
	}
	_ = shared.Now()
}

// v2 垂类条款：非医疗声明、危机热线与试穿边界必须写入知情同意书。
func TestConsentCoversVerticalClauses(t *testing.T) {
	for _, want := range []string{"非医疗声明", "12356", "试穿边界", "外穿服饰", "不录制"} {
		if !strings.Contains(ConsentText, want) {
			t.Fatalf("consent text missing required clause %q", want)
		}
	}
}
