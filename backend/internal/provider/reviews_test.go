package provider

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"liveplatform/internal/shared"
)

func asRole(method, path, uid, role, body string) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("X-Gateway", "1")
	r.Header.Set("X-User-ID", uid)
	r.Header.Set("X-User-Role", role)
	r.Header.Set("Content-Type", "application/json")
	return r
}

// httptest.NewRequest 不会填充 PathValue（由 ServeMux 路由时设置），直接调 handler 需手动注入。
func withID(r *http.Request, id string) *http.Request {
	r.SetPathValue("id", id)
	return r
}

func TestCreateReviewRequiresUserRole(t *testing.T) {
	s := New()
	for _, role := range []string{"provider", "admin"} {
		rec := httptest.NewRecorder()
		s.createReview(rec, asRole(http.MethodPost, "/api/v1/reviews", "usr_x", role,
			`{"session_id":"ses_1","rating":5}`))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("role %q must not create review, got %d", role, rec.Code)
		}
	}
	if s.reviews.Count() != 0 {
		t.Fatalf("forbidden review must not be stored")
	}
}

func TestListReviewsOnlyExposesApproved(t *testing.T) {
	s := New()
	for _, rv := range []shared.Review{
		{ID: "rev_p", ProviderID: "prv_001", Rating: 1, State: "pending", Comment: "待审"},
		{ID: "rev_a", ProviderID: "prv_001", Rating: 5, State: "approved", Comment: "讲解清晰"},
		{ID: "rev_r", ProviderID: "prv_001", Rating: 2, State: "rejected", Comment: "违规"},
	} {
		s.reviews.Put(rv)
	}
	rec := httptest.NewRecorder()
	s.listReviews(rec, asRole(http.MethodGet, "/api/v1/reviews", "", "", ""))
	var out struct {
		Data struct {
			Items []shared.Review `json:"items"`
			Total int             `json:"total"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("bad response: %v", err)
	}
	if out.Data.Total != 1 || len(out.Data.Items) != 1 || out.Data.Items[0].ID != "rev_a" {
		t.Fatalf("only approved review may be public: %+v", out.Data)
	}
}

func TestPendingReviewsRequiresAdmin(t *testing.T) {
	s := New()
	user := httptest.NewRecorder()
	s.pendingReviews(user, asRole(http.MethodGet, "/api/v1/reviews/pending", "usr_u", "user", ""))
	if user.Code != http.StatusForbidden {
		t.Fatalf("user must not read pending reviews, got %d", user.Code)
	}
	admin := httptest.NewRecorder()
	s.pendingReviews(admin, asRole(http.MethodGet, "/api/v1/reviews/pending", "usr_admin", "admin", ""))
	if admin.Code != http.StatusOK {
		t.Fatalf("admin must read pending reviews, got %d", admin.Code)
	}
}

func TestModerateReviewApprovesAndRecomputesRating(t *testing.T) {
	s := New()
	s.reviews.Put(shared.Review{ID: "rev_1", ProviderID: "prv_001", Rating: 5, State: "pending", CreatedAt: shared.Now()})
	s.reviews.Put(shared.Review{ID: "rev_2", ProviderID: "prv_001", Rating: 3, State: "pending", CreatedAt: shared.Now()})
	s.reviews.Put(shared.Review{ID: "rev_3", ProviderID: "prv_001", Rating: 1, State: "rejected", CreatedAt: shared.Now()})

	for _, id := range []string{"rev_1", "rev_2"} {
		rec := httptest.NewRecorder()
		req := withID(asRole(http.MethodPost, "/api/v1/reviews/"+id+"/moderate",
			"usr_admin", "admin", `{"decision":"approve","reason":"合规"}`), id)
		s.moderateReview(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("approve %s failed: %s", id, rec.Body.String())
		}
	}
	p, ok := s.providers.Get("prv_001")
	if !ok || p.Rating != 4.0 {
		t.Fatalf("rating must be mean of approved reviews only (4.0), got %+v", p.Rating)
	}
}

func TestModerateReviewCannotBeProcessedTwice(t *testing.T) {
	s := New()
	s.reviews.Put(shared.Review{ID: "rev_9", ProviderID: "prv_002", Rating: 4, State: "pending", CreatedAt: shared.Now()})
	first := httptest.NewRecorder()
	s.moderateReview(first, withID(asRole(http.MethodPost, "/api/v1/reviews/rev_9/moderate",
		"usr_admin", "admin", `{"decision":"approve"}`), "rev_9"))
	if first.Code != http.StatusOK {
		t.Fatalf("first moderation failed: %s", first.Body.String())
	}
	second := httptest.NewRecorder()
	s.moderateReview(second, withID(asRole(http.MethodPost, "/api/v1/reviews/rev_9/moderate",
		"usr_admin", "admin", `{"decision":"reject"}`), "rev_9"))
	if second.Code != http.StatusConflict {
		t.Fatalf("repeated moderation must be 409, got %d", second.Code)
	}
	rv, _ := s.reviews.Get("rev_9")
	if rv.State != "approved" {
		t.Fatalf("state must remain approved, got %s", rv.State)
	}
	// 重复「通过」同样必须拒绝，避免评分被反复重算、审计被重复写入。
	third := httptest.NewRecorder()
	s.moderateReview(third, withID(asRole(http.MethodPost, "/api/v1/reviews/rev_9/moderate",
		"usr_admin", "admin", `{"decision":"approve"}`), "rev_9"))
	if third.Code != http.StatusConflict {
		t.Fatalf("repeated approve must be 409, got %d", third.Code)
	}
}

func TestModerateReviewRequiresAdminRole(t *testing.T) {
	s := New()
	s.reviews.Put(shared.Review{ID: "rev_8", ProviderID: "prv_002", Rating: 4, State: "pending", CreatedAt: shared.Now()})
	rec := httptest.NewRecorder()
	s.moderateReview(rec, withID(asRole(http.MethodPost, "/api/v1/reviews/rev_8/moderate",
		"usr_u", "user", `{"decision":"approve"}`), "rev_8"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("user must not moderate reviews, got %d", rec.Code)
	}
}
