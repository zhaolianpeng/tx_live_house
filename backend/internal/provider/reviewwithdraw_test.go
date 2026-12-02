package provider

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.54 评价的撤回与删除（删除权在 UGC 内容上的落地）。
//
// 钉住四件事：
//  1. **归属与登录态**——只能删本人的，匿名/他人一律拒绝；
//  2. **删除即重算**——approved 撤回后评分与条数同步重算；
//     该服务者的评价被删光时评分显式清零（评分必须来自真实存在的评价，
//     不能残留删除前的旧值）；
//  3. **状态机与幂等**——pending 撤回不影响评分（本来没计入）；重复删除
//     幂等 200 already=true；
//  4. **删评不洗白**——withdrawn 的近期满分仍被刷分识别统计，
//     「删掉差评/嫌疑评价再刷一条」不能重置历史。
// ---------------------------------------------------------------------------

func TestWithdrawReviewOwnership(t *testing.T) {
	s := New()
	s.reviews.Put(shared.Review{ID: "rev_w", UserID: "usr_owner", ProviderID: "prv_001",
		Rating: 5, State: "approved", CreatedAt: shared.Now()})

	// 匿名不可删除。
	rec := httptest.NewRecorder()
	s.withdrawReview(rec, withID(httptest.NewRequest(http.MethodPost, "/api/v1/reviews/rev_w/withdraw", nil), "rev_w"))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("匿名撤回应 401，实际 %d", rec.Code)
	}
	// 他人不可删除。
	rec = httptest.NewRecorder()
	s.withdrawReview(rec, withID(asRole(http.MethodPost, "/api/v1/reviews/rev_w/withdraw",
		"usr_other", "user", ""), "rev_w"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("他人撤回应 403，实际 %d", rec.Code)
	}
	// 本人可删除。
	rec = httptest.NewRecorder()
	s.withdrawReview(rec, withID(asRole(http.MethodPost, "/api/v1/reviews/rev_w/withdraw",
		"usr_owner", "user", ""), "rev_w"))
	if rec.Code != http.StatusOK {
		t.Fatalf("本人撤回应 200，实际 %d", rec.Code)
	}
}

func TestWithdrawApprovedRecomputesRating(t *testing.T) {
	s := New()
	s.reviews.Put(shared.Review{ID: "rev_a", UserID: "usr_1", ProviderID: "prv_001",
		Rating: 5, State: "approved", CreatedAt: shared.Now()})
	s.reviews.Put(shared.Review{ID: "rev_b", UserID: "usr_2", ProviderID: "prv_001",
		Rating: 3, State: "approved", CreatedAt: shared.Now()})
	s.recomputeRating("prv_001")
	p, _ := s.providers.Get("prv_001")
	if p.Rating != 4.0 || p.RatingCount != 2 {
		t.Fatalf("撤回前应为 4.0/2，实际 %.2f/%d", p.Rating, p.RatingCount)
	}

	// 删一条：评分与条数立即重算（5、3 → 3.0/1）。
	rec := httptest.NewRecorder()
	s.withdrawReview(rec, withID(asRole(http.MethodPost, "/api/v1/reviews/rev_a/withdraw",
		"usr_1", "user", ""), "rev_a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("撤回应 200，实际 %d", rec.Code)
	}
	p, _ = s.providers.Get("prv_001")
	if p.Rating != 3.0 || p.RatingCount != 1 {
		t.Fatalf("撤回后评分应重算为 3.0/1，实际 %.2f/%d", p.Rating, p.RatingCount)
	}

	// 删光：评分显式清零——评分必须来自真实存在的评价，不能残留旧值。
	rec = httptest.NewRecorder()
	s.withdrawReview(rec, withID(asRole(http.MethodPost, "/api/v1/reviews/rev_b/withdraw",
		"usr_2", "user", ""), "rev_b"))
	if rec.Code != http.StatusOK {
		t.Fatalf("撤回应 200，实际 %d", rec.Code)
	}
	p, _ = s.providers.Get("prv_001")
	if p.Rating != 0 || p.RatingCount != 0 {
		t.Fatalf("评价删光后评分应清零，实际 %.2f/%d", p.Rating, p.RatingCount)
	}

	// 公开列表不再出现；本体软删保留（刷分识别仍统计）。
	rec = httptest.NewRecorder()
	s.listReviews(rec, asRole(http.MethodGet, "/api/v1/reviews", "", "", ""))
	if strings.Contains(rec.Body.String(), `"id":"rev_a"`) {
		t.Fatalf("公开列表不应含已撤回评价：%s", rec.Body.String())
	}
	rv, ok := s.reviews.Get("rev_a")
	if !ok || rv.State != "withdrawn" || rv.WithdrawnAt == "" {
		t.Fatalf("本体应软删保留且带时间戳：%+v ok=%v", rv, ok)
	}
}

func TestWithdrawPendingAndIdempotent(t *testing.T) {
	s := New()
	s.reviews.Put(shared.Review{ID: "rev_p", UserID: "usr_3", ProviderID: "prv_002",
		Rating: 4, State: "pending", CreatedAt: shared.Now()})

	// pending 撤回：不影响评分（本来就没计入）。
	rec := httptest.NewRecorder()
	s.withdrawReview(rec, withID(asRole(http.MethodPost, "/api/v1/reviews/rev_p/withdraw",
		"usr_3", "user", ""), "rev_p"))
	if rec.Code != http.StatusOK {
		t.Fatalf("pending 撤回应 200，实际 %d", rec.Code)
	}
	if p, ok := s.providers.Get("prv_002"); ok && p.RatingCount != 0 {
		t.Fatalf("pending 撤回不应影响评分：%+v", p)
	}

	// 重复删除幂等：200 already=true，不重复写状态。
	rec = httptest.NewRecorder()
	s.withdrawReview(rec, withID(asRole(http.MethodPost, "/api/v1/reviews/rev_p/withdraw",
		"usr_3", "user", ""), "rev_p"))
	if rec.Code != http.StatusOK {
		t.Fatalf("重复删除应幂等 200，实际 %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"already":true`) {
		t.Fatalf("幂等响应应带 already=true：%s", rec.Body.String())
	}

	// 待审队列不再包含已撤回评价。
	rec = httptest.NewRecorder()
	s.pendingReviews(rec, asRole(http.MethodGet, "/api/v1/reviews/pending", "usr_admin", "admin", ""))
	if strings.Contains(rec.Body.String(), "rev_p") {
		t.Fatalf("待审队列不应含已撤回评价：%s", rec.Body.String())
	}
}

func TestWithdrawnKeepsSuspectSignals(t *testing.T) {
	s := New()
	recent := time.Now().AddDate(0, 0, -3).Format(time.RFC3339)
	// 两条近期满分已被用户撤回——「删评重刷」不能洗白历史。
	s.reviews.Put(shared.Review{ID: "rev_w1", UserID: "usr_burst", ProviderID: "prv_b",
		Rating: 5, State: "withdrawn", CreatedAt: recent, WithdrawnAt: recent})
	s.reviews.Put(shared.Review{ID: "rev_w2", UserID: "usr_burst", ProviderID: "prv_b",
		Rating: 5, State: "withdrawn", CreatedAt: recent, WithdrawnAt: recent})
	hit, why := s.reviewSuspectSignals("usr_burst", shared.Session{ProviderID: "prv_b", BilledMinutes: 20}, 5)
	if !hit || why != "suspect:recent-top-rating-burst" {
		t.Fatalf("撤回后的近期满分仍应计入密集信号（防删评重刷），实际 %v %q", hit, why)
	}
}
