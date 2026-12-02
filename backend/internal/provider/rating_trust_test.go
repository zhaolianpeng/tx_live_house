package provider

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.46 评分可信度（防刷分）。
//
// 评价必须绑定真实会话，但刷分的最廉价形态是「花一两分钟开会话打 5 星」，
// 而评分直接驱动大厅默认排序、min_rating 过滤与推荐加权——朴素均值下
// 两条刷分就能改写整排竞争位次。本组测试钉住三件事：
//  1. **贝叶斯平滑**：样本少时评分向全站均值收缩，2 条刷分撑不起虚高 5.0；
//  2. **嫌疑识别**：短会话满分与密集满分只打标不拦截（处置权在人工审核）；
//  3. **队列优先级**：嫌疑评价在待审队列排在前面，审核员先看高风险的。
// ---------------------------------------------------------------------------

func TestRatingBayesianSmoothing(t *testing.T) {
	s := New()
	s.providers.Put(shared.Provider{ID: "prv_tiny", UserID: "usr_p1", DisplayName: "小样本", Category: "styling",
		ReviewStatus: "approved", Rating: 0})
	s.providers.Put(shared.Provider{ID: "prv_real", UserID: "usr_p2", DisplayName: "真实样本", Category: "styling",
		ReviewStatus: "approved", Rating: 0})

	// 全站锚点：另一个服务者 10 条真实 4 星（全站均值被拉到接近 4）。
	for i := 0; i < 10; i++ {
		s.reviews.Put(shared.Review{ID: shared.NewID("rev"), ProviderID: "prv_real",
			UserID: "usr_u" + string(rune('a'+i)), Rating: 4, State: "approved", CreatedAt: shared.Now()})
	}
	// 刷分者：2 条 5 星（朴素均值 = 5.0）。
	for i := 0; i < 2; i++ {
		s.reviews.Put(shared.Review{ID: shared.NewID("rev"), ProviderID: "prv_tiny",
			UserID: "usr_s" + string(rune('a'+i)), Rating: 5, State: "approved", CreatedAt: shared.Now()})
	}

	s.recomputeRating("prv_real")
	s.recomputeRating("prv_tiny")

	real, _ := s.providers.Get("prv_real")
	tiny, _ := s.providers.Get("prv_tiny")

	// 2 条刷分不得把评分顶到 5.0：先验把 3/7 的权重交给全站均值（≈4），
	// 平滑值必须明显低于朴素均值，且低于「全站没有锚点时」的水平。
	if tiny.Rating >= 5.0 || tiny.Rating < 4.0 || tiny.Rating > 4.7 {
		t.Fatalf("2 条刷分应被平滑收缩（4.0~4.7 之间），实际 %.2f", tiny.Rating)
	}
	if tiny.RatingCount != 2 {
		t.Fatalf("评分条数应如实为 2，实际 %d", tiny.RatingCount)
	}
	// 10 条真实评价基本不受平滑影响（10/15 权重给真实均值 4）。
	if real.Rating < 4.0 || real.Rating > 4.6 {
		t.Fatalf("大样本评价应接近真实均值 4，实际 %.2f", real.Rating)
	}
	if real.RatingCount != 10 {
		t.Fatalf("评分条数应如实为 10，实际 %d", real.RatingCount)
	}

	// 大厅 min_rating 过滤吃的是平滑后的值：4.9 的过滤门槛能挡住刷分者。
	// （list 的排序/过滤直接读 Provider.Rating，这里断言平滑值已写回。）
	if tiny.Rating >= 4.9 {
		t.Fatal("平滑后的评分不应通过 min_rating>=4.9 的高门槛——那是刷分的目的")
	}
}

func TestReviewSuspectSignals(t *testing.T) {
	s := New()
	threeDaysAgo := time.Now().AddDate(0, 0, -3).Format(time.RFC3339)
	tenDaysAgo := time.Now().AddDate(0, 0, -10).Format(time.RFC3339)

	// ① 短会话满分：最廉价的刷分形态（几块钱换一颗星，还能无限重复）。
	hit, why := s.reviewSuspectSignals("usr_x", shared.Session{BilledMinutes: 1}, 5)
	if !hit || why != "suspect:short-session-top-rating" {
		t.Fatalf("1 分钟会话打 5 星应命中嫌疑，实际 %v %q", hit, why)
	}
	// ② 长会话满分：真实用户「体验极好」的正常形态，不打标。
	if hit, _ := s.reviewSuspectSignals("usr_x", shared.Session{BilledMinutes: 30}, 5); hit {
		t.Fatal("30 分钟会话打 5 星不应命中短会话信号")
	}
	// ③ 短会话低分：差评不构成刷分激励（刷分者刷的是好评）。
	if hit, _ := s.reviewSuspectSignals("usr_y", shared.Session{BilledMinutes: 1}, 1); hit {
		t.Fatal("短会话差评不应命中嫌疑")
	}

	// ④ 密集满分：7 天内第 3 次对同一服务者打 5 星（前 2 条已存在）。
	s.reviews.Put(shared.Review{ID: "rev_r1", UserID: "usr_burst", ProviderID: "prv_b",
		Rating: 5, State: "approved", CreatedAt: threeDaysAgo})
	s.reviews.Put(shared.Review{ID: "rev_r2", UserID: "usr_burst", ProviderID: "prv_b",
		Rating: 5, State: "pending", CreatedAt: threeDaysAgo})
	hit, why = s.reviewSuspectSignals("usr_burst", shared.Session{ProviderID: "prv_b", BilledMinutes: 20}, 5)
	if !hit || why != "suspect:recent-top-rating-burst" {
		t.Fatalf("7 天内第 3 次满分应命中密集信号，实际 %v %q", hit, why)
	}
	// ⑤ 10 天前的旧评价不计入窗口。
	s.reviews.Put(shared.Review{ID: "rev_old", UserID: "usr_old", ProviderID: "prv_b",
		Rating: 5, State: "approved", CreatedAt: tenDaysAgo})
	if hit, _ := s.reviewSuspectSignals("usr_old", shared.Session{ProviderID: "prv_b", BilledMinutes: 20}, 5); hit {
		t.Fatal("窗口外的历史满分不应触发密集信号")
	}
	// ⑥ 4 星不构成「满分刷分」。
	if hit, _ := s.reviewSuspectSignals("usr_burst", shared.Session{ProviderID: "prv_b", BilledMinutes: 20}, 4); hit {
		t.Fatal("非满分评价不应命中密集信号")
	}
}

func TestPendingReviewsSuspectFirst(t *testing.T) {
	s := New()
	s.reviews.Put(shared.Review{ID: "rev_norm", ProviderID: "prv_x", Rating: 4,
		State: "pending", CreatedAt: shared.Now()})
	s.reviews.Put(shared.Review{ID: "rev_susp", ProviderID: "prv_x", Rating: 5,
		State: "pending", CreatedAt: shared.Now(), Suspect: true, SuspectReason: "suspect:short-session-top-rating"})

	rec := httptest.NewRecorder()
	s.pendingReviews(rec, asRole(http.MethodGet, "/api/v1/reviews/pending", "adm_1", "admin", ""))
	if rec.Code != 200 {
		t.Fatalf("pending 应 200，实际 %d", rec.Code)
	}
	var out struct {
		Data struct {
			Items []shared.Review `json:"items"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if len(out.Data.Items) != 2 {
		t.Fatalf("应返回 2 条待审，实际 %d", len(out.Data.Items))
	}
	if out.Data.Items[0].ID != "rev_susp" || !out.Data.Items[0].Suspect {
		t.Fatalf("嫌疑评价应排在队列首位，实际首条 %s", out.Data.Items[0].ID)
	}
}
