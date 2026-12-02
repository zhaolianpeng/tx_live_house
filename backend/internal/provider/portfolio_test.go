package provider

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"liveplatform/internal/shared"
)

// TestPortfolioSubmitLifecycle 覆盖：提交（默认 pending）→ 管理员审核 approve →
// 公开端点仅暴露 approved → 重复审核被拒。
func TestPortfolioSubmitLifecycle(t *testing.T) {
	s := New()
	// usr_provider_demo 拥有 approved 档案 prv_001。
	rec := httptest.NewRecorder()
	s.createPortfolio(rec, asRole(http.MethodPost, "/api/v1/portfolios", "usr_provider_demo", "provider",
		`{"provider_id":"prv_001","title":"通勤衣橱瘦身案例","summary":"以基础款重组完成两周通勤搭配，减少冗余购入。","tags":["通勤","基础款"]}`))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create portfolio failed: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Data struct {
			Portfolio shared.Portfolio `json:"portfolio"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("bad response: %v", err)
	}
	pfo := out.Data.Portfolio
	if pfo.State != "pending" {
		t.Fatalf("new portfolio must be pending, got %s", pfo.State)
	}

	// 未审核前：公开列表不含该案例。
	pub := httptest.NewRecorder()
	s.publicPortfolio(pub, withID(asRole(http.MethodGet, "/api/v1/providers/prv_001/portfolio", "", "", ""), "prv_001"))
	var pubOut struct {
		Data struct {
			Total int `json:"total"`
		} `json:"data"`
	}
	_ = json.Unmarshal(pub.Body.Bytes(), &pubOut)
	if pubOut.Data.Total != 0 {
		t.Fatalf("pending portfolio must not be public, got %d", pubOut.Data.Total)
	}

	// internal 审核通过后公开（须带 X-Internal-Token）。
	ok := httptest.NewRecorder()
	internalReq := withID(asRole(http.MethodPost, "/internal/portfolios/"+pfo.ID+"/review",
		"usr_admin", "admin", `{"decision":"approve","reason":"去标识化合规"}`), pfo.ID)
	internalReq.Header.Set("X-Internal-Token", shared.InternalToken())
	s.internalPortfolioReview(ok, internalReq)
	if ok.Code != http.StatusOK {
		t.Fatalf("review failed: %d %s", ok.Code, ok.Body.String())
	}
	pub2 := httptest.NewRecorder()
	s.publicPortfolio(pub2, withID(asRole(http.MethodGet, "/api/v1/providers/prv_001/portfolio", "", "", ""), "prv_001"))
	var pubOut2 struct {
		Data struct {
			Total int                `json:"total"`
			Items []shared.Portfolio `json:"items"`
		} `json:"data"`
	}
	_ = json.Unmarshal(pub2.Body.Bytes(), &pubOut2)
	if pubOut2.Data.Total != 1 || pubOut2.Data.Items[0].ID != pfo.ID {
		t.Fatalf("approved portfolio must be public: %+v", pubOut2.Data)
	}

	// 重复审核必须 409。
	dupReq := withID(asRole(http.MethodPost, "/internal/portfolios/"+pfo.ID+"/review",
		"usr_admin", "admin", `{"decision":"reject"}`), pfo.ID)
	dupReq.Header.Set("X-Internal-Token", shared.InternalToken())
	dup := httptest.NewRecorder()
	s.internalPortfolioReview(dup, dupReq)
	if dup.Code != http.StatusConflict {
		t.Fatalf("repeated review must be 409, got %d", dup.Code)
	}
}

func TestPortfolioRequiresApprovedProfileAndProviderRole(t *testing.T) {
	s := New()
	// 用户角色不得发布。
	userRole := httptest.NewRecorder()
	s.createPortfolio(userRole, asRole(http.MethodPost, "/api/v1/portfolios", "usr_provider_demo", "user",
		`{"provider_id":"prv_001","title":"x","summary":"y"}`))
	if userRole.Code != http.StatusForbidden {
		t.Fatalf("user must not create portfolio, got %d", userRole.Code)
	}
	// 无 approved 档案的 provider（usr_demo 只有 pending 的 prv_003）不得发布。
	noProfile := httptest.NewRecorder()
	s.createPortfolio(noProfile, asRole(http.MethodPost, "/api/v1/portfolios", "usr_demo", "provider",
		`{"provider_id":"prv_001","title":"x","summary":"y"}`))
	if noProfile.Code != http.StatusForbidden {
		t.Fatalf("provider without approved profile must be 403, got %d", noProfile.Code)
	}
	if s.portfolios.Count() != 0 {
		t.Fatalf("rejected submissions must not be stored")
	}
}

func TestPortfolioIdentifiableContentRejected(t *testing.T) {
	s := New()
	for _, body := range []string{
		`{"title":"联系方式","summary":"想咨询可以加我 13800138000 详聊"}`, // 手机号形态
		`{"title":"引流","summary":"更多案例看微信号 style-demo"}`,      // 微信号引导
		`{"title":"违规","summary":"加我领取赌博网站注册红包送彩金大礼包"}`,       // 内容安全
	} {
		rec := httptest.NewRecorder()
		s.createPortfolio(rec, asRole(http.MethodPost, "/api/v1/portfolios", "usr_provider_demo", "provider", body))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("identifiable / risky portfolio must be rejected, got %d: %s", rec.Code, body)
		}
	}
	if s.portfolios.Count() != 0 {
		t.Fatalf("rejected portfolios must not be stored")
	}
}

func TestPortfolioRemoveOnlyByOwner(t *testing.T) {
	s := New()
	s.portfolios.Put(shared.Portfolio{ID: "pfo_x", ProviderID: "prv_001", Title: "t", Summary: "s", State: "approved", CreatedAt: shared.Now()})
	// 其他 provider 不得删除。
	other := httptest.NewRecorder()
	s.removePortfolio(other, withID(asRole(http.MethodPost, "/api/v1/portfolios/pfo_x/remove", "usr_other", "provider", "{}"), "pfo_x"))
	if other.Code != http.StatusForbidden {
		t.Fatalf("non-owner remove must be 403, got %d", other.Code)
	}
	// 本人可删除。
	mine := httptest.NewRecorder()
	s.removePortfolio(mine, withID(asRole(http.MethodPost, "/api/v1/portfolios/pfo_x/remove", "usr_provider_demo", "provider", "{}"), "pfo_x"))
	if mine.Code != http.StatusOK {
		t.Fatalf("owner remove failed: %d %s", mine.Code, mine.Body.String())
	}
	if _, exists := s.portfolios.Get("pfo_x"); exists {
		t.Fatalf("portfolio must be deleted")
	}
}

func TestInternalPortfolioEndpointsRejectExternalCallers(t *testing.T) {
	s := New()
	s.portfolios.Put(shared.Portfolio{ID: "pfo_p", ProviderID: "prv_001", Title: "t", Summary: "s", State: "pending", CreatedAt: shared.Now()})
	// 不带 X-Internal-Token 的请求视为外部，必须 403。
	external := httptest.NewRecorder()
	s.internalPortfolioReview(external, withID(asRole(http.MethodPost, "/internal/portfolios/pfo_p/review", "usr_admin", "admin", `{"decision":"approve"}`), "pfo_p"))
	if external.Code != http.StatusForbidden {
		t.Fatalf("external caller must be 403, got %d", external.Code)
	}
}
