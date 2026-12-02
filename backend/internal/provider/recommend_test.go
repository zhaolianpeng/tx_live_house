package provider

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"liveplatform/internal/shared"
)

func recommendReq(uid, role, body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/api/v1/providers/recommend", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if uid != "" {
		r.Header.Set("X-Gateway", "1")
		r.Header.Set("X-User-ID", uid)
		r.Header.Set("X-User-Role", role)
	}
	return r
}

func TestRankProvidersThemeBeatsPopularity(t *testing.T) {
	all := []shared.Provider{
		{ID: "p_hot", DisplayName: "热门顾问", Category: "emotion", ReviewStatus: "approved",
			Bio: "情绪支持", Rating: 5, TotalSessions: 900, Online: true},
		{ID: "p_fit", DisplayName: "睡眠倾听", Category: "emotion", ReviewStatus: "approved",
			Bio: "睡眠困扰与入睡陪伴，非医疗", Rating: 4.6, TotalSessions: 3},
		{ID: "p_pending", DisplayName: "未审核睡眠", Category: "emotion", ReviewStatus: "pending",
			Bio: "睡眠", Rating: 5},
		{ID: "p_other", DisplayName: "穿搭", Category: "styling", ReviewStatus: "approved", Bio: "睡眠"},
	}
	got := rankProviders(all, nil, recommendIn{Category: "emotion", Topics: []string{"sleep"}})
	if len(got) != 2 {
		t.Fatalf("只保留已审核且同类目，实际 %d", len(got))
	}
	if got[0].Provider.ID != "p_fit" {
		t.Fatalf("主题匹配应压过人气，第一应是 %s，实际 %s", "p_fit", got[0].Provider.ID)
	}
	if !strings.Contains(strings.Join(got[0].Reasons, "|"), "睡眠困扰") {
		t.Fatalf("推荐理由应可解释：%v", got[0].Reasons)
	}
}

func TestRankProvidersUsesApprovedPortfolioOnly(t *testing.T) {
	all := []shared.Provider{{ID: "p1", DisplayName: "普通顾问", Category: "styling",
		ReviewStatus: "approved", Bio: "服饰搭配"}}
	pf := []shared.Portfolio{
		{ProviderID: "p1", State: "pending", Tags: []string{"通勤"}},
		{ProviderID: "p1", State: "approved", Tags: []string{"通勤"}},
	}
	with := rankProviders(all, pf, recommendIn{Category: "styling", Topics: []string{"commute"}})
	without := rankProviders(all, nil, recommendIn{Category: "styling", Topics: []string{"commute"}})
	if with[0].Score <= without[0].Score {
		t.Fatalf("已审案例应加分：with=%d without=%d", with[0].Score, without[0].Score)
	}
}

func TestRecommendEndpointGuards(t *testing.T) {
	s := New()
	for _, tc := range []struct {
		name, body string
		want       int
	}{
		{"非法类目", `{"category":"companion"}`, 400},
		{"描述超长", `{"category":"emotion","need_text":"` + strings.Repeat("睡", 201) + `"}`, 400},
		{"导流描述", `{"category":"emotion","need_text":"加微信私下聊"}`, 400},
		{"非法主题", `{"category":"emotion","topics":["dating"]}`, 400},
		{"非穿搭带衣橱", `{"category":"emotion","wardrobe_categories":["top"]}`, 400},
		{"情绪分越界", `{"category":"emotion","mood":9}`, 400},
	} {
		rec := httptest.NewRecorder()
		s.recommend(rec, recommendReq("usr_u", "user", tc.body))
		if rec.Code != tc.want {
			t.Errorf("%s = %d, want %d (%s)", tc.name, rec.Code, tc.want, rec.Body.String())
		}
	}
	rec := httptest.NewRecorder()
	s.recommend(rec, recommendReq("", "", `{"category":"emotion"}`))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("未登录应 401，实际 %d", rec.Code)
	}
}

func TestRecommendLowMoodAddsCareHint(t *testing.T) {
	s := New()
	rec := httptest.NewRecorder()
	s.recommend(rec, recommendReq("usr_u", "user",
		`{"category":"emotion","need_text":"最近睡不着，压力很大","mood":1,"limit":2}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("recommend = %d %s", rec.Code, rec.Body.String())
	}
	var env shared.Envelope
	_ = json.Unmarshal(rec.Body.Bytes(), &env)
	data, _ := env.Data.(map[string]any)
	care, ok := data["care"].(map[string]any)
	if !ok || care["hotline"] != "12356" {
		t.Fatalf("低分应返回 12356 关怀提示：%v", data["care"])
	}
	compliance, _ := data["compliance"].(map[string]any)
	if compliance["no_consumption_ranking"] != true || compliance["no_appearance_or_gender"] != true {
		t.Fatalf("合规口径缺失：%v", compliance)
	}
	items, _ := data["items"].([]any)
	if len(items) > 2 {
		t.Fatalf("limit=2 应最多两条，实际 %d", len(items))
	}
}
