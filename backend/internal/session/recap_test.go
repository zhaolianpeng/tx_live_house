package session

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"liveplatform/internal/shared"
)

// v3.24：服务回顾（替代可回放的私密录屏）。
// 这一组只钉三件事：只能看自己的、被拦截的小结不出现、响应里没有媒体。

func asUser(method, path, uid, role, body string) *http.Request {
	req := httptest.NewRequest(method, path, nil)
	_ = body
	req.SetPathValue("id", pathID(path))
	req.Header.Set("X-Gateway", "1")
	req.Header.Set("X-User-ID", uid)
	req.Header.Set("X-User-Role", role)
	return req
}

func pathID(path string) string {
	const marker = "/sessions/"
	i := 0
	for j := 0; j+len(marker) <= len(path); j++ {
		if path[j:j+len(marker)] == marker {
			i = j + len(marker)
			break
		}
	}
	if i == 0 {
		return ""
	}
	rest := path[i:]
	for k := 0; k < len(rest); k++ {
		if rest[k] == '/' {
			return rest[:k]
		}
	}
	return rest
}

func seededRecapService() *Service {
	s := New()
	s.sessions.Put(shared.Session{
		ID: "ses_a", UserID: "usr_me", ProviderUserID: "usr_host", ProviderID: "prv_1",
		State: "ended", StartedAt: "2026-11-10T20:00:00+08:00", EndedAt: "2026-11-10T20:45:00+08:00",
		BilledMinutes: 45, AmountFen: 5400, CreatedAt: "2026-11-10T19:59:00+08:00",
	})
	s.sessions.Put(shared.Session{
		ID: "ses_b", UserID: "usr_other", ProviderUserID: "usr_host2", ProviderID: "prv_2",
		State: "ended", StartedAt: "2026-11-11T20:00:00+08:00", EndedAt: "2026-11-11T20:30:00+08:00",
		BilledMinutes: 30, AmountFen: 3600, CreatedAt: "2026-11-11T19:59:00+08:00",
	})
	s.summaries.Put(shared.SessionSummary{
		ID: "sm_ok", SessionID: "ses_a", AuthorID: "usr_host", Content: "搭配已给出两套方案",
		FollowUp: "下次带秋冬外套", State: "approved", CreatedAt: shared.Now(), UpdatedAt: shared.Now(),
	})
	s.summaries.Put(shared.SessionSummary{
		ID: "sm_bad", SessionID: "ses_a", AuthorID: "usr_host", Content: "违规内容",
		State: "blocked", ModerationReason: "命中规则", CreatedAt: shared.Now(), UpdatedAt: shared.Now(),
	})
	s.materials.Put(shared.SessionMaterial{
		ID: "mat_a", SessionID: "ses_a", FromUserID: "usr_me", Title: "通勤穿搭需求",
		Body: "正文不该出现在回顾页", State: "approved", CreatedAt: "2026-11-10T19:00:00+08:00",
	})
	s.moods.Put(shared.MoodCheck{
		ID: "mood_a", SessionID: "ses_a", UserID: "usr_me", Phase: "post",
		Mood: 4, Stress: 2, State: "approved", CreatedAt: "2026-11-10T20:46:00+08:00",
	})
	return s
}

func TestServiceRecordsListsOnlyMine(t *testing.T) {
	s := seededRecapService()
	rec := httptest.NewRecorder()
	s.serviceRecords(rec, asUser(http.MethodGet, "/api/v1/me/service-records", "usr_me", "user", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", rec.Code, rec.Body.String())
	}
	env := envelope(t, rec).Data.(map[string]any)
	items, _ := env["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("只应看到自己的服务记录，got %d", len(items))
	}
	first, _ := items[0].(map[string]any)
	if first["session_id"] != "ses_a" {
		t.Fatalf("unexpected record: %+v", first)
	}
	if first["recording"] != false || first["replay_available"] != false {
		t.Fatalf("回顾必须声明不录制、不可回放: %+v", first)
	}
	summary, _ := env["summary"].(map[string]any)
	if summary["amount_fen"].(float64) != 5400 || summary["billed_minutes"].(float64) != 45 {
		t.Fatalf("汇总口径错误: %+v", summary)
	}
}

func TestSessionRecapHasNoMediaAndHidesBlockedSummary(t *testing.T) {
	s := seededRecapService()
	rec := httptest.NewRecorder()
	s.sessionRecap(rec, asUser(http.MethodGet, "/api/v1/sessions/ses_a/recap", "usr_me", "user", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", rec.Code, rec.Body.String())
	}
	env := envelope(t, rec).Data.(map[string]any)
	if env["recording"] != false || env["replay"] != "unavailable" {
		t.Fatalf("必须声明不录制、不可回放: %+v", env)
	}
	media, ok := env["media"].([]any)
	if !ok || len(media) != 0 {
		t.Fatalf("media 必须是空数组（没有任何音视频）: %+v", env["media"])
	}
	summaries, _ := env["summaries"].([]any)
	if len(summaries) != 1 {
		t.Fatalf("被拦截的小结不得出现在回顾里，got %d 条", len(summaries))
	}
	// 资料只回标题，不回正文：正文可能有个人状况描述。
	materials, _ := env["materials"].([]any)
	if len(materials) != 1 {
		t.Fatalf("资料标题应出现 1 条，got %d", len(materials))
	}
	if _, has := materials[0].(map[string]any)["content"]; has {
		t.Fatal("回顾页不应返回资料正文")
	}
	moods, _ := env["moods"].([]any)
	if len(moods) != 1 {
		t.Fatalf("本人情绪自评应有 1 条，got %d", len(moods))
	}
}

func TestSessionRecapRejectsOutsider(t *testing.T) {
	s := seededRecapService()
	rec := httptest.NewRecorder()
	s.sessionRecap(rec, asUser(http.MethodGet, "/api/v1/sessions/ses_a/recap", "usr_stranger", "user", ""))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("非参与者读回顾应 403，got %d: %s", rec.Code, rec.Body.String())
	}
}

// 用券的邀请：按净额扣金币，并把券号传给建单，响应回显抵扣。
func TestInviteWithCouponChargesNetAmount(t *testing.T) {
	env := newCoinEnv(t)
	env.discountFen = 500
	s := New()
	liveBroadcast(s)

	rec := httptest.NewRecorder()
	s.createInvitation(rec, asRole(http.MethodPost, "/api/v1/invitations", "usr_u", "user",
		`{"broadcast_id":"bc_coin","minutes":10,"pay_with":"coins","coupon_id":"cp_welcome_x"}`))
	if rec.Code != http.StatusCreated {
		t.Fatalf("want 201, got %d: %s", rec.Code, rec.Body.String())
	}
	// 1200 分原价 - 500 分抵扣 = 700 分 = 70 金币。
	envMap := envelope(t, rec).Data.(map[string]any)
	coupon, _ := envMap["coupon"].(map[string]any)
	if coupon["discount_fen"].(float64) != 500 || coupon["payable_fen"].(float64) != 700 {
		t.Fatalf("券抵扣回显错误: %+v", coupon)
	}
	if envMap["coins"].(float64) != 70 {
		t.Fatalf("应按净额扣 70 金币，got %v", envMap["coins"])
	}
	if fieldOf(env.lastOrderRaw, "coupon_id") != "cp_welcome_x" {
		t.Fatalf("建单必须带上 coupon_id: %s", env.lastOrderRaw)
	}
	// 邀请金额记净额：退款时按实付退，不会把券面额也退成现金。
	inv := s.invitations.Find(func(x shared.Invitation) bool { return x.UserID == "usr_u" })
	if len(inv) != 1 || inv[0].AmountFen != 700 {
		t.Fatalf("邀请金额应为净额 700 分: %+v", inv)
	}
}
