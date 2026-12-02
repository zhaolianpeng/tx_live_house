package session

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"liveplatform/internal/shared"
)

// 衣橱档案：仅用户本人可提交，顾问只读；一个会话只保留最新一份。
func TestWardrobeUserOnlyAndOverwrite(t *testing.T) {
	s := New()
	sess := activeSession("ses_w1")
	sess.State = "created"
	s.sessions.Put(sess)

	// 顾问不可提交（requireRole 403）。
	rec := httptest.NewRecorder()
	s.postWardrobe(rec, withID(asRole(http.MethodPost, "/api/v1/sessions/ses_w1/wardrobe", "usr_p", "provider",
		`{"items":[{"category":"top","color":"白"}]}`), "ses_w1"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("provider must be rejected, got %d", rec.Code)
	}

	// 用户提交两件衣物。
	body := `{"scene":"约会","style":"简约","items":[
		{"category":"top","color":"白","fit":"M","note":"棉质"},
		{"category":"outerwear","color":"藏蓝","fit":"L"}]}`
	rec = httptest.NewRecorder()
	s.postWardrobe(rec, withID(asRole(http.MethodPost, "/api/v1/sessions/ses_w1/wardrobe", "usr_u", "user", body), "ses_w1"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("user wardrobe submit failed: %d %s", rec.Code, rec.Body.String())
	}
	var env struct {
		Data struct {
			Wardrobe shared.SessionMaterial `json:"wardrobe"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &env)
	if env.Data.Wardrobe.Kind != "wardrobe" || len(env.Data.Wardrobe.Items) != 2 {
		t.Fatalf("structured wardrobe expected: %+v", env.Data)
	}

	// 再次提交覆盖旧档，不产生重复记录。
	rec = httptest.NewRecorder()
	s.postWardrobe(rec, withID(asRole(http.MethodPost, "/api/v1/sessions/ses_w1/wardrobe", "usr_u", "user",
		`{"items":[{"category":"shoes","color":"黑"}]}`), "ses_w1"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("overwrite submit failed: %d", rec.Code)
	}
	list := s.materials.Find(func(v shared.SessionMaterial) bool {
		return v.SessionID == "ses_w1" && v.Kind == "wardrobe"
	})
	if len(list) != 1 || len(list[0].Items) != 1 {
		t.Fatalf("wardrobe must be overwritten, got %d records", len(list))
	}

	// 顾问可读。
	rec = httptest.NewRecorder()
	s.listWardrobe(rec, withID(asRole(http.MethodGet, "/api/v1/sessions/ses_w1/wardrobe", "usr_p", "provider", ""), "ses_w1"))
	if rec.Code != http.StatusOK {
		t.Fatalf("provider read failed: %d", rec.Code)
	}
}

// 衣橱受控类目与内容安全：非法类目、敏感画面引导均被拒绝且不落库。
func TestWardrobeValidation(t *testing.T) {
	s := New()
	sess := activeSession("ses_w2")
	sess.State = "created"
	s.sessions.Put(sess)

	cases := []struct {
		name string
		body string
	}{
		{"controlled category", `{"items":[{"category":"underwear","color":"黑"}]}`},
		{"styling boundary keyword", `{"items":[{"category":"top","color":"白","note":"内衣试穿用"}]}`},
		{"empty items", `{"items":[]}`},
		{"missing color", `{"items":[{"category":"top","fit":"M"}]}`},
	}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		s.postWardrobe(rec, withID(asRole(http.MethodPost, "/api/v1/sessions/ses_w2/wardrobe", "usr_u", "user", c.body), "ses_w2"))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: want 400 got %d: %s", c.name, rec.Code, rec.Body.String())
		}
	}
	rejected := s.materials.Find(func(v shared.SessionMaterial) bool {
		return v.SessionID == "ses_w2" && v.Kind == "wardrobe"
	})
	if len(rejected) != 0 {
		t.Fatalf("rejected wardrobe must not be stored, got %d", len(rejected))
	}
}

// 情绪自评：阶段与状态强校验，仅用户本人，覆盖写，范围校验。
func TestMoodCheckStateMachine(t *testing.T) {
	s := New()
	sess := activeSession("ses_m1")
	sess.State = "created"
	s.sessions.Put(sess)

	// pre 只能在 created 状态填写 —— 用 ended 会话验证拒绝。
	ended := activeSession("ses_m2")
	ended.State = "ended"
	s.sessions.Put(ended)
	rec := httptest.NewRecorder()
	s.postMood(rec, withID(asRole(http.MethodPost, "/api/v1/sessions/ses_m2/mood", "usr_u", "user",
		`{"phase":"pre","mood":3,"stress":3}`), "ses_m2"))
	if rec.Code != http.StatusConflict {
		t.Fatalf("pre mood on ended session must be 409, got %d", rec.Code)
	}

	// 顾问不可填写。
	rec = httptest.NewRecorder()
	s.postMood(rec, withID(asRole(http.MethodPost, "/api/v1/sessions/ses_m1/mood", "usr_p", "provider",
		`{"phase":"pre","mood":3,"stress":3}`), "ses_m1"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("provider must be rejected, got %d", rec.Code)
	}

	// 范围校验。
	rec = httptest.NewRecorder()
	s.postMood(rec, withID(asRole(http.MethodPost, "/api/v1/sessions/ses_m1/mood", "usr_u", "user",
		`{"phase":"pre","mood":9,"stress":3}`), "ses_m1"))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("out-of-range mood must be 400, got %d", rec.Code)
	}

	// 正常 pre：低分（mood<=2）应返回关怀提示。
	rec = httptest.NewRecorder()
	s.postMood(rec, withID(asRole(http.MethodPost, "/api/v1/sessions/ses_m1/mood", "usr_u", "user",
		`{"phase":"pre","mood":2,"stress":4,"note":"最近睡眠很差"}`), "ses_m1"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("pre mood submit failed: %d %s", rec.Code, rec.Body.String())
	}
	var env struct {
		Data struct {
			Mood shared.MoodCheck `json:"mood"`
			Care string           `json:"care"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &env)
	if env.Data.Mood.Phase != "pre" || env.Data.Care == "" {
		t.Fatalf("low mood must carry care hint: %+v", env.Data)
	}

	// pre 只在会话 created 时可填：改为 ended 后填 post，再核对覆盖写。
	s.sessions.Mutate("ses_m1", func(v *shared.Session) error { v.State = "ended"; return nil })
	rec = httptest.NewRecorder()
	s.postMood(rec, withID(asRole(http.MethodPost, "/api/v1/sessions/ses_m1/mood", "usr_u", "user",
		`{"phase":"post","mood":4,"stress":2}`), "ses_m1"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("post mood submit failed: %d %s", rec.Code, rec.Body.String())
	}

	// 双阶段可查询，且小结聚合附带差值。
	rec = httptest.NewRecorder()
	s.getMood(rec, withID(asRole(http.MethodGet, "/api/v1/sessions/ses_m1/mood", "usr_p", "provider", ""), "ses_m1"))
	if rec.Code != http.StatusOK {
		t.Fatalf("mood read failed: %d", rec.Code)
	}
	view := s.moodView("ses_m1")
	if view == nil || view["mood_delta"] != 2 {
		t.Fatalf("mood view should compute delta=2, got %+v", view)
	}
}

// 自评备注命中内容安全时整条拒绝，量表数据保持可信。
func TestMoodNoteModeration(t *testing.T) {
	s := New()
	sess := activeSession("ses_m3")
	sess.State = "ended"
	s.sessions.Put(sess)
	rec := httptest.NewRecorder()
	s.postMood(rec, withID(asRole(http.MethodPost, "/api/v1/sessions/ses_m3/mood", "usr_u", "user",
		`{"phase":"post","mood":3,"stress":3,"note":"加微信聊"}`), "ses_m3"))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("moderated note must be rejected, got %d", rec.Code)
	}
}
