package session

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"liveplatform/internal/shared"
)

// 构造「已经过网关鉴权」的请求：X-Gateway=1 + 可信身份头。
func asRole(method, path, uid, role, body string) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("X-Gateway", "1")
	r.Header.Set("X-User-ID", uid)
	r.Header.Set("X-User-Role", role)
	r.Header.Set("X-User-Name", "tester")
	r.Header.Set("Content-Type", "application/json")
	return r
}

func envelope(t *testing.T, rec *httptest.ResponseRecorder) shared.Envelope {
	t.Helper()
	var env shared.Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("invalid response: %s", rec.Body.String())
	}
	return env
}

// 用户端不可主动开播：这是本次需求最关键的服务端强校验，
// 必须在任何外部服务调用之前就返回 403。
func TestUserCannotStartBroadcast(t *testing.T) {
	s := New()
	rec := httptest.NewRecorder()
	s.startBroadcast(rec, asRole(http.MethodPost, "/api/v1/broadcasts", "usr_u", "user",
		`{"title":"用户尝试开播"}`))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("user start broadcast must be 403, got %d: %s", rec.Code, rec.Body.String())
	}
	if s.broadcasts.Count() != 0 {
		t.Fatalf("forbidden start must not create broadcast, got %d", s.broadcasts.Count())
	}
}

func TestAdminCannotStartBroadcast(t *testing.T) {
	s := New()
	rec := httptest.NewRecorder()
	s.startBroadcast(rec, asRole(http.MethodPost, "/api/v1/broadcasts", "usr_admin", "admin", `{}`))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("admin start broadcast must be 403, got %d", rec.Code)
	}
}

func TestRoleIsolationOnInvitationWritePaths(t *testing.T) {
	cases := []struct {
		name   string
		role   string
		invoke func(*Service, http.ResponseWriter, *http.Request)
		body   string
	}{
		{"provider cannot pay invite", "provider", (*Service).createInvitation, `{"broadcast_id":"brd_x","minutes":10}`},
		{"user cannot accept invite", "user", (*Service).acceptInvitation, `{}`},
		{"user cannot reject invite", "user", (*Service).rejectInvitation, `{}`},
		{"provider cannot cancel invite", "provider", (*Service).cancelInvitation, `{}`},
		{"user cannot close broadcast", "user", (*Service).closeBroadcast, `{}`},
		{"provider cannot choose user camera", "provider", (*Service).setCamera, `{"choice":"video"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := New()
			r := asRole(http.MethodPost, "/api/v1/test", "usr_x", tc.role, tc.body)
			r.SetPathValue("id", "ses_x")
			rec := httptest.NewRecorder()
			tc.invoke(s, rec, r)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("want 403, got %d: %s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestCameraChoiceRequiresActiveOwnedSession(t *testing.T) {
	s := New()
	s.sessions.Put(shared.Session{ID: "ses_a", UserID: "usr_u", ProviderUserID: "usr_p",
		State: "created", UserCameraOptIn: "unset"})

	// 连麦未开始，不允许选择。
	rec := httptest.NewRecorder()
	r := asRole(http.MethodPost, "/api/v1/sessions/ses_a/camera", "usr_u", "user", `{"choice":"video"}`)
	r.SetPathValue("id", "ses_a")
	s.setCamera(rec, r)
	if rec.Code != http.StatusConflict {
		t.Fatalf("inactive session want 409, got %d: %s", rec.Code, rec.Body.String())
	}

	_, _, _ = s.sessions.Mutate("ses_a", func(v *shared.Session) error {
		v.State = "active"
		return nil
	})

	// 非本人会话不允许设置。
	rec = httptest.NewRecorder()
	r = asRole(http.MethodPost, "/api/v1/sessions/ses_a/camera", "usr_other", "user", `{"choice":"video"}`)
	r.SetPathValue("id", "ses_a")
	s.setCamera(rec, r)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("other user want 403, got %d", rec.Code)
	}

	// 非法选项拒绝。
	rec = httptest.NewRecorder()
	r = asRole(http.MethodPost, "/api/v1/sessions/ses_a/camera", "usr_u", "user", `{"choice":"auto"}`)
	r.SetPathValue("id", "ses_a")
	s.setCamera(rec, r)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad choice want 400, got %d", rec.Code)
	}

	// 合法显式选择写入会话。
	rec = httptest.NewRecorder()
	r = asRole(http.MethodPost, "/api/v1/sessions/ses_a/camera", "usr_u", "user", `{"choice":"audio"}`)
	r.SetPathValue("id", "ses_a")
	s.setCamera(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid choice want 200, got %d: %s", rec.Code, rec.Body.String())
	}
	sess, _ := s.sessions.Get("ses_a")
	if sess.UserCameraOptIn != "audio" || sess.CameraDecidedAt == "" {
		t.Fatalf("camera choice not persisted: %+v", sess)
	}
}

func TestBroadcastListOnlyExposesInvitableForUser(t *testing.T) {
	s := New()
	s.broadcasts.Put(shared.Broadcast{ID: "brd_1", UserID: "usr_p", State: "live", Title: "可邀请"})
	s.broadcasts.Put(shared.Broadcast{ID: "brd_2", UserID: "usr_p", State: "busy", Title: "连线中"})
	s.broadcasts.Put(shared.Broadcast{ID: "brd_3", UserID: "usr_p", State: "closed", Title: "已关播"})
	rec := httptest.NewRecorder()
	s.listBroadcasts(rec, asRole(http.MethodGet, "/api/v1/broadcasts", "usr_u", "user", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("want 200, got %d", rec.Code)
	}
	var env struct {
		Data struct {
			Total int             `json:"total"`
			Items []broadcastView `json:"items"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if env.Data.Total != 1 || env.Data.Items[0]["id"] != "brd_1" || env.Data.Items[0]["invitable"] != true {
		t.Fatalf("only live broadcast should be listed: %+v", env.Data)
	}
	_ = envelope(t, rec)
}
