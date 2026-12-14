package signaling

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

// v3.71：信令房间读口的成员校验。此前只有 issueToken 与 presence 校验成员，
// pullSignals 的令牌是「带了才校验」，peers / getRoom / ws-stats 完全不验身份——
// 任意登录用户只要知道房间 id 就能读到两端私密的 SDP / ICE 协商内容与成员身份。

func newRoomService(t *testing.T) (*Service, *http.ServeMux) {
	t.Helper()
	s := New()
	s.rooms.Put(shared.Room{
		ID: "room_1", SessionID: "ses_1", Members: []string{"usr_a", "usr_b"},
		Token: "tok-room-secret", ExpiresAt: time.Now().Add(5 * time.Minute).Format(time.RFC3339),
		CreatedAt: shared.Now(),
	})
	s.signals.Put(shared.Signal{
		ID: "sig_1", RoomID: "room_1", From: "usr_a", Type: "offer",
		Payload: `{"sdp":"PRIVATE-SDP"}`, CreatedAt: shared.Now(),
	})
	mux := http.NewServeMux()
	s.Register(mux)
	return s, mux
}

func roomRequest(method, path, uid, role, roomToken string, body string) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if uid != "" || role != "" {
		r.Header.Set("X-Gateway", "1")
		r.Header.Set("X-User-ID", uid)
		r.Header.Set("X-User-Role", role)
	}
	if roomToken != "" {
		r.Header.Set("X-Room-Token", roomToken)
	}
	return r
}

func TestRoomReadEndpointsRequireMemberOrToken(t *testing.T) {
	_, mux := newRoomService(t)
	reads := []string{
		"/api/v1/rooms/room_1/signals",
		"/api/v1/rooms/room_1/peers",
		"/api/v1/rooms/room_1",
		"/api/v1/rooms/room_1/ws-stats",
	}
	for _, path := range reads {
		// 匿名（无任何身份）：401。
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, roomRequest(http.MethodGet, path, "", "", "", ""))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s 匿名应 401，实际 %d %s", path, rec.Code, rec.Body.String())
		}
		// 登录但不是成员：403，响应体里不得出现房间内的任何内容。
		rec = httptest.NewRecorder()
		mux.ServeHTTP(rec, roomRequest(http.MethodGet, path, "usr_outsider", "user", "", ""))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s 非成员应 403，实际 %d %s", path, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "usr_a") || strings.Contains(rec.Body.String(), "PRIVATE-SDP") {
			t.Fatalf("%s 非成员响应泄露了房间内容：%s", path, rec.Body.String())
		}
		// 成员：200。
		rec = httptest.NewRecorder()
		mux.ServeHTTP(rec, roomRequest(http.MethodGet, path, "usr_b", "user", "", ""))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s 成员应 200，实际 %d %s", path, rec.Code, rec.Body.String())
		}
		// 错误房间令牌：即使带了身份也 403。
		rec = httptest.NewRecorder()
		mux.ServeHTTP(rec, roomRequest(http.MethodGet, path, "usr_b", "user", "wrong-token", ""))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s 错误令牌应 403，实际 %d", path, rec.Code)
		}
		// 正确房间令牌（HTTP 降级通道，不带登录身份）：200。
		rec = httptest.NewRecorder()
		mux.ServeHTTP(rec, roomRequest(http.MethodGet, path, "", "", "tok-room-secret", ""))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s 持房间令牌应 200，实际 %d %s", path, rec.Code, rec.Body.String())
		}
	}
}

func TestRoomSignalsMemberOnlySeesRoom(t *testing.T) {
	s, mux := newRoomService(t)
	s.signals.Put(shared.Signal{
		ID: "sig_other", RoomID: "room_other", From: "usr_z", Type: "offer",
		Payload: `{"sdp":"OTHER-ROOM"}`, CreatedAt: shared.Now(),
	})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, roomRequest(http.MethodGet, "/api/v1/rooms/room_1/signals", "usr_b", "user", "", ""))
	var env struct {
		Data struct {
			Items []shared.Signal `json:"items"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("invalid envelope: %v", err)
	}
	if len(env.Data.Items) != 1 || env.Data.Items[0].RoomID != "room_1" {
		t.Fatalf("成员只应看到本房间的信令，实际 %+v", env.Data.Items)
	}
}

// 房间令牌是两端共享的私密凭证：只签给登录用户中的房间成员。
func TestIssueTokenOnlyForMembers(t *testing.T) {
	s, mux := newRoomService(t)
	before, _ := s.rooms.Get("room_1")

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, roomRequest(http.MethodPost, "/api/v1/rooms/room_1/token", "", "", "", "{}"))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("匿名申领房间令牌应 401，实际 %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), before.Token) {
		t.Fatal("匿名响应不得带出房间令牌")
	}

	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, roomRequest(http.MethodPost, "/api/v1/rooms/room_1/token", "usr_outsider", "user", "", "{}"))
	if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), before.Token) {
		t.Fatalf("非成员申领房间令牌应 403 且不返回令牌：%d %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, roomRequest(http.MethodPost, "/api/v1/rooms/room_1/token", "usr_a", "user", "", "{}"))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), before.Token) {
		t.Fatalf("成员申领房间令牌应 200：%d %s", rec.Code, rec.Body.String())
	}
}
