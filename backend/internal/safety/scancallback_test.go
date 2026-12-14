package safety

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"liveplatform/internal/shared"
)

// v3.70：扫描回调会断流、退款、记违规并通知用户，只能由服务间调用驱动。
// 此前同一处理函数还挂在公网路径上且没有身份校验。
func TestScanCallbackInternalOnly(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	body := `{"session_id":"ses_1","category":"涉黄低俗","severity":"high","user_id":"usr_1"}`

	// 公网别名已删除：路由表里不再有这条路径。
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/safety/scan-callback",
		strings.NewReader(body)))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("公网扫描回调路径应已删除（404），实际 %d %s", rec.Code, rec.Body.String())
	}

	// 内部路径不带令牌：处理函数拒绝，且不产生任何案件。
	rec = httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/internal/safety/scan-callback", strings.NewReader(body))
	r.Header.Set("X-User-ID", "usr_plain")
	r.Header.Set("X-User-Role", "user")
	s.scanCallback(rec, r)
	if rec.Code != http.StatusForbidden || s.cases.Count() != 0 {
		t.Fatalf("无内部令牌应 403 且不建案，实际 %d cases=%d", rec.Code, s.cases.Count())
	}

	// 带令牌：正常建案并进入自动处置。
	rec = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodPost, "/internal/safety/scan-callback", strings.NewReader(body))
	r.Header.Set("X-Internal-Token", shared.InternalToken())
	s.scanCallback(rec, r)
	if rec.Code != http.StatusCreated || s.cases.Count() != 1 {
		t.Fatalf("服务间调用应 201 且建案，实际 %d cases=%d", rec.Code, s.cases.Count())
	}
}
