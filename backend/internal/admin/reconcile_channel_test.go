package admin

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 管理端只是渠道对账的转发层，但它必须**如实转达状态码**：
//
//	· 新建批次 → 201；
//	· 同一份文件重复导入 → 200（幂等命中，不是又对了一笔账）；
//	· 对账单本身不合法（如文件内重复 trade_no）→ 400，而不是 502。
//
// 一律包成 201 会让「幂等」变成「看起来幂等」；一律包成 502 会让脚本
// 以为网关挂了而去重试同一份脏文件。这条用例把这两点固定下来。
func TestChannelImportPassesThroughUpstreamStatus(t *testing.T) {
	// 用桩服务扮演 billing：第一次 created=true，第二次 created=false，脏文件 400。
	var calls int
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/reconcile/channel" {
			http.NotFound(w, r)
			return
		}
		var body struct {
			Channel string           `json:"channel"`
			Entries []map[string]any `json:"entries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Channel == "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"code":40001,"message":"缺少渠道标识","data":null}`))
			return
		}
		calls++
		created := calls == 1
		status := http.StatusOK
		if created {
			status = http.StatusCreated
		}
		w.WriteHeader(status)
		out := map[string]any{"code": 0, "message": "ok", "data": map[string]any{
			"created": created,
			"batch":   map[string]any{"id": "rc_stub", "matched": 1},
		}}
		_ = json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(stub.Close)
	t.Setenv("SERVICE_BILLING_URL", stub.URL)

	s := New()
	mux := http.NewServeMux()
	s.Register(mux)
	hdr := func(r *http.Request) {
		r.Header.Set("X-Gateway", "1")
		r.Header.Set("X-User-ID", "usr_admin")
		r.Header.Set("X-User-Role", "admin")
	}
	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/reconcile/channel/import", jsonBody(body))
		hdr(req)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	okBody := `{"channel":"wechat_pay","date":"2026-11-16","entries":[{"trade_no":"t1","amount_fen":100}]}`

	if rec := post(okBody); rec.Code != http.StatusCreated {
		t.Fatalf("首次导入应 201，got %d: %s", rec.Code, rec.Body.String())
	}
	rec := post(okBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("重复导入应 200（幂等命中），got %d: %s", rec.Code, rec.Body.String())
	}
	var env struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("invalid envelope: %v", err)
	}
	if env.Data["created"] != false {
		t.Fatalf("重复导入必须回 created=false: %+v", env.Data)
	}

	// 上游 400 必须原样透传：脏对账单不是「后端故障」。
	rec = post(`{"date":"2026-11-16","entries":[{"trade_no":"t1","amount_fen":100}]}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("上游 400 应透传为 400（不是 502），got %d: %s", rec.Code, rec.Body.String())
	}
}

func jsonBody(s string) io.Reader { return strings.NewReader(s) }
