package user

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"liveplatform/internal/shared"
)

// v3.5：个人数据导出的口令保护。用例关注三件事：
//  ① 端到端能解开（信封经过 HTTP/JSON 往返）；
//  ② 口令错误/缺失在消耗一次性凭据之前被拒绝（不白吃申领配额）；
//  ③ 加密模式下明文（手机号等）一个字节都不出现在响应里。

func newExportService(t *testing.T) (*httptest.Server, *stubDownstream, *Service) {
	t.Helper()
	st := newStub(t)
	t.Setenv("PASSWORD_ARGON2_MEMORY", "8192")
	t.Setenv("PASSWORD_ARGON2_ITERATIONS", "1")
	t.Setenv("PASSWORD_ARGON2_PARALLELISM", "1")
	t.Setenv("EXPORT_PBKDF2_ITERATIONS", "100000")
	svc := New()
	mux := http.NewServeMux()
	svc.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, st, svc
}

func callWith(t *testing.T, srv *httptest.Server, method, path, uid, role string, body map[string]any, pass string) (int, map[string]any, string) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, srv.URL+path, reader)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if uid != "" {
		req.Header.Set("X-Gateway", "1")
		req.Header.Set("X-User-ID", uid)
		req.Header.Set("X-User-Role", role)
	}
	if pass != "" {
		req.Header.Set("X-Export-Passphrase", pass)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	defer resp.Body.Close()
	rawBody, _ := io.ReadAll(resp.Body)
	var env struct {
		Code    int            `json:"code"`
		Message string         `json:"message"`
		Data    map[string]any `json:"data"`
	}
	_ = json.Unmarshal(rawBody, &env)
	if env.Data == nil {
		env.Data = map[string]any{}
	}
	return resp.StatusCode, map[string]any{"code": env.Code, "message": env.Message, "data": env.Data}, string(rawBody)
}

// 端到端：申领带口令 → 换取带口令 → 信封可解 → 明文一个字节不外露。
func TestExportSealedEndToEnd(t *testing.T) {
	srv, _, svc := newExportService(t)

	code, res, _ := callWith(t, srv, http.MethodPost, "/api/v1/account/export", "usr_demo", "user",
		map[string]any{"passphrase": "Export@12345"}, "")
	if code != http.StatusCreated {
		t.Fatalf("申领应返回 201，实际 %d：%v", code, res["message"])
	}
	issued := dataOf(res)
	if issued["encrypted"] != true {
		t.Fatalf("带口令申领应标记 encrypted=true，实际 %v", issued["encrypted"])
	}
	token, _ := issued["token"].(string)

	code, res, rawBody := callWith(t, srv, http.MethodGet, "/api/v1/account/export/"+token, "usr_demo", "user",
		nil, "Export@12345")
	if code != http.StatusOK {
		t.Fatalf("换取应返回 200，实际 %d：%v", code, res["message"])
	}
	out := dataOf(res)

	// ① 明文不外露：整个响应（含密文）不能出现手机号或明文 JSON 结构。
	for _, leak := range []string{"13900000001", "\"phone\"", "password", "ldg_mine"} {
		if strings.Contains(rawBody, leak) {
			t.Fatalf("加密导出的响应出现明文片段 %q", leak)
		}
	}

	// ② 信封自描述 + 可解
	env, _ := out["envelope"].(map[string]any)
	if env == nil || env["encryption"] != "aes-256-gcm" {
		t.Fatalf("响应缺少加密信封：%v", out["envelope"])
	}
	// 信封经过一次 JSON 反序列化（float64 数字），OpenExportEnvelope 必须能吃。
	plaintext, err := shared.OpenExportEnvelope(env, "Export@12345")
	if err != nil {
		t.Fatalf("信封解不开：%v", err)
	}
	var data map[string]any
	if err := json.Unmarshal(plaintext, &data); err != nil {
		t.Fatalf("解出的明文不是合法 JSON：%v", err)
	}
	profile, _ := data["profile"].(map[string]any)
	if profile["phone"] != "13900000001" {
		t.Fatalf("解密后的 profile.phone 应为完整手机号，实际 %v", profile["phone"])
	}
	if _, ok := profile["password_hash"]; ok {
		t.Fatal("解密后的副本不应包含密码摘要")
	}
	// ③ 服务器侧只存校验值，不存口令。
	for _, tk := range svc.tickets.List() {
		raw, _ := json.Marshal(tk)
		if strings.Contains(string(raw), "Export@12345") {
			t.Fatalf("工单里出现明文口令：%s", raw)
		}
		if !tk.Encrypted || tk.PassCheck == "" {
			t.Fatalf("工单应带 encrypted 与校验值：%+v", tk)
		}
	}
}

// 错口令 / 缺口令都在消耗凭据之前被拒绝：随后用正确口令仍能换取。
func TestExportSealedWrongPassKeepsTicketUsable(t *testing.T) {
	srv, _, _ := newExportService(t)

	_, res, _ := callWith(t, srv, http.MethodPost, "/api/v1/account/export", "usr_demo", "user",
		map[string]any{"passphrase": "Export@12345"}, "")
	token, _ := dataOf(res)["token"].(string)

	if code, res, _ := callWith(t, srv, http.MethodGet, "/api/v1/account/export/"+token, "usr_demo", "user",
		nil, ""); code != http.StatusBadRequest {
		t.Fatalf("缺口令应 400，实际 %d：%v", code, res["message"])
	}
	if code, res, _ := callWith(t, srv, http.MethodGet, "/api/v1/account/export/"+token, "usr_demo", "user",
		nil, "Wrong@99999"); code != http.StatusUnauthorized {
		t.Fatalf("错口令应 401，实际 %d：%v", code, res["message"])
	}
	// 前两次失败都没有消耗凭据
	if code, res, _ := callWith(t, srv, http.MethodGet, "/api/v1/account/export/"+token, "usr_demo", "user",
		nil, "Export@12345"); code != http.StatusOK {
		t.Fatalf("正确口令应仍可换取（凭据未被失败尝试消耗），实际 %d：%v", code, res["message"])
	}
	// 换取成功后一次性语义照常生效
	if code, _, _ := callWith(t, srv, http.MethodGet, "/api/v1/account/export/"+token, "usr_demo", "user",
		nil, "Export@12345"); code != http.StatusConflict {
		t.Fatalf("重放已使用的凭据应 409，实际 %d", code)
	}
}

// 申领时没带口令的凭据是明文形态：换取时带口令属于使用错误，必须明确报错而不是
// 静默忽略（用户会误以为这份导出受口令保护）。
func TestExportPlaintextTicketRejectsPassphrase(t *testing.T) {
	srv, _, _ := newExportService(t)

	_, res, _ := callWith(t, srv, http.MethodPost, "/api/v1/account/export", "usr_demo", "user", nil, "")
	issued := dataOf(res)
	if issued["encrypted"] == true {
		t.Fatal("不带口令申领不应标记 encrypted")
	}
	token, _ := issued["token"].(string)

	if code, res, _ := callWith(t, srv, http.MethodGet, "/api/v1/account/export/"+token, "usr_demo", "user",
		nil, "Export@12345"); code != http.StatusBadRequest {
		t.Fatalf("明文凭据携带口令应 400，实际 %d：%v", code, res["message"])
	}
	// 凭据未被消耗，去掉口令后明文路径行为与 v2.7 完全一致。
	if code, res, _ := callWith(t, srv, http.MethodGet, "/api/v1/account/export/"+token, "usr_demo", "user",
		nil, ""); code != http.StatusOK {
		t.Fatalf("明文凭据换取应 200，实际 %d：%v", code, res["message"])
	}
}

// 口令太短在申领时就被拒绝：这份文件会离开服务器，弱口令形同虚设。
func TestExportRejectsShortPassphrase(t *testing.T) {
	srv, _, _ := newExportService(t)
	code, res, _ := callWith(t, srv, http.MethodPost, "/api/v1/account/export", "usr_demo", "user",
		map[string]any{"passphrase": "short"}, "")
	if code != http.StatusBadRequest {
		t.Fatalf("短口令应 400，实际 %d：%v", code, res["message"])
	}
}

// 他人拿到凭据也过不了口令这一关（配合 v2.7 的 uid 绑定，是第二道闸门）。
func TestExportSealedRejectsOtherUser(t *testing.T) {
	srv, _, _ := newExportService(t)
	_, res, _ := callWith(t, srv, http.MethodPost, "/api/v1/account/export", "usr_demo", "user",
		map[string]any{"passphrase": "Export@12345"}, "")
	token, _ := dataOf(res)["token"].(string)
	if code, _, _ := callWith(t, srv, http.MethodGet, "/api/v1/account/export/"+token, "usr_admin", "admin",
		nil, "Export@12345"); code != http.StatusUnauthorized {
		t.Fatalf("他人使用凭据应 401（uid 绑定），实际 %d", code)
	}
}
