package shared

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// v2.6：内容安全厂商适配层。
// 覆盖三件事：① 通道开关与故障策略的环境变量语义；② 厂商各类响应/故障的转换；
// ③ 危机表达与本地规则相对厂商调用的优先级（结构上不可被厂商故障绕过）。

// ---------------------------------------------------------------------------
// 环境变量语义
// ---------------------------------------------------------------------------

func TestModerationProviderEnv(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"", "local"},
		{"local", "local"},
		{"HTTP", "http"},
		{"  Http  ", "http"},
		{"http", "http"},
	}
	for _, c := range cases {
		t.Setenv("MODERATION_PROVIDER", c.raw)
		if got := ModerationProvider(); got != c.want {
			t.Fatalf("MODERATION_PROVIDER=%q -> %q, want %q", c.raw, got, c.want)
		}
	}
}

func TestModerationFailOpenDefaultsToClosed(t *testing.T) {
	t.Setenv("MODERATION_FAIL_MODE", "")
	if ModerationFailOpen() {
		t.Fatal("未配置时必须 fail-closed")
	}
	for _, raw := range []string{"open", "OPEN", " Open "} {
		t.Setenv("MODERATION_FAIL_MODE", raw)
		if !ModerationFailOpen() {
			t.Fatalf("MODERATION_FAIL_MODE=%q 应视为 open", raw)
		}
	}
	for _, raw := range []string{"closed", "CLOSED", "anything-else"} {
		t.Setenv("MODERATION_FAIL_MODE", raw)
		if ModerationFailOpen() {
			t.Fatalf("MODERATION_FAIL_MODE=%q 不应放开", raw)
		}
	}
}

func TestModerationTimeoutFallback(t *testing.T) {
	cases := []struct {
		raw  string
		want time.Duration
	}{
		{"", 1500 * time.Millisecond},       // 默认
		{"3s", 3 * time.Second},             // 正常解析
		{"800ms", 800 * time.Millisecond},   // 毫秒
		{"abc", 1500 * time.Millisecond},    // 非法
		{"0s", 1500 * time.Millisecond},     // 非正数
		{"-2s", 1500 * time.Millisecond},    // 负数
		{"  1s  ", 1500 * time.Millisecond}, // ParseDuration 不吃空格 → 回退
	}
	for _, c := range cases {
		t.Setenv("MODERATION_TIMEOUT", c.raw)
		if got := ModerationTimeout(); got != c.want {
			t.Fatalf("MODERATION_TIMEOUT=%q -> %v, want %v", c.raw, got, c.want)
		}
	}
}

// ---------------------------------------------------------------------------
// 厂商响应转换
// ---------------------------------------------------------------------------

// vendorStub 记录被调用次数与收到的请求，便于断言「是否真的走了厂商」。
type vendorStub struct {
	srv   *httptest.Server
	mu    sync.Mutex
	calls int32
	last  struct {
		Body   []byte
		Sig    string
		Scene  string
		Text   string
		CTType string
	}
}

func newVendorStub(t *testing.T, status int, resp string, delay time.Duration) *vendorStub {
	t.Helper()
	s := &vendorStub{}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&s.calls, 1)
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.last.Body = body
		s.last.Sig = r.Header.Get("X-Moderation-Signature")
		s.last.CTType = r.Header.Get("Content-Type")
		var in struct {
			Text  string `json:"text"`
			Scene string `json:"scene"`
		}
		_ = json.Unmarshal(body, &in)
		s.last.Text, s.last.Scene = in.Text, in.Scene
		s.mu.Unlock()
		if delay > 0 {
			time.Sleep(delay)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(resp))
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *vendorStub) callCount() int32 { return atomic.LoadInt32(&s.calls) }

// useVendor 把审核通道切到 http 并指向 stub，返回后可继续用 t.Setenv 覆盖策略。
func useVendor(t *testing.T, s *vendorStub) {
	t.Helper()
	t.Setenv("MODERATION_PROVIDER", "http")
	t.Setenv("MODERATION_ENDPOINT", s.srv.URL)
	t.Setenv("MODERATION_SECRET", "")
}

func TestModerateTextVendorAllows(t *testing.T) {
	s := newVendorStub(t, http.StatusOK, `{"allowed":true}`, 0)
	useVendor(t, s)

	ok, reason := ModerateText("老师，这件外套还有别的颜色吗")
	if !ok || reason != "" {
		t.Fatalf("厂商放行时不应带原因，got allowed=%v reason=%q", ok, reason)
	}
	if s.callCount() != 1 {
		t.Fatalf("厂商应被调用 1 次，实际 %d", s.callCount())
	}
	if s.last.Scene != "session_message" {
		t.Fatalf("scene 应为 session_message，实际 %q", s.last.Scene)
	}
	if s.last.Text != "老师，这件外套还有别的颜色吗" {
		t.Fatalf("原文未按契约透传，实际 %q", s.last.Text)
	}
	if s.last.CTType != "application/json" {
		t.Fatalf("Content-Type 应为 application/json，实际 %q", s.last.CTType)
	}
}

func TestModerateTextVendorDeny(t *testing.T) {
	s := newVendorStub(t, http.StatusOK, `{"allowed":false,"reason":"涉政敏感"}`, 0)
	useVendor(t, s)

	ok, reason := ModerateText("这是一段会被厂商拦下的文本")
	if ok {
		t.Fatal("厂商拒绝时必须拦下")
	}
	if !strings.Contains(reason, "命中内容安全厂商策略") || !strings.Contains(reason, "涉政敏感") {
		t.Fatalf("原因应带上厂商给出的理由，实际 %q", reason)
	}
}

func TestModerateTextVendorDenyFallsBackToLabels(t *testing.T) {
	s := newVendorStub(t, http.StatusOK, `{"allowed":false,"labels":["涉黄","低俗"]}`, 0)
	useVendor(t, s)

	ok, reason := ModerateText("厂商只回标签不回理由")
	if ok {
		t.Fatal("厂商拒绝时必须拦下")
	}
	if !strings.Contains(reason, "涉黄、低俗") {
		t.Fatalf("无 reason 时应拼接 labels，实际 %q", reason)
	}
}

func TestModerateTextVendorDenyWithoutDetail(t *testing.T) {
	s := newVendorStub(t, http.StatusOK, `{"allowed":false}`, 0)
	useVendor(t, s)

	ok, reason := ModerateText("厂商什么都没说")
	if ok {
		t.Fatal("厂商拒绝时必须拦下")
	}
	if !strings.Contains(reason, "厂商判定违规") {
		t.Fatalf("无 reason/labels 时应给兜底原因，实际 %q", reason)
	}
}

// ---------------------------------------------------------------------------
// 故障策略：非 200 / 超时 / 非法 JSON / 缺端点
// ---------------------------------------------------------------------------

func TestModerateTextVendorFailuresFailClosed(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		resp    string
		delay   time.Duration
		timeout string
		snippet string
	}{
		{"非200", http.StatusInternalServerError, `{"allowed":true}`, 0, "1500ms", "vendor status 500"},
		{"网关错误", http.StatusBadGateway, ``, 0, "1500ms", "vendor status 502"},
		{"非法JSON", http.StatusOK, `not-json`, 0, "1500ms", "decode vendor response"},
		{"超时", http.StatusOK, `{"allowed":true}`, 300 * time.Millisecond, "50ms", "call vendor"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := newVendorStub(t, c.status, c.resp, c.delay)
			useVendor(t, s)
			t.Setenv("MODERATION_TIMEOUT", c.timeout)

			ok, reason := ModerateText("任何一段正常文本")
			if ok {
				t.Fatalf("%s 时必须 fail-closed 拦下", c.name)
			}
			if !strings.Contains(reason, "fail-closed") || !strings.Contains(reason, c.snippet) {
				t.Fatalf("原因应指明 fail-closed 与具体故障 %q，实际 %q", c.snippet, reason)
			}
		})
	}
}

func TestModerateTextVendorFailuresFailOpen(t *testing.T) {
	s := newVendorStub(t, http.StatusInternalServerError, ``, 0)
	useVendor(t, s)
	t.Setenv("MODERATION_FAIL_MODE", "open")

	ok, reason := ModerateText("厂商挂了但本地已通过")
	if !ok || reason != "" {
		t.Fatalf("fail-open 时应放行，got allowed=%v reason=%q", ok, reason)
	}
}

func TestModerateTextVendorMissingEndpoint(t *testing.T) {
	t.Setenv("MODERATION_PROVIDER", "http")
	t.Setenv("MODERATION_ENDPOINT", "")

	ok, reason := ModerateText("没有配置端点")
	if ok {
		t.Fatal("缺端点时必须 fail-closed")
	}
	if !strings.Contains(reason, "MODERATION_ENDPOINT") {
		t.Fatalf("原因应指出缺端点，实际 %q", reason)
	}
}

func TestModerationProviderLocalSkipsVendor(t *testing.T) {
	s := newVendorStub(t, http.StatusOK, `{"allowed":false,"reason":"不该被调用"}`, 0)
	t.Setenv("MODERATION_PROVIDER", "local")
	t.Setenv("MODERATION_ENDPOINT", s.srv.URL)

	ok, reason := ModerateText("本地通道下的正常文本")
	if !ok || reason != "" {
		t.Fatalf("local 通道应直接放行，got allowed=%v reason=%q", ok, reason)
	}
	if s.callCount() != 0 {
		t.Fatalf("local 通道不应调用厂商，实际调用 %d 次", s.callCount())
	}
}

// ---------------------------------------------------------------------------
// 签名：X-Moderation-Signature = sha256=hex(HMAC-SHA256(secret, body))
// ---------------------------------------------------------------------------

func TestModerationVendorSignature(t *testing.T) {
	s := newVendorStub(t, http.StatusOK, `{"allowed":true}`, 0)
	useVendor(t, s)
	t.Setenv("MODERATION_SECRET", "moderation-test-secret")

	if ok, reason := ModerateText("签名校验用文本"); !ok {
		t.Fatalf("放行响应不应拦下：%q", reason)
	}

	mac := hmac.New(sha256.New, []byte("moderation-test-secret"))
	mac.Write(s.last.Body)
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if s.last.Sig != want {
		t.Fatalf("签名不匹配\n got: %q\nwant: %q", s.last.Sig, want)
	}
	// 签名覆盖的必须是被发送的原始字节，而不是重新序列化的结果。
	if !strings.Contains(string(s.last.Body), "签名校验用文本") {
		t.Fatalf("签名对象应为请求体原文，实际 %s", string(s.last.Body))
	}
}

func TestModerationVendorSignatureOmittedWithoutSecret(t *testing.T) {
	s := newVendorStub(t, http.StatusOK, `{"allowed":true}`, 0)
	useVendor(t, s) // 内部已把 MODERATION_SECRET 置空

	ModerateText("无密钥时不应带签名头")
	if s.last.Sig != "" {
		t.Fatalf("未配置密钥时不应发送签名头，实际 %q", s.last.Sig)
	}
}

func TestModerationVendorSignatureChangesWithBody(t *testing.T) {
	s := newVendorStub(t, http.StatusOK, `{"allowed":true}`, 0)
	useVendor(t, s)
	t.Setenv("MODERATION_SECRET", "moderation-test-secret")

	ModerateText("第一段文本")
	first := s.last.Sig
	ModerateText("第二段文本")
	second := s.last.Sig
	if first == "" || second == "" {
		t.Fatal("签名头不应为空")
	}
	if first == second {
		t.Fatal("不同请求体的签名必须不同（防止被重放替换内容）")
	}
}

// ---------------------------------------------------------------------------
// 优先级：危机短路 > 本地规则 > 厂商
// ---------------------------------------------------------------------------

func TestModerateTextCrisisShortCircuitsBeforeVendor(t *testing.T) {
	s := newVendorStub(t, http.StatusOK, `{"allowed":false,"reason":"厂商误判"}`, 0)
	useVendor(t, s)

	for _, text := range []string{
		"我真的不想活了",
		"最近总想着结束生命",
		"我准备了安眠药",
		// 即使同时命中高风险词，危机表达也必须送达，交由危机干预链路处理。
		"我想轻生，能加微信聊聊吗",
	} {
		ok, reason := ModerateText(text)
		if !ok || reason != "" {
			t.Fatalf("危机表达必须放行：%q -> allowed=%v reason=%q", text, ok, reason)
		}
	}
	if s.callCount() != 0 {
		t.Fatalf("危机表达不应依赖厂商可用性，实际调用 %d 次", s.callCount())
	}
}

func TestModerateTextLocalRulesBeforeVendor(t *testing.T) {
	s := newVendorStub(t, http.StatusOK, `{"allowed":true}`, 0)
	useVendor(t, s)

	ok, reason := ModerateText("这里不方便，加微信说吧")
	if ok {
		t.Fatal("本地规则命中必须直接拦下")
	}
	if !strings.Contains(reason, "命中高风险内容规则") {
		t.Fatalf("原因应标明本地规则，实际 %q", reason)
	}
	if s.callCount() != 0 {
		t.Fatalf("本地已拦下的文本不应再调厂商，实际调用 %d 次", s.callCount())
	}
}
