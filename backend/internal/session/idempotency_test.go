package session

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// v3.1：写接口幂等键的端到端验证。
// 这里走完整 mux（Register 里挂的是 idem.Wrap(...)），因此能证明
// 「客户端重试不会重复下单、不会重复扣款」，而不是只测到工具函数。

type idemEnv struct {
	srv      *httptest.Server
	mux      *http.ServeMux
	mu       sync.Mutex
	orderSeq int
	paySeq   int
}

func newIdemEnv(t *testing.T) *idemEnv {
	t.Helper()
	env := &idemEnv{}
	env.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/internal/providers/"):
			_, _ = io.WriteString(w, `{"code":0,"data":{"id":"prv_001","user_id":"usr_p","review_status":"approved","rate_per_min_fen":500}}`)
		case r.URL.Path == "/internal/orders":
			env.mu.Lock()
			env.orderSeq++
			n := env.orderSeq
			env.mu.Unlock()
			_, _ = io.WriteString(w, `{"code":0,"data":{"id":"ord_`+strconv.Itoa(n)+`","state":"frozen","amount_fen":5000}}`)
		case strings.HasPrefix(r.URL.Path, "/internal/orders/") && strings.HasSuffix(r.URL.Path, "/pay"):
			env.mu.Lock()
			env.paySeq++
			n := env.paySeq
			env.mu.Unlock()
			_, _ = io.WriteString(w, `{"code":0,"data":{"id":"ord_`+strconv.Itoa(n)+`","state":"paid"}}`)
		case r.URL.Path == "/internal/rooms":
			_, _ = io.WriteString(w, `{"code":0,"data":{"id":"room_1"}}`)
		default:
			_, _ = io.WriteString(w, `{"code":0,"data":{"decision":"allow"}}`)
		}
	}))
	t.Cleanup(env.srv.Close)
	t.Setenv("SERVICE_PROVIDER_URL", env.srv.URL)
	t.Setenv("SERVICE_RISK_URL", env.srv.URL)
	t.Setenv("SERVICE_BILLING_URL", env.srv.URL)
	t.Setenv("SERVICE_SIGNALING_URL", env.srv.URL)
	t.Setenv("SERVICE_NOTIFY_URL", env.srv.URL)
	// 建会话还有第 4 道闸门要调 safety 登记内容抽检任务。漏桩这一项时，
	// 请求会落到 ServiceURL 的默认值 127.0.0.1:18105：只要本机恰好起着
	// safety-svc 测试就"通过"，不起就 502——测试不能依赖宿主机上有没有跑服务。
	t.Setenv("SERVICE_SAFETY_URL", env.srv.URL)

	s := New()
	env.mux = http.NewServeMux()
	s.Register(env.mux)
	return env
}

func (e *idemEnv) createSession(t *testing.T, uid, key string) (int, string, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sessions",
		strings.NewReader(`{"provider_id":"prv_001","minutes":10}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Gateway", "1")
	req.Header.Set("X-User-ID", uid)
	req.Header.Set("X-User-Role", "user")
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	var env struct {
		Data struct {
			Session struct {
				ID      string `json:"id"`
				OrderID string `json:"order_id"`
			} `json:"session"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &env)
	return rec.Code, env.Data.Session.ID, rec.Header().Get("Idempotent-Replay")
}

func TestCreateSessionIdempotentKeyPreventsDuplicateOrder(t *testing.T) {
	env := newIdemEnv(t)

	code, sid1, replay := env.createSession(t, "usr_1", "create-1")
	if code != http.StatusCreated || sid1 == "" || replay != "" {
		t.Fatalf("首次应真实创建，实际 code=%d sid=%s replay=%s", code, sid1, replay)
	}
	if env.orderSeq != 1 || env.paySeq != 1 {
		t.Fatalf("首次应只下一次单、只付一次，实际 order=%d pay=%d", env.orderSeq, env.paySeq)
	}

	// 客户端因超时重试同一逻辑请求：必须回放，而不是再下一单。
	code, sid2, replay := env.createSession(t, "usr_1", "create-1")
	if code != http.StatusCreated || sid2 != sid1 {
		t.Fatalf("同键重试应返回同一个会话，实际 code=%d sid=%s（首次 %s）", code, sid2, sid1)
	}
	if replay != "true" {
		t.Fatal("回放响应应带 Idempotent-Replay: true")
	}
	if env.orderSeq != 1 || env.paySeq != 1 {
		t.Fatalf("重试不得重复下单/扣款，实际 order=%d pay=%d", env.orderSeq, env.paySeq)
	}

	// 换一个键就是另一次逻辑请求，必须真的执行。
	code, sid3, _ := env.createSession(t, "usr_1", "create-2")
	if code != http.StatusCreated || sid3 == sid1 {
		t.Fatalf("不同键应创建新会话，实际 code=%d sid=%s", code, sid3)
	}
	if env.orderSeq != 2 {
		t.Fatalf("不同键应产生第二笔订单，实际 %d", env.orderSeq)
	}
}

func TestCreateSessionWithoutKeyStillWorks(t *testing.T) {
	env := newIdemEnv(t)
	if code, sid, _ := env.createSession(t, "usr_1", ""); code != http.StatusCreated || sid == "" {
		t.Fatalf("不带幂等键的请求行为不应改变，实际 %d", code)
	}
	if code, _, _ := env.createSession(t, "usr_1", ""); code != http.StatusCreated {
		t.Fatalf("不带键时不做去重，第二次也应成功，实际 %d", code)
	}
	if env.orderSeq != 2 {
		t.Fatalf("不带键应各执行一次，实际 %d 笔订单", env.orderSeq)
	}
}

func TestCreateSessionIdempotencyIsPerUser(t *testing.T) {
	env := newIdemEnv(t)
	code, sidA, _ := env.createSession(t, "usr_a", "shared-key")
	if code != http.StatusCreated {
		t.Fatalf("用户 A 首次创建失败：%d", code)
	}
	code, sidB, replay := env.createSession(t, "usr_b", "shared-key")
	if code != http.StatusCreated || sidB == sidA || replay == "true" {
		t.Fatalf("不同用户用同一个键必须各自执行，实际 code=%d sid=%s replay=%s", code, sidB, replay)
	}
	if env.orderSeq != 2 {
		t.Fatalf("两个用户应各有一笔订单，实际 %d", env.orderSeq)
	}
}
