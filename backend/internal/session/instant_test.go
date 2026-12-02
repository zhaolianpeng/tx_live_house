package session

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

// v3.30 即时倾诉：只钉四条最容易被"优化"掉的边界：
//   - 排队不扣费，扣费只发生在匹配成功那一刻；
//   - 同一服务者跨实例只有一个匹配者拿到租约；
//   - 角色闸门（用户不能接单、主播不能发起匹配）在服务内独立生效；
//   - 服务未开始就取消 / 同意书超时，退款必须真的发出去。

type instantEnv struct {
	charges  atomic.Int32
	refunds  atomic.Int32
	chargeMu sync.Mutex
	lastRef  string
	// v3.60：user-svc 状态桩可控值（"" = 正常），供 frozen 拦截测试切换。
	userStatus atomic.Value // string
}

func newInstantEnv(t *testing.T) *instantEnv {
	t.Helper()
	env := &instantEnv{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		body, _ := io.ReadAll(r.Body)
		raw := string(body)
		ok := func(data string) {
			_, _ = io.WriteString(w, `{"code":0,"data":`+data+`}`)
		}
		switch {
		case r.URL.Path == "/api/v1/risk/evaluate":
			ok(`{"decision":"allow","score":0}`)
		case r.URL.Path == "/internal/audit":
			ok(`{"id":"aud_1"}`)
		case r.URL.Path == "/internal/notifications":
			ok(`{"id":"ntf_1"}`)
		case r.URL.Path == "/internal/providers":
			ok(`{"items":[{"id":"prv_1","user_id":"usr_p","review_status":"approved","online":true}]}`)
		case r.URL.Path == "/internal/rooms":
			ok(`{"id":"room_1","token":"tk_1","expires_at":"2027-01-01T00:00:00Z"}`)
		case strings.HasPrefix(r.URL.Path, "/internal/rooms/") && strings.HasSuffix(r.URL.Path, "/close"):
			ok(`{"closed":true}`)
		case r.URL.Path == "/internal/safety/register":
			ok(`{"id":"case_1"}`)
		case r.URL.Path == "/internal/coins/charge":
			env.chargeMu.Lock()
			env.lastRef = fieldOf(raw, "ref")
			env.chargeMu.Unlock()
			env.charges.Add(1)
			ok(`{"coins":300}`)
		case r.URL.Path == "/internal/coins/refund":
			env.refunds.Add(1)
			ok(`{"coins":300}`)
		case r.URL.Path == "/internal/orders":
			ok(`{"id":"ord_inst_1","state":"frozen","amount_fen":3000}`)
		case strings.HasPrefix(r.URL.Path, "/internal/orders/") && strings.HasSuffix(r.URL.Path, "/pay"):
			ok(`{"id":"ord_inst_1","state":"paid","channel":"coins"}`)
		case strings.HasPrefix(r.URL.Path, "/internal/orders/") && strings.HasSuffix(r.URL.Path, "/refund"):
			env.refunds.Add(1)
			ok(`{"id":"ord_inst_1","state":"refunded"}`)
		case strings.HasPrefix(r.URL.Path, "/internal/orders/") && strings.HasSuffix(r.URL.Path, "/settle"):
			ok(`{"id":"ord_inst_1","state":"settled"}`)
		case strings.HasPrefix(r.URL.Path, "/internal/users/") && strings.HasSuffix(r.URL.Path, "/status"):
			st, _ := env.userStatus.Load().(string)
			ok(`{"user_id":"usr_p","status":"` + st + `"}`)
		default:
			ok(`{}`)
		}
	}))
	t.Cleanup(srv.Close)
	for _, k := range []string{"SERVICE_PROVIDER_URL", "SERVICE_RISK_URL", "SERVICE_BILLING_URL",
		"SERVICE_SIGNALING_URL", "SERVICE_NOTIFY_URL", "SERVICE_SAFETY_URL", "SERVICE_USER_URL"} {
		t.Setenv(k, srv.URL)
	}
	return env
}

func instantBroadcast(s *Service, auto bool) shared.Broadcast {
	b := shared.Broadcast{
		ID: "brd_inst", UserID: "usr_p", ProviderID: "prv_1", Title: "即时倾听",
		Category: "emotion", RatePerMinFen: 200, State: "live", StartedAt: shared.Now(),
		CreatedAt: shared.Now(), InstantEnabled: true, InstantAutoAccept: auto, InstantMaxMinutes: 30,
	}
	s.broadcasts.Put(b)
	return b
}

func instantRequest(s *Service) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	s.createInstantRequest(rec, asRole(http.MethodPost, "/api/v1/instant/requests", "usr_u", "user",
		`{"category":"emotion","minutes":15,"anonymous":true,"mood":2,"note":"最近睡不着"}`))
	return rec
}

func TestInstantQueueDoesNotChargeWithoutProvider(t *testing.T) {
	env := newInstantEnv(t)
	s := New()
	rec := instantRequest(s)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create request = %d %s", rec.Code, rec.Body.String())
	}
	var envp shared.Envelope
	decodeJSON(t, rec.Body.Bytes(), &envp)
	d, _ := envp.Data.(map[string]any)
	r, _ := d["request"].(map[string]any)
	if r["state"] != instantStateQueued {
		t.Fatalf("state = %v, want queued", r["state"])
	}
	if env.charges.Load() != 0 {
		t.Fatalf("排队阶段不应扣费，实际 %d 次", env.charges.Load())
	}
}

func TestInstantMatchChargesOnceAndCreatesSession(t *testing.T) {
	env := newInstantEnv(t)
	s := New()
	instantBroadcast(s, true)
	rec := instantRequest(s)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create request = %d %s", rec.Code, rec.Body.String())
	}
	reqs := s.instantRequests.List()
	if len(reqs) != 1 || reqs[0].State != instantStateAccepted {
		t.Fatalf("instant request state = %+v", reqs)
	}
	if reqs[0].SessionID == "" {
		t.Fatal("匹配成功应建立会话")
	}
	if sess, ok := s.sessions.Get(reqs[0].SessionID); !ok || sess.InstantRequestID != reqs[0].ID {
		t.Fatalf("session 未标记来源：%+v %v", sess, ok)
	}
	if env.charges.Load() != 1 {
		t.Fatalf("扣费次数 = %d, want 1", env.charges.Load())
	}
	if !strings.Contains(env.lastRef, "inst:") {
		t.Fatalf("扣币幂等键应复用请求号，实际 %q", env.lastRef)
	}
	// 重试不应再扣费：同一个请求号派生同一个键。
	if got := s.instantClaims.List(); len(got) != 1 || got[0].RequestID != reqs[0].ID {
		t.Fatalf("claim 未正确登记：%+v", got)
	}
}

func TestInstantClaimSingleWriter(t *testing.T) {
	s := New()
	id := instantClaimID("brd_shared")
	var created atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			_, ok := s.instantClaims.Create(shared.InstantClaim{
				ID: id, BroadcastID: "brd_shared", RequestID: fmt.Sprintf("irq_%d", n),
				ExpiresAt: time.Now().Add(time.Minute).Format(time.RFC3339), CreatedAt: shared.Now(),
			})
			if ok {
				created.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if created.Load() != 1 {
		t.Fatalf("50 个并发只应有 1 个拿到租约，实际 %d", created.Load())
	}
}

func TestInstantClaimTakeoverAfterRelease(t *testing.T) {
	s := New()
	if !s.claimInstant("brd_take", "irq_a", time.Minute) {
		t.Fatal("首次抢租约应成功")
	}
	if s.claimInstant("brd_take", "irq_b", time.Minute) {
		t.Fatal("租约有效期内不能被第二次请求抢走")
	}
	s.releaseInstantClaim("brd_take", "irq_a")
	if !s.claimInstant("brd_take", "irq_b", time.Minute) {
		t.Fatal("已释放的租约必须可被接管，否则该服务者会永久退出匹配池")
	}
	got, _ := s.instantClaims.Get(instantClaimID("brd_take"))
	if got.RequestID != "irq_b" {
		t.Fatalf("租约仍属于 %s", got.RequestID)
	}
}

func TestInstantRmbFlagGateAndPreauth(t *testing.T) {
	env := newInstantEnv(t)
	// 默认关闭：即使带了 method_id 也不能走人民币。
	rec := httptest.NewRecorder()
	s := New()
	s.createInstantRequest(rec, asRole(http.MethodPost, "/api/v1/instant/requests", "usr_u", "user",
		`{"category":"emotion","minutes":10,"pay_with":"rmb","method_id":"pm_1"}`))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("feature flag 默认关闭时 rmb 应 400，实际 %d", rec.Code)
	}

	// 显式打开 + mock 机构：匹配时改走 preauth/capture，不再扣金币。
	t.Setenv("INSTANT_RMB_ENABLED", "true")
	t.Setenv("PAY_PROVIDER", "mock")
	b := shared.Broadcast{
		ID: "brd_rmb", UserID: "usr_p", ProviderID: "prv_1", Title: "人民币即时",
		Category: "emotion", RatePerMinFen: 200, State: "live", StartedAt: shared.Now(),
		CreatedAt: shared.Now(), InstantEnabled: true, InstantAutoAccept: true, InstantMaxMinutes: 30,
	}
	s.broadcasts.Put(b)
	rec = httptest.NewRecorder()
	s.createInstantRequest(rec, asRole(http.MethodPost, "/api/v1/instant/requests", "usr_u", "user",
		`{"category":"emotion","minutes":10,"pay_with":"rmb","method_id":"pm_1"}`))
	if rec.Code != http.StatusCreated {
		t.Fatalf("rmb 匹配 = %d %s", rec.Code, rec.Body.String())
	}
	reqs := s.instantRequests.List()
	if len(reqs) != 1 || reqs[0].State != instantStateAccepted {
		t.Fatalf("rmb 匹配状态 = %+v", reqs)
	}
	if reqs[0].PayWith != "preauth" || reqs[0].MethodID != "pm_1" {
		t.Fatalf("rmb 应折叠为 preauth 并保留 method_id：%+v", reqs[0])
	}
	if env.charges.Load() != 0 {
		t.Fatalf("preauth 分支不应扣金币，实际 %d 次", env.charges.Load())
	}

	// 公开邀请接口不能绕过开关直接 preauth（用另一场次避开 busy 状态）。
	s.broadcasts.Put(shared.Broadcast{
		ID: "brd_pub", UserID: "usr_p", ProviderID: "prv_1", Category: "emotion",
		RatePerMinFen: 200, State: "live", StartedAt: shared.Now(), CreatedAt: shared.Now(),
	})
	rec = httptest.NewRecorder()
	s.createInvitation(rec, asRole(http.MethodPost, "/api/v1/invitations", "usr_u2", "user",
		`{"broadcast_id":"brd_pub","minutes":10,"pay_with":"preauth","method_id":"pm_1"}`))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("公开接口 preauth 应 400，实际 %d", rec.Code)
	}
}

func TestInstantRoleGates(t *testing.T) {
	newInstantEnv(t)
	s := New()
	rec := httptest.NewRecorder()
	s.createInstantRequest(rec, asRole(http.MethodPost, "/api/v1/instant/requests", "usr_p", "provider", `{}`))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("主播端发起匹配应 403，实际 %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	s.acceptInstantRequest(rec, asRole(http.MethodPost, "/api/v1/instant/requests/irq_1/accept", "usr_u", "user", `{}`))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("用户端接单应 403，实际 %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	s.enableInstant(rec, asRole(http.MethodPost, "/api/v1/broadcasts/brd_inst/instant", "usr_u", "user", `{}`))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("用户端开启即时接单应 403，实际 %d", rec.Code)
	}
}

func TestInstantCancelBeforeStartRefunds(t *testing.T) {
	env := newInstantEnv(t)
	s := New()
	instantBroadcast(s, true)
	instantRequest(s)
	req := s.instantRequests.List()[0]
	rec := httptest.NewRecorder()
	r := asRole(http.MethodPost, "/api/v1/instant/requests/"+req.ID+"/cancel", "usr_u", "user", `{}`)
	r.SetPathValue("id", req.ID)
	s.cancelInstantRequest(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("cancel = %d %s", rec.Code, rec.Body.String())
	}
	got, _ := s.instantRequests.Get(req.ID)
	if got.State != instantStateCancelled {
		t.Fatalf("state = %s, want cancelled", got.State)
	}
	if env.refunds.Load() < 1 {
		t.Fatal("服务未开始取消必须发起退款")
	}
}

func TestInstantConsentTimeoutRefunds(t *testing.T) {
	env := newInstantEnv(t)
	s := New()
	instantBroadcast(s, true)
	instantRequest(s)
	req := s.instantRequests.List()[0]
	sess, _ := s.sessions.Get(req.SessionID)
	_, _, _ = s.sessions.Mutate(sess.ID, func(v *shared.Session) error {
		v.CreatedAt = time.Now().Add(-time.Hour).Format(time.RFC3339)
		return nil
	})
	reqHTTP, _ := http.NewRequest(http.MethodPost, "http://session-svc/internal/calls/sweep", nil)
	s.expireInstantSweep(reqHTTP)
	got, _ := s.instantRequests.Get(req.ID)
	if got.State != instantStateExpired {
		t.Fatalf("同意书超时 state = %s, want expired", got.State)
	}
	if env.refunds.Load() < 1 {
		t.Fatal("已扣费但未签同意书超时必须退款")
	}
}

func decodeJSON(t *testing.T, raw []byte, dst any) {
	t.Helper()
	if err := json.Unmarshal(raw, dst); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
}

// v3.60：主播处于应急冻结时，即时匹配的自动接麦必须被拦截且已扣费用退回。
// 自动接麦走内部合成请求（不经网关），是冻结拦截的最后一个洞口。
func TestInstantAutoAcceptBlockedWhenProviderFrozen(t *testing.T) {
	env := newInstantEnv(t)
	s := New()
	instantBroadcast(s, true)
	env.userStatus.Store("frozen")

	rec := instantRequest(s)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create request = %d %s", rec.Code, rec.Body.String())
	}
	reqs := s.instantRequests.List()
	if len(reqs) != 1 {
		t.Fatalf("instant requests = %+v", reqs)
	}
	if reqs[0].State == instantStateAccepted {
		t.Fatal("冻结主播的 auto_accept 场次不应被自动接麦")
	}
	if reqs[0].SessionID != "" {
		t.Fatal("冻结拦截后不应建立会话")
	}
	if env.charges.Load() != 1 {
		t.Fatalf("建单扣费应已发生（随后退回），实际 %d 次", env.charges.Load())
	}
	if env.refunds.Load() < 1 {
		t.Fatal("接麦被拦后已扣费用应原路退回")
	}
}
