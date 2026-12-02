package session

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"liveplatform/internal/shared"
)

// v3.23：金币支付一对一连线邀请。
//
// 这一组用例只钉三件事，因为他们是这类「预付款支付」最容易出错的地方：
//   ① 选了金币就从余额扣，并且订单渠道记成 coins（账本据此记「预收款转收入」）；
//   ② 余额不足要明确告诉用户「去充值」，不能悄悄回落到人民币直付；
//   ③ 扣了币但订单没建成，必须立刻退回（否则钱没了、单也没有）。

type coinEnv struct {
	mu        sync.Mutex
	charge    int
	refunds   int
	channel   string
	chargeErr bool   // true = 余额不足（402）
	orderErr  bool   // true = 建单失败
	lastRef   string // 扣币幂等键
	// v3.24：券试算结果与下单原始报文（用于断言抵扣金额与 coupon_id 传参）。
	discountFen  int
	lastOrderRaw string
}

func newCoinEnv(t *testing.T) *coinEnv {
	t.Helper()
	env := &coinEnv{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		body, _ := io.ReadAll(r.Body)
		raw := string(body)
		switch {
		case r.URL.Path == "/internal/coins/charge":
			env.mu.Lock()
			env.charge++
			env.lastRef = fieldOf(raw, "ref")
			fail := env.chargeErr
			env.mu.Unlock()
			if fail {
				w.WriteHeader(http.StatusPaymentRequired)
				_, _ = io.WriteString(w, `{"code":402,"message":"金币余额不足"}`)
				return
			}
			_, _ = io.WriteString(w, `{"code":0,"data":{"coins":120}}`)
		case r.URL.Path == "/internal/coins/refund":
			env.mu.Lock()
			env.refunds++
			env.mu.Unlock()
			_, _ = io.WriteString(w, `{"code":0,"data":{"coins":120}}`)
		case r.URL.Path == "/internal/coupons/quote":
			env.mu.Lock()
			d := env.discountFen
			env.mu.Unlock()
			_, _ = io.WriteString(w, fmt.Sprintf(`{"code":0,"data":{"discount_fen":%d,"payable_fen":%d}}`, d, 1200-d))
		case r.URL.Path == "/internal/orders":
			env.mu.Lock()
			fail := env.orderErr
			env.lastOrderRaw = raw
			env.mu.Unlock()
			if fail {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"code":400,"message":"订单创建失败"}`)
				return
			}
			_, _ = io.WriteString(w, `{"code":0,"data":{"id":"ord_coin_1","state":"frozen","amount_fen":1200}}`)
		case strings.HasPrefix(r.URL.Path, "/internal/orders/") && strings.HasSuffix(r.URL.Path, "/pay"):
			env.mu.Lock()
			env.channel = fieldOf(raw, "channel")
			env.mu.Unlock()
			_, _ = io.WriteString(w, `{"code":0,"data":{"id":"ord_coin_1","state":"paid"}}`)
		default:
			_, _ = io.WriteString(w, `{"code":0,"data":{"decision":"allow"}}`)
		}
	}))
	t.Cleanup(srv.Close)
	for _, k := range []string{"SERVICE_PROVIDER_URL", "SERVICE_RISK_URL", "SERVICE_BILLING_URL",
		"SERVICE_SIGNALING_URL", "SERVICE_NOTIFY_URL", "SERVICE_SAFETY_URL", "SERVICE_USER_URL"} {
		t.Setenv(k, srv.URL)
	}
	return env
}

// fieldOf 从 JSON 文本里抠一个字符串字段（桩里够用，避免为一行引入解码器）。
func fieldOf(raw, key string) string {
	i := strings.Index(raw, `"`+key+`":"`)
	if i < 0 {
		return ""
	}
	rest := raw[i+len(key)+4:]
	if j := strings.Index(rest, `"`); j >= 0 {
		return rest[:j]
	}
	return ""
}

func liveBroadcast(s *Service) {
	s.broadcasts.Put(shared.Broadcast{
		ID: "bc_coin", UserID: "usr_p", ProviderID: "prv_1", Title: "金币支付用例",
		Category: "styling", RatePerMinFen: 120, State: "live", CreatedAt: shared.Now(),
	})
}

func TestInvitePaidWithCoinsChargesBalance(t *testing.T) {
	env := newCoinEnv(t)
	s := New()
	liveBroadcast(s)

	rec := httptest.NewRecorder()
	s.createInvitation(rec, asRole(http.MethodPost, "/api/v1/invitations", "usr_u", "user",
		`{"broadcast_id":"bc_coin","minutes":10,"pay_with":"coins"}`))
	if rec.Code != http.StatusCreated {
		t.Fatalf("want 201, got %d: %s", rec.Code, rec.Body.String())
	}
	// 10 分钟 × 120 分 = 1200 分 = 120 金币。
	if env.charge != 1 {
		t.Fatalf("want 1 charge call, got %d", env.charge)
	}
	if env.channel != "coins" {
		t.Fatalf("order must be paid with channel=coins, got %q", env.channel)
	}
	envMap := envelope(t, rec).Data.(map[string]any)
	if envMap["paid_with"] != "coins" {
		t.Fatalf("response must echo paid_with=coins: %+v", envMap)
	}
	// 邀请记录也要记住支付方式：退款文案靠它区分「退人民币」与「退金币」。
	inv := s.invitations.Find(func(x shared.Invitation) bool { return x.UserID == "usr_u" })
	if len(inv) != 1 || inv[0].PayWith != "coins" {
		t.Fatalf("invitation must carry pay_with=coins: %+v", inv)
	}
}

func TestInviteCoinsInsufficientIsPaymentRequired(t *testing.T) {
	env := newCoinEnv(t)
	env.chargeErr = true
	s := New()
	liveBroadcast(s)

	rec := httptest.NewRecorder()
	s.createInvitation(rec, asRole(http.MethodPost, "/api/v1/invitations", "usr_u", "user",
		`{"broadcast_id":"bc_coin","minutes":10,"pay_with":"coins"}`))
	if rec.Code != http.StatusPaymentRequired {
		t.Fatalf("want 402 on insufficient coins, got %d: %s", rec.Code, rec.Body.String())
	}
	// 关键：余额不足时**不建单、不回落直付**。悄悄改走人民币会让用户
	// 以为自己用的是余额，等看到银行扣款才发现——这是最典型的「支付体验事故」。
	if env.channel != "" {
		t.Fatalf("must not fall back to rmb payment, got channel=%q", env.channel)
	}
	if s.invitations.Count() != 0 {
		t.Fatalf("no invitation should be created, got %d", s.invitations.Count())
	}
}

func TestInviteCoinsRollBackWhenOrderFails(t *testing.T) {
	env := newCoinEnv(t)
	env.orderErr = true
	s := New()
	liveBroadcast(s)

	rec := httptest.NewRecorder()
	s.createInvitation(rec, asRole(http.MethodPost, "/api/v1/invitations", "usr_u", "user",
		`{"broadcast_id":"bc_coin","minutes":10,"pay_with":"coins"}`))
	if rec.Code == http.StatusCreated {
		t.Fatalf("order failure must not return 201: %s", rec.Body.String())
	}
	if env.charge != 1 || env.refunds != 1 {
		t.Fatalf("want charge=1 refund=1 (rollback), got charge=%d refund=%d", env.charge, env.refunds)
	}
}

// 默认仍是人民币直付：老客户端不发 pay_with 时必须行为不变（兼容性不变量）。
func TestInviteDefaultsToRmb(t *testing.T) {
	env := newCoinEnv(t)
	s := New()
	liveBroadcast(s)

	rec := httptest.NewRecorder()
	s.createInvitation(rec, asRole(http.MethodPost, "/api/v1/invitations", "usr_u", "user",
		`{"broadcast_id":"bc_coin","minutes":10}`))
	if rec.Code != http.StatusCreated {
		t.Fatalf("want 201, got %d: %s", rec.Code, rec.Body.String())
	}
	if env.charge != 0 || env.channel != "wechat_pay" {
		t.Fatalf("default path must stay rmb: charge=%d channel=%q", env.charge, env.channel)
	}
}

func TestInviteRejectsUnknownPayWith(t *testing.T) {
	newCoinEnv(t)
	s := New()
	liveBroadcast(s)
	rec := httptest.NewRecorder()
	s.createInvitation(rec, asRole(http.MethodPost, "/api/v1/invitations", "usr_u", "user",
		`{"broadcast_id":"bc_coin","minutes":10,"pay_with":"credits"}`))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown pay_with must be 400, got %d: %s", rec.Code, rec.Body.String())
	}
}
