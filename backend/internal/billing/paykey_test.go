package billing

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"liveplatform/internal/shared"
)

// v3.41：密钥轮换状态端点——鉴权 + 快照内容（绝不回显密钥本身）。
func TestPayKeyStatusRequiresInternalAndHidesSecret(t *testing.T) {
	s := New()
	t.Setenv("PAY_SECRET", "k2:live-secret,k1:old-secret")
	t.Setenv("RECON_SECRET", "rk:recon-secret")

	rec := httptest.NewRecorder()
	s.payKeyStatus(rec, payReq(http.MethodGet, "/internal/payments/status", "", ""))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("状态端点应拒绝外部访问，实际 %d", rec.Code)
	}

	r := payReq(http.MethodGet, "/internal/payments/status", "", "")
	r.Header.Set("X-Internal-Token", shared.InternalToken())
	rec2 := httptest.NewRecorder()
	s.payKeyStatus(rec2, r)
	if rec2.Code != http.StatusOK {
		t.Fatalf("内网访问应 200，实际 %d", rec2.Code)
	}
	body := rec2.Body.String()
	if !strings.Contains(body, `"active_key_id":"k2"`) || !strings.Contains(body, `"grace_key_count":1`) {
		t.Fatalf("快照应含活跃密钥与宽限期数量：%s", body)
	}
	if !strings.Contains(body, `"active_key_id":"rk"`) {
		t.Fatalf("对账通道活跃密钥应在快照中：%s", body)
	}
	if strings.Contains(body, "live-secret") || strings.Contains(body, "old-secret") || strings.Contains(body, "recon-secret") {
		t.Fatal("状态快照绝不能泄露密钥本身")
	}
}

// 回调 handler 端到端：带 key-id 的机构回调在轮换并行期被正确验签。
func TestPayCallbackRotationEndToEnd(t *testing.T) {
	s := New()
	s.orders.Put(shared.Order{
		ID: "ord_rot", UserID: "usr_u", AmountFen: 100, State: "frozen",
		Channel: "wechat_pay", CreatedAt: shared.Now(),
	})
	t.Setenv("PAY_SECRET", "k2:new-active,k1:old-in-grace")
	ts := nowTS()
	nonce := "nonce-e2e"
	body := []byte(`{"order_id":"ord_rot","trade_no":"T_ROT","amount_fen":100,"status":"paid","channel":"wechat_pay","paid_at":"2026-12-01T10:00:00+08:00"}`)
	sig := signPayLocal("old-in-grace", ts, nonce, body)

	req := payReq(http.MethodPost, "/internal/payments/callback", "", string(body))
	req.Header.Set("X-Pay-Timestamp", ts)
	req.Header.Set("X-Pay-Nonce", nonce)
	req.Header.Set("X-Pay-Signature", sig)
	req.Header.Set("X-Pay-Key-ID", "k1") // 机构明确声明用旧密钥签
	rec := httptest.NewRecorder()
	s.payCallback(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("宽限期旧密钥回调应成功落账，实际 %d %s", rec.Code, rec.Body.String())
	}
	o, _ := s.orders.Get("ord_rot")
	if o.State != "paid" || o.TradeNo != "T_ROT" {
		t.Fatalf("回调应推进订单：%+v", o)
	}
}
