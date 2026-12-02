package billing

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// 支付机构回调（v2.8）
//
// 资金链路的唯一合法「支付成功」来源。客户端直付（POST /orders/{id}/pay）
// 已降级为演示路径，生产环境关闭。
//
// 校验阶梯（任一不过即不落账）：
//   ① 验签 + 时间窗       → 401  防伪造、防旧报文重放
//   ② 字段完整性          → 400
//   ③ nonce 去重          → 409  防窗口内重复投递
//   ④ 订单存在            → 404
//   ⑤ 金额与订单一致      → 400  防「1 分钱买 100 元服务」
//   ⑥ 状态幂等            → 200 / 409
// ---------------------------------------------------------------------------

// PayNonce 是回调去重记录。键为 nonce 值，过期即清。
// 跨实例部署时由 MySQL 主键唯一约束兜底（见 deploy/sql/schema.sql）。
type PayNonce struct {
	ID        string `json:"id"`
	ExpiresAt string `json:"expires_at"`
}

func (n PayNonce) GetID() string { return n.ID }

type payCallbackIn struct {
	OrderID   string `json:"order_id"`
	TradeNo   string `json:"trade_no"`
	AmountFen int    `json:"amount_fen"`
	Status    string `json:"status"`
	Channel   string `json:"channel"`
	PaidAt    string `json:"paid_at"`
}

// payKeyStatus 内网快照：密钥轮换的配置状态（活跃密钥 ID、宽限期数量），
// 供运维确认轮换进行到哪一步——绝不回显密钥本身。
func (s *Service) payKeyStatus(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "仅内网服务可查看支付密钥配置")
		return
	}
	shared.OK(w, r, map[string]any{
		"pay":        shared.PayKeyStatus(),
		"recon":      map[string]any{"active_key_id": shared.ActiveReconKeyID()},
		"provider":   shared.PayProvider(),
		"mock_guard": "密钥列表变更通过环境变量 + 重启完成；本端点只读，不做任何写操作",
	})
}

func (s *Service) payCallback(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil {
		shared.Fail(w, r, http.StatusBadRequest, "读取回调报文失败")
		return
	}
	if err := shared.VerifyPayCallback(
		r.Header.Get("X-Pay-Key-ID"),
		r.Header.Get("X-Pay-Timestamp"), r.Header.Get("X-Pay-Nonce"),
		r.Header.Get("X-Pay-Signature"), body, time.Now(),
	); err != nil {
		status, msg := shared.PayCallbackError(err)
		shared.Fail(w, r, status, msg)
		return
	}

	var in payCallbackIn
	if err := shared.DecodeBytes(body, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(in.OrderID) == "" || strings.TrimSpace(in.TradeNo) == "" || in.AmountFen <= 0 {
		shared.Fail(w, r, http.StatusBadRequest, "回调缺少 order_id / trade_no / amount_fen")
		return
	}
	if in.Status != "paid" {
		// 当前只落「支付成功」；失败/关闭等状态显式拒绝而不是静默 200，
		// 否则机构侧会以为已处理而不再重试。
		shared.Fail(w, r, http.StatusBadRequest, "当前仅接受 status=paid 的支付成功回调，实际为："+in.Status)
		return
	}

	nonce := r.Header.Get("X-Pay-Nonce")
	if !s.claimNonce(nonce) {
		shared.Fail(w, r, http.StatusConflict, "回调 nonce 已处理（重放被拒绝）")
		return
	}

	o, ok := s.orders.Get(in.OrderID)
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "订单不存在")
		return
	}
	if o.AmountFen != in.AmountFen {
		_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
			"actor": "payment-gateway", "action": "order.pay.amount_mismatch", "target": o.ID,
			"payload": "回调金额与订单金额不一致，已拒绝落账：order=" +
				itoa(o.AmountFen) + " callback=" + itoa(in.AmountFen) + " trade_no=" + in.TradeNo,
		}, nil)
		shared.Fail(w, r, http.StatusBadRequest, "回调金额与订单金额不一致，已拒绝落账")
		return
	}

	// 幂等：机构重试是常态，同 trade_no 重复回调返回成功但不重复记账。
	if o.State == "paid" || o.State == "settled" {
		if o.TradeNo == in.TradeNo {
			// 幂等分支也要补一次金币入账：上一次可能「标记已支付成功、入账失败」，
			// 机构的重试正好是补偿机会（creditCoins 本身按订单号幂等）。
			_ = s.creditRecharge(r.Context(), o)
			shared.OK(w, r, map[string]any{"order": o, "idempotent": true})
			return
		}
		shared.Fail(w, r, http.StatusConflict, "该订单已由另一笔交易支付，请核对 trade_no")
		return
	}
	if o.State != "frozen" {
		shared.Fail(w, r, http.StatusConflict, "当前订单状态不允许支付确认："+o.State)
		return
	}

	channel := in.Channel
	if channel == "" {
		channel = "unmarked"
	}
	paidAt := in.PaidAt
	if paidAt == "" {
		paidAt = shared.Now()
	}
	paid, ok, mutErr := s.orders.Mutate(o.ID, func(v *shared.Order) error {
		if v.State != "frozen" {
			return shared.ErrBadRequest
		}
		v.State, v.Channel, v.PaidAt, v.TradeNo = "paid", channel, paidAt, in.TradeNo
		return nil
	})
	if mutErr != nil {
		if errors.Is(mutErr, shared.ErrBadRequest) {
			shared.Fail(w, r, http.StatusConflict, "订单状态已被并发修改，请以订单查询结果为准")
			return
		}
		shared.Fail(w, r, http.StatusInternalServerError, "订单状态写入失败："+mutErr.Error())
		return
	}
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "订单不存在")
		return
	}

	s.addLedger(paid.ID, "in", paid.UserID, "持牌支付机构收款："+in.TradeNo, paid.AmountFen)
	// 充值单在机构确认收款后才入账金币（幂等键 = 订单号）。
	_ = s.creditRecharge(r.Context(), paid)
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": "payment-gateway", "action": "order.pay.callback", "target": paid.ID,
		"payload": "支付回调确认：trade_no=" + in.TradeNo + " amount=" + itoa(in.AmountFen) +
			" channel=" + channel,
	}, nil)
	shared.OK(w, r, map[string]any{"order": paid, "idempotent": false})
}

// claimNonce 原子占用一个 nonce；返回 false 表示重复投递。
// 进程内用互斥锁串行化「查 + 写」，跨实例靠 pay_nonces 主键唯一约束。
func (s *Service) claimNonce(nonce string) bool {
	now := time.Now()
	s.nonceMu.Lock()
	defer s.nonceMu.Unlock()
	// 顺带清理过期记录，避免表无限增长。
	for _, n := range s.nonces.Find(func(n PayNonce) bool {
		exp, err := time.Parse(time.RFC3339, n.ExpiresAt)
		return err != nil || !now.Before(exp)
	}) {
		s.nonces.Delete(n.ID)
	}
	if _, exists := s.nonces.Get(nonce); exists {
		return false
	}
	s.nonces.Put(PayNonce{
		ID:        nonce,
		ExpiresAt: now.Add(2 * shared.PayCallbackWindow()).Format(time.RFC3339),
	})
	return true
}

func itoa(n int) string { return strconv.Itoa(n) }
