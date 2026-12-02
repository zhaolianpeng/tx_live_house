package billing

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.35 预授权 / 请款 / 撤销适配层
//
// 这是本地契约，不是「已经能免密代扣」的声明：PAY_PROVIDER=log/mock 只在
// 开发环境跑通状态机；生产守卫强制 http + endpoint + secret，真实机构到位
// 时只需替换 callPayProvider 的报文转换，session / billing 业务状态机不动。
// ---------------------------------------------------------------------------

var (
	last4Pattern = regexp.MustCompile(`^\d{4}$`)
	tokenPattern = regexp.MustCompile(`^[A-Za-z0-9_.:-]{8,128}$`)
	cardPattern  = regexp.MustCompile(`^\d{12,}$`)
)

func preauthID(idem string) string {
	sum := sha256.Sum256([]byte(idem))
	return "pre_" + hex.EncodeToString(sum[:])[:16]
}

func (s *Service) callPayProvider(ctx context.Context, action string, payload map[string]any) (map[string]any, error) {
	provider := shared.PayProvider()
	if provider == "log" || provider == "mock" {
		// 假机构只回确定的 id 与状态，用于联调幂等；不做任何真实资金动作。
		idem, _ := payload["idem_key"].(string)
		return map[string]any{"id": preauthID(idem), "state": "ok", "provider": "mock"}, nil
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	url := strings.TrimRight(shared.PayEndpoint(), "/") + "/" + action
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Pay-Signature", shared.SignPayRequest(body))
	// v3.41 轮换：出站签名用活跃密钥，key-id 让机构知道用哪枚验。
	req.Header.Set("X-Pay-Key-ID", shared.ActivePayKeyID())
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// 用 ServiceError 携带状态码，v3.38 重试队列据此区分
		// 「4xx 机构明确拒绝（不重试）」与「5xx 瞬时故障（入队重试）」。
		return nil, &shared.ServiceError{
			Service: "pay-provider", Status: resp.StatusCode,
			Message: fmt.Sprintf("机构返回 HTTP %d", resp.StatusCode),
		}
	}
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Service) auditPay(r *http.Request, actor, action, target, payload string) {
	s.auditPayCtx(r.Context(), actor, action, target, payload)
}

// auditPayCtx 供后台 sweeper 使用（没有 HTTP 请求上下文）。
func (s *Service) auditPayCtx(ctx context.Context, actor, action, target, payload string) {
	_ = shared.Post(ctx, "risk", "/internal/audit", map[string]any{
		"actor": actor, "action": action, "target": target, "payload": payload,
	}, nil)
}

func (s *Service) bindPaymentMethod(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	var in struct {
		Token string `json:"token"`
		Brand string `json:"brand"`
		Last4 string `json:"last4"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if !tokenPattern.MatchString(in.Token) || cardPattern.MatchString(in.Token) || !last4Pattern.MatchString(in.Last4) {
		shared.Fail(w, r, http.StatusBadRequest, "只接受机构 token + 末四位，不托管卡号/CVV")
		return
	}
	if in.Brand != "visa" && in.Brand != "mastercard" && in.Brand != "unionpay" {
		shared.Fail(w, r, http.StatusBadRequest, "支付方式品牌不在白名单内")
		return
	}
	m := shared.PaymentMethod{
		ID: shared.NewID("pm"), UserID: uid, Token: in.Token,
		Brand: in.Brand, Last4: in.Last4, State: "active", CreatedAt: shared.Now(),
	}
	s.methods.Put(m)
	s.auditPay(r, uid, "payment.method.bind", m.ID, in.Brand+":"+in.Last4)
	// 刻意不回 token：任何响应、日志、审计都不出现机构凭据。
	shared.Created(w, r, map[string]any{"method": m})
}

func (s *Service) listPaymentMethods(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	items := s.methods.Find(func(m shared.PaymentMethod) bool {
		return m.UserID == uid && m.State == "active"
	})
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}

func (s *Service) revokePaymentMethod(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	id := r.PathValue("id")
	m, ok := s.methods.Get(id)
	if !ok || m.UserID != uid {
		shared.Fail(w, r, http.StatusForbidden, "只能解绑本人的支付方式")
		return
	}
	_, _, err := s.methods.Mutate(id, func(v *shared.PaymentMethod) error {
		v.State = "revoked"
		return nil
	})
	if err != nil {
		shared.Fail(w, r, http.StatusBadGateway, err.Error())
		return
	}
	s.auditPay(r, uid, "payment.method.revoke", id, "")
	shared.OK(w, r, map[string]any{"revoked": true})
}

func (s *Service) paymentCapability(w http.ResponseWriter, r *http.Request) {
	ready := shared.InstantRmbReady()
	shared.OK(w, r, map[string]any{
		"instant_rmb_ready":   ready,
		"instant_rmb_enabled": shared.InstantRmbEnabled(),
		"provider":            shared.PayProvider(),
		"note":                "真实持牌机构接入前，即时匹配只支持金币余额；预授权适配层仅固定契约，不代表平台具备代扣资格",
	})
}

func (s *Service) preauth(w http.ResponseWriter, r *http.Request) {
	var in struct {
		UserID    string `json:"user_id"`
		OrderID   string `json:"order_id"`
		AmountFen int    `json:"amount_fen"`
		MethodID  string `json:"method_id"`
		IdemKey   string `json:"idem_key"`
	}
	if err := shared.Decode(r, &in); err != nil || in.IdemKey == "" || in.OrderID == "" || in.MethodID == "" || in.AmountFen <= 0 {
		shared.Fail(w, r, http.StatusBadRequest, "preauth 参数不完整")
		return
	}
	existing := s.preauths.Find(func(p shared.Preauthorization) bool { return p.IdemKey == in.IdemKey })
	if len(existing) > 0 {
		shared.OK(w, r, map[string]any{"preauth": existing[0], "idempotent": true})
		return
	}
	o, ok := s.orders.Get(in.OrderID)
	if !ok || o.UserID != in.UserID || o.State != "frozen" || o.AmountFen != in.AmountFen {
		shared.Fail(w, r, http.StatusBadRequest, "订单不存在、归属不符、金额不一致或状态非 frozen")
		return
	}
	m, ok := s.methods.Get(in.MethodID)
	if !ok || m.UserID != in.UserID || m.State != "active" {
		shared.Fail(w, r, http.StatusBadRequest, "支付方式不可用")
		return
	}
	id := preauthID(in.IdemKey)
	out, err := s.callPayProvider(r.Context(), "preauth", map[string]any{
		"preauth_id": id, "order_id": in.OrderID, "amount_fen": in.AmountFen,
		"method_token": m.Token, "idem_key": in.IdemKey,
	})
	if err != nil {
		shared.Fail(w, r, http.StatusBadGateway, "机构预授权失败："+err.Error())
		return
	}
	p := shared.Preauthorization{
		ID: id, UserID: in.UserID, OrderID: in.OrderID, MethodID: in.MethodID,
		AmountFen: in.AmountFen, State: "authorized", IdemKey: in.IdemKey,
		Provider: fmt.Sprint(out["provider"]), CreatedAt: shared.Now(), UpdatedAt: shared.Now(),
	}
	s.preauths.Put(p)
	s.auditPay(r, "system", "payment.preauth", p.ID, in.OrderID+":"+fmt.Sprint(in.AmountFen))
	shared.Created(w, r, map[string]any{"preauth": p})
}

func (s *Service) capture(w http.ResponseWriter, r *http.Request) {
	var in struct {
		PreauthID string `json:"preauth_id"`
		OrderID   string `json:"order_id"`
		AmountFen int    `json:"amount_fen"`
		IdemKey   string `json:"idem_key"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	p, ok := s.preauths.Get(in.PreauthID)
	if !ok || p.OrderID != in.OrderID || p.AmountFen != in.AmountFen {
		shared.Fail(w, r, http.StatusBadRequest, "预授权不存在或订单/金额不一致")
		return
	}
	if p.State == "captured" {
		shared.OK(w, r, map[string]any{"preauth": p, "idempotent": true})
		return
	}
	if p.State != "authorized" {
		shared.Fail(w, r, http.StatusConflict, "预授权已撤销或失败，不能请款")
		return
	}
	if _, err := s.callPayProvider(r.Context(), "capture", map[string]any{
		"preauth_id": p.ID, "order_id": p.OrderID, "amount_fen": p.AmountFen, "idem_key": in.IdemKey,
	}); err != nil {
		if permanentCaptureError(err) {
			// 4xx 是机构明确拒绝（参数错/额度不足/卡无效），重试也没用：
			// 直接失败让调用方走原有 void 分支，不误入队列空转。
			shared.Fail(w, r, http.StatusBadGateway, "机构拒绝请款（不可重试）："+err.Error())
			return
		}
		// 瞬时故障（5xx / 网络抖动）：先落重试队列，预授权保持 authorized，
		// 订单保持 frozen。调用方据此创建「请款中」的邀请，接麦前由 sweeper
		// 确认请款结果——绝不把「机构抖动一次」变成用户邀请直接失败。
		job := s.enqueueCapture(r, p, in.IdemKey, err.Error())
		shared.WriteJSON(w, http.StatusAccepted, shared.Envelope{
			Code:      0,
			Message:   "机构请款失败，已入队异步重试",
			Data:      map[string]any{"retry": true, "job_id": job.ID, "state": job.State, "preauth": p},
			RequestID: shared.RequestID(r),
		})
		return
	}
	updated, _, mutErr := s.preauths.Mutate(p.ID, func(v *shared.Preauthorization) error {
		if v.State != "authorized" {
			return shared.ErrBadRequest
		}
		v.State, v.UpdatedAt = "captured", shared.Now()
		return nil
	})
	if mutErr != nil {
		shared.Fail(w, r, http.StatusConflict, "预授权状态并发变更")
		return
	}
	// 请款成功后才推进订单；若订单已被其他路径置为 paid，按幂等成功处理。
	if order, code, msg := s.markPaid(r.Context(), p.OrderID, "preauth", "system", "预授权请款"); code != 0 {
		_, _ = s.callPayProvider(r.Context(), "void", map[string]any{
			"preauth_id": p.ID, "reason": "order_mark_paid_failed:" + msg, "idem_key": in.IdemKey + ":auto-void",
		})
		_, _, _ = s.preauths.Mutate(p.ID, func(v *shared.Preauthorization) error {
			v.State = "voided"
			return nil
		})
		shared.Fail(w, r, code, "订单推进失败，已自动撤销预授权："+msg)
		return
	} else {
		_ = order
	}
	s.auditPay(r, "system", "payment.capture", p.ID, p.OrderID)
	shared.OK(w, r, map[string]any{"preauth": updated})
}

func (s *Service) voidPreauth(w http.ResponseWriter, r *http.Request) {
	var in struct {
		PreauthID string `json:"preauth_id"`
		Reason    string `json:"reason"`
		IdemKey   string `json:"idem_key"`
	}
	if err := shared.Decode(r, &in); err != nil || in.PreauthID == "" || in.Reason == "" {
		shared.Fail(w, r, http.StatusBadRequest, "撤销必须带 preauth_id 与 reason")
		return
	}
	p, ok := s.preauths.Get(in.PreauthID)
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "预授权不存在")
		return
	}
	if p.State == "voided" {
		shared.OK(w, r, map[string]any{"preauth": p, "idempotent": true})
		return
	}
	if p.State == "captured" {
		shared.Fail(w, r, http.StatusConflict, "已请款的预授权只能走订单退款，不能撤销")
		return
	}
	if _, err := s.callPayProvider(r.Context(), "void", map[string]any{
		"preauth_id": p.ID, "reason": in.Reason, "idem_key": in.IdemKey,
	}); err != nil {
		shared.Fail(w, r, http.StatusBadGateway, "机构撤销失败："+err.Error())
		return
	}
	updated, _, _ := s.preauths.Mutate(p.ID, func(v *shared.Preauthorization) error {
		v.State, v.Reason, v.UpdatedAt = "voided", in.Reason, shared.Now()
		return nil
	})
	s.auditPay(r, "system", "payment.void", p.ID, in.Reason)
	shared.OK(w, r, map[string]any{"preauth": updated})
}

func (s *Service) getPreauth(w http.ResponseWriter, r *http.Request) {
	p, ok := s.preauths.Get(r.PathValue("id"))
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "预授权不存在")
		return
	}
	shared.OK(w, r, map[string]any{"preauth": p})
}
