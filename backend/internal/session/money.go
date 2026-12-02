package session

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// 资金出站动作的可靠投递（v2.9）
//
// 结算与退款都是 session-svc 主动调 billing-svc 的跨服务写。此前的调用是
// fire-and-forget（`_ = shared.Post(...)`），一次抖动就变成：
//   - 结算失败 → 用户被扣了钱但订单停在 paid、服务者拿不到分账；
//   - 退款失败 → 站内信告诉用户「已原路退回」，实际一分没退，
//     而且订单状态早已推进，sweep 再也不会扫到它（永久丢失）。
//
// 现在改为「先落账本地任务、再异步投递」：
//   1. 幂等登记：ID = hash(kind|order_id)，同一订单的同一动作只可能有一条任务
//      （跨实例靠 Create 的主键唯一性，进程内靠同一确定性主键）；
//   2. 认领租约：投递前用 Mutate 把 next_at 推到租约末端，避免并发重复投递；
//   3. 指数退避重试，永久性错误（4xx）直接 dead，不做无意义重试；
//   4. 每次登记 / 投递成功 / 重试 / 转 dead 都写审计链，dead 留待人工对账。
//
// 语义是 at-least-once：崩溃发生在「已扣款、未记账」之间时会重投一次，
// 依赖 billing 侧的幂等（同单已退款返回 idempotent 成功）收敛，不会重复退钱。
// ---------------------------------------------------------------------------

const (
	moneyKindSettle = "settle"
	moneyKindRefund = "refund"

	moneyStatePending = "pending"
	moneyStateDone    = "done"
	moneyStateDead    = "dead"
)

// errMoneySkip 表示「本次不该投递」（已终态 / 未到重试时间），不是失败。
var errMoneySkip = errors.New("money job skipped")

// moneyJobID 由「动作类型 + 订单号」确定性派生。
// 订单号是资金动作的天然幂等键：同一订单不可能需要退两次款、结算两次。
func moneyJobID(kind, orderID string) string {
	sum := sha256.Sum256([]byte(kind + "|" + orderID))
	return "mj_" + hex.EncodeToString(sum[:])[:20]
}

func moneyLease() time.Duration {
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("MONEY_LEASE_SECONDS"))); err == nil && v > 0 {
		return time.Duration(v) * time.Second
	}
	return 30 * time.Second
}

func moneyMaxAttempts() int {
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("MONEY_MAX_ATTEMPTS"))); err == nil && v > 0 {
		return v
	}
	return 6
}

// moneyBackoff 指数退避：5s → 15s → 45s → 2m15s → 6m45s，上限 30 分钟。
// 用确定性函数（不带抖动）便于单测与冒烟断言具体时刻。
func moneyBackoff(attempts int) time.Duration {
	if attempts < 1 {
		attempts = 1
	}
	d := 5 * time.Second
	for i := 1; i < attempts; i++ {
		d *= 3
		if d >= 30*time.Minute {
			return 30 * time.Minute
		}
	}
	return d
}

// enqueueMoney 幂等登记一笔资金出站任务，返回任务当前快照。
// orderID 为空（例如预约类补偿本就没有订单）时不建任务。
func (s *Service) enqueueMoney(req *http.Request, job shared.MoneyJob) shared.MoneyJob {
	if strings.TrimSpace(job.OrderID) == "" {
		return job
	}
	job.ID = moneyJobID(job.Kind, job.OrderID)
	if job.State == "" {
		job.State = moneyStatePending
	}
	if job.CreatedAt == "" {
		job.CreatedAt = shared.Now()
	}
	if job.NextAt == "" {
		job.NextAt = time.Now().Format(time.RFC3339)
	}
	job.UpdatedAt = shared.Now()

	got, created := s.moneyJobs.Create(job)
	if created {
		s.audit(req, "money-dispatcher", job.Kind+".enqueue", got.ID, fmt.Sprintf(
			"order=%s session=%s amount_fen=%d reason=%s", got.OrderID, got.SessionID, got.AmountFen, got.Reason))
	}
	return got
}

// refundOrder 登记并**立即尝试投递一次**退款任务。
// 正常链路上用户感受到的仍是「当场原路退回」；失败则不再是静默丢失，
// 而是留在任务表里按退避重试，并把原因暴露在补偿记录与审计链上。
func (s *Service) refundOrder(req *http.Request, orderID, sessionID, compID, reason string) shared.MoneyJob {
	job := s.enqueueMoney(req, shared.MoneyJob{
		Kind: moneyKindRefund, OrderID: orderID, SessionID: sessionID, CompID: compID, Reason: reason,
	})
	if job.State != moneyStatePending {
		return job
	}
	if delivered, ok := s.deliverMoney(req, job.ID); ok {
		return delivered
	}
	if cur, found := s.moneyJobs.Get(job.ID); found {
		return cur
	}
	return job
}

// settleOrder 登记并立即尝试投递一次结算任务。
func (s *Service) settleOrder(req *http.Request, orderID, sessionID string, amountFen, minutes int) shared.MoneyJob {
	job := s.enqueueMoney(req, shared.MoneyJob{
		Kind: moneyKindSettle, OrderID: orderID, SessionID: sessionID,
		AmountFen: amountFen, Minutes: minutes,
	})
	if job.State != moneyStatePending {
		return job
	}
	if delivered, ok := s.deliverMoney(req, job.ID); ok {
		return delivered
	}
	if cur, found := s.moneyJobs.Get(job.ID); found {
		return cur
	}
	return job
}

// dispatchMoney 是 sweep 的投递入口：把所有到期未完成的任务投一次。
func (s *Service) dispatchMoney(req *http.Request) {
	for _, j := range s.moneyJobs.Find(func(v shared.MoneyJob) bool { return v.State == moneyStatePending }) {
		if t, err := time.Parse(time.RFC3339, j.NextAt); err == nil && time.Now().Before(t) {
			continue
		}
		s.deliverMoney(req, j.ID)
	}
}

// deliverMoney 认领并投递一条任务。返回 (最新快照, 是否真正投递成功)。
//
// 认领用 Mutate 把 next_at 推到租约末端：同一时刻只有一个执行者能通过
// 「state=pending 且 已到期」的检查，崩溃后租约到点由下一轮 sweep 接手。
func (s *Service) deliverMoney(req *http.Request, id string) (shared.MoneyJob, bool) {
	claimed, ok, mutErr := s.moneyJobs.Mutate(id, func(v *shared.MoneyJob) error {
		if v.State != moneyStatePending {
			return errMoneySkip
		}
		if t, err := time.Parse(time.RFC3339, v.NextAt); err == nil && time.Now().Before(t) {
			return errMoneySkip
		}
		v.Attempts++
		v.NextAt = time.Now().Add(moneyLease()).Format(time.RFC3339)
		v.UpdatedAt = shared.Now()
		return nil
	})
	if !ok || mutErr != nil {
		return claimed, false
	}

	err := s.callMoney(req, claimed)
	if err == nil {
		done, _, _ := s.moneyJobs.Mutate(id, func(v *shared.MoneyJob) error {
			v.State, v.DeliveredAt, v.LastError = moneyStateDone, shared.Now(), ""
			v.NextAt, v.UpdatedAt = shared.Now(), shared.Now()
			return nil
		})
		s.markCompensation(claimed.CompID, moneyStateDone)
		s.audit(req, "money-dispatcher", claimed.Kind+".delivered", id, fmt.Sprintf(
			"order=%s attempts=%d amount_fen=%d", claimed.OrderID, claimed.Attempts, claimed.AmountFen))
		return done, true
	}

	reason := err.Error()
	permanent := permanentMoneyError(err)
	if permanent || claimed.Attempts >= moneyMaxAttempts() {
		dead, _, _ := s.moneyJobs.Mutate(id, func(v *shared.MoneyJob) error {
			v.State, v.LastError, v.UpdatedAt = moneyStateDead, reason, shared.Now()
			return nil
		})
		s.markCompensation(claimed.CompID, moneyStateDead)
		s.audit(req, "money-dispatcher", claimed.Kind+".dead", id, fmt.Sprintf(
			"order=%s attempts=%d permanent=%v err=%s", claimed.OrderID, claimed.Attempts, permanent, reason))
		// 死信 = 资金动作永久失败（退款没退出去 / 结算没结出去），
		// 必须主动叫醒值班：站内信之外推 webhook（v3.29 统一告警出口）。
		kindName := "结算"
		if claimed.Kind == "refund" {
			kindName = "退款"
		}
		shared.FireAlert(req.Context(), "critical", "session", "money_job_dead",
			kindName+"任务转死信（订单 "+claimed.OrderID+"）",
			fmt.Sprintf("任务 %s，金额 %d 分，尝试 %d 次，permanent=%v，最后错误：%s",
				id, claimed.AmountFen, claimed.Attempts, permanent, reason),
			id)
		log.Printf("[money] %s %s 转 dead（order=%s attempts=%d）: %s",
			claimed.Kind, id, claimed.OrderID, claimed.Attempts, reason)
		return dead, false
	}

	next := time.Now().Add(moneyBackoff(claimed.Attempts))
	retried, _, _ := s.moneyJobs.Mutate(id, func(v *shared.MoneyJob) error {
		v.LastError, v.NextAt, v.UpdatedAt = reason, next.Format(time.RFC3339), shared.Now()
		return nil
	})
	s.audit(req, "money-dispatcher", claimed.Kind+".retry", id, fmt.Sprintf(
		"order=%s attempts=%d next_at=%s err=%s", claimed.OrderID, claimed.Attempts, retried.NextAt, reason))
	return retried, false
}

func (s *Service) callMoney(req *http.Request, j shared.MoneyJob) error {
	switch j.Kind {
	case moneyKindSettle:
		return shared.Post(req.Context(), "billing", "/internal/orders/"+j.OrderID+"/settle",
			map[string]any{"amount_fen": j.AmountFen, "minutes": j.Minutes}, nil)
	case moneyKindRefund:
		return shared.Post(req.Context(), "billing", "/internal/orders/"+j.OrderID+"/refund",
			map[string]any{"reason": j.Reason}, nil)
	}
	return fmt.Errorf("未知的资金动作 %q", j.Kind)
}

// permanentMoneyError 区分「重试也没用」与「稍后还能成」：
// 4xx（除 408/425/429 这类可重试的）视为永久失败，5xx 与网络错误继续退避。
func permanentMoneyError(err error) bool {
	var se *shared.ServiceError
	if errors.As(err, &se) {
		switch se.Status {
		case http.StatusRequestTimeout, http.StatusTooEarly, http.StatusTooManyRequests:
			return false
		}
		return se.Status >= 400 && se.Status < 500
	}
	return false
}

// markCompensation 把投递结果回写到补偿记录，用户侧因此能看到
// 「退款处理中 / 已到账 / 需人工处理」，而不是永远显示 issued。
func (s *Service) markCompensation(compID, state string) {
	if compID == "" {
		return
	}
	_, _, _ = s.compensations.Mutate(compID, func(v *shared.Compensation) error {
		v.RefundState = state
		if state == moneyStateDone {
			v.State = "applied"
		}
		return nil
	})
}

// internalMoneyJobs 供运维与冒烟核对投递队列：dead 必须能被看见，否则等于没告警。
func (s *Service) internalMoneyJobs(w http.ResponseWriter, r *http.Request) {
	// 队列里有订单号、金额与失败原因，只对内网服务开放（网关不转发 /internal/*，
	// 这里再要求内部令牌，避免直连端口的旁路读取）。
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "仅内网服务可访问资金任务队列")
		return
	}
	items := s.moneyJobs.List()
	pending, done, dead := 0, 0, 0
	for _, j := range items {
		switch j.State {
		case moneyStatePending:
			pending++
		case moneyStateDone:
			done++
		case moneyStateDead:
			dead++
		}
	}
	shared.OK(w, r, map[string]any{
		"items": items, "total": len(items),
		"pending": pending, "done": done, "dead": dead,
	})
}
