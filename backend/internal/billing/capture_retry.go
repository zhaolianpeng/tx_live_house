package billing

import (
	"context"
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
// v3.38 机构请款失败的重试队列
//
// 预授权请款是跨机构写：一次网络抖动或 5xx 不应该让「冻结额度已占、钱没扣到、
// 邀请直接失败」三件事同时发生。这里沿用 v2.9 MoneyJob 的手法：
//   1. 确定性主键（preauth_id）→ 一笔预授权只有一条重试任务；
//   2. 租约认领（next_at）→ 多实例并发只有一个执行者能投；
//   3. 指数退避 5s→15s→45s…，4xx 永久错误直接 dead；
//   4. 成功才推进订单，死信反向 void + 告警，不让冻结额度悬空。
//
// 与 MoneyJob 的关键区别：任务在 billing-svc 内直接调机构适配器，不跨服务——
// 失败发生在机构侧，重试也必须由持有机构协议的一方发起。任务表不存 token/cvv。
// ---------------------------------------------------------------------------

const (
	captureStatePending = "pending"
	captureStateDone    = "done"
	captureStateDead    = "dead"
)

var errCaptureSkip = errors.New("capture job skipped")

func captureJobID(preauthID string) string {
	sum := sha256.Sum256([]byte(preauthID))
	return "cj_" + hex.EncodeToString(sum[:])[:20]
}

func captureLease() time.Duration {
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("CAPTURE_LEASE_SECONDS"))); err == nil && v > 0 {
		return time.Duration(v) * time.Second
	}
	return 30 * time.Second
}

func captureMaxAttempts() int {
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("CAPTURE_MAX_ATTEMPTS"))); err == nil && v > 0 {
		return v
	}
	return 6
}

// captureBackoff 指数退避：5s → 15s → 45s → 2m15s → 6m45s，上限 30 分钟。
// 确定性（无抖动）便于单测与冒烟断言具体时刻；生产可引入抖动避免惊群。
func captureBackoff(attempts int) time.Duration {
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

// permanentCaptureError 区分「重试也没用」与「稍后还能成」：
// 4xx（除 408/425/429）视为永久失败，5xx 与网络错误继续退避。
func permanentCaptureError(err error) bool {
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

// enqueueCapture 幂等登记一笔请款重试任务。
// 已存在的任务（done/dead/pending）原样返回，避免重投覆盖终态。
func (s *Service) enqueueCapture(r *http.Request, p shared.Preauthorization, idemKey, reason string) shared.CaptureJob {
	job := shared.CaptureJob{
		ID: captureJobID(p.ID), PreauthID: p.ID, OrderID: p.OrderID, UserID: p.UserID,
		AmountFen: p.AmountFen, IdemKey: idemKey, State: captureStatePending,
		NextAt: time.Now().Format(time.RFC3339), LastError: reason,
		CreatedAt: shared.Now(), UpdatedAt: shared.Now(),
	}
	got, created := s.captureJobs.Create(job)
	if created {
		s.auditPay(r, "system", "payment.capture.enqueue", got.ID,
			fmt.Sprintf("preauth=%s order=%s amount_fen=%d reason=%s", p.ID, p.OrderID, p.AmountFen, reason))
	}
	return got
}

// dispatchCapture 是后台 sweeper 的投递入口：把所有到期未完成的任务投一次。
func (s *Service) dispatchCapture(ctx context.Context) {
	for _, j := range s.captureJobs.Find(func(v shared.CaptureJob) bool { return v.State == captureStatePending }) {
		if t, err := time.Parse(time.RFC3339, j.NextAt); err == nil && time.Now().Before(t) {
			continue
		}
		s.deliverCaptureJob(ctx, j.ID)
	}
}

// deliverCaptureJob 认领并投递一条重试任务，返回 (最新快照, 是否成功)。
// 认领用 Mutate 把 next_at 推到租约末端：只有「state=pending 且已到期」的执行者能通过。
func (s *Service) deliverCaptureJob(ctx context.Context, id string) (shared.CaptureJob, bool) {
	claimed, ok, mutErr := s.captureJobs.Mutate(id, func(v *shared.CaptureJob) error {
		if v.State != captureStatePending {
			return errCaptureSkip
		}
		if t, err := time.Parse(time.RFC3339, v.NextAt); err == nil && time.Now().Before(t) {
			return errCaptureSkip
		}
		v.Attempts++
		v.NextAt = time.Now().Add(captureLease()).Format(time.RFC3339)
		v.UpdatedAt = shared.Now()
		return nil
	})
	if !ok || mutErr != nil {
		return claimed, false
	}

	_, err := s.callPayProvider(ctx, "capture", map[string]any{
		"preauth_id": claimed.PreauthID, "order_id": claimed.OrderID,
		"amount_fen": claimed.AmountFen, "idem_key": claimed.IdemKey,
	})
	if err == nil {
		// 机构侧请款成功 → 推进预授权与订单状态（CAS 幂等）。
		_, _, _ = s.preauths.Mutate(claimed.PreauthID, func(v *shared.Preauthorization) error {
			if v.State == "authorized" {
				v.State, v.UpdatedAt = "captured", shared.Now()
			}
			return nil
		})
		if _, code, msg := s.markPaid(ctx, claimed.OrderID, "preauth", "capture-svc", "预授权请款重试成功"); code != 0 {
			// 订单推进失败（例如已退款）：重试成功也不能留下已请款未记账的洞。
			// 走 void 反向撤销并告警，由人工对账兜底。
			_, _ = s.callPayProvider(ctx, "void", map[string]any{
				"preauth_id": claimed.PreauthID, "reason": "order_mark_paid_failed:" + msg,
				"idem_key": claimed.IdemKey + ":auto-void",
			})
			_, _, _ = s.preauths.Mutate(claimed.PreauthID, func(v *shared.Preauthorization) error {
				v.State, v.Reason, v.UpdatedAt = "voided", msg, shared.Now()
				return nil
			})
			err = fmt.Errorf("订单推进失败：%s", msg)
		}
	}

	if err == nil {
		done, _, _ := s.captureJobs.Mutate(id, func(v *shared.CaptureJob) error {
			v.State, v.DeliveredAt, v.LastError = captureStateDone, shared.Now(), ""
			v.NextAt, v.UpdatedAt = shared.Now(), shared.Now()
			return nil
		})
		s.auditPayCtx(ctx, "capture-svc", "payment.capture.delivered", id,
			fmt.Sprintf("preauth=%s order=%s attempts=%d", claimed.PreauthID, claimed.OrderID, claimed.Attempts))
		return done, true
	}

	reason := err.Error()
	permanent := permanentCaptureError(err)
	if permanent || claimed.Attempts >= captureMaxAttempts() {
		dead, _, _ := s.captureJobs.Mutate(id, func(v *shared.CaptureJob) error {
			v.State, v.LastError, v.UpdatedAt = captureStateDead, reason, shared.Now()
			return nil
		})
		// 死信：反向撤销预授权 + 告警，不让冻结额度永久占着。
		_, _ = s.callPayProvider(ctx, "void", map[string]any{
			"preauth_id": claimed.PreauthID, "reason": "capture_retry_dead:" + reason,
			"idem_key": claimed.IdemKey + ":dead-void",
		})
		_, _, _ = s.preauths.Mutate(claimed.PreauthID, func(v *shared.Preauthorization) error {
			if v.State == "authorized" {
				v.State, v.Reason, v.UpdatedAt = "voided", reason, shared.Now()
			}
			return nil
		})
		s.auditPayCtx(ctx, "capture-svc", "payment.capture.dead", id,
			fmt.Sprintf("preauth=%s attempts=%d permanent=%v err=%s", claimed.PreauthID, claimed.Attempts, permanent, reason))
		shared.FireAlert(ctx, "critical", "billing", "capture_job_dead",
			"请款重试任务转死信（订单 "+claimed.OrderID+"）",
			fmt.Sprintf("任务 %s，预授权 %s，金额 %d 分，尝试 %d 次，permanent=%v，最后错误：%s",
				id, claimed.PreauthID, claimed.AmountFen, claimed.Attempts, permanent, reason),
			id)
		log.Printf("[capture] %s 转 dead（preauth=%s attempts=%d）: %s",
			id, claimed.PreauthID, claimed.Attempts, reason)
		return dead, false
	}

	next := time.Now().Add(captureBackoff(claimed.Attempts))
	retried, _, _ := s.captureJobs.Mutate(id, func(v *shared.CaptureJob) error {
		v.LastError, v.NextAt, v.UpdatedAt = reason, next.Format(time.RFC3339), shared.Now()
		return nil
	})
	s.auditPayCtx(ctx, "capture-svc", "payment.capture.retry", id,
		fmt.Sprintf("preauth=%s attempts=%d next_at=%s err=%s", claimed.PreauthID, claimed.Attempts, retried.NextAt, reason))
	return retried, false
}

// StartCaptureSweeper 启动后台定时重试。间隔可用 CAPTURE_SWEEP_SECONDS 覆盖。
func (s *Service) StartCaptureSweeper() {
	interval := 10
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("CAPTURE_SWEEP_SECONDS"))); err == nil && v > 0 {
		interval = v
	}
	go func() {
		ticker := time.NewTicker(time.Duration(interval) * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			s.dispatchCapture(context.Background())
		}
	}()
}

// ---------------------------------------------------------------------------
// 内网队列查询与手动重试（运维排障 + 冒烟断言用）
// ---------------------------------------------------------------------------

func (s *Service) listCaptureJobs(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "仅内网服务可访问请款重试队列")
		return
	}
	items := s.captureJobs.List()
	pending, done, dead := 0, 0, 0
	for _, j := range items {
		switch j.State {
		case captureStatePending:
			pending++
		case captureStateDone:
			done++
		case captureStateDead:
			dead++
		}
	}
	shared.OK(w, r, map[string]any{
		"items": items, "total": len(items),
		"pending": pending, "done": done, "dead": dead,
	})
}

func (s *Service) getCaptureJob(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "仅内网服务可访问请款重试队列")
		return
	}
	j, ok := s.captureJobs.Get(r.PathValue("id"))
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "请款任务不存在")
		return
	}
	shared.OK(w, r, map[string]any{"job": j})
}

// cancelCaptureJob 供邀请超时时反向撤销：邀请已 10 分钟未接麦，
// 但机构请款可能还在退避重试（最长 30 分钟）。若不取消，晚到的成功
// 会在邀请已取消后把订单置 paid —— 用户付了钱却没有服务。
func (s *Service) cancelCaptureJob(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "仅内网服务可取消请款重试")
		return
	}
	id := r.PathValue("id")
	j, ok := s.captureJobs.Get(id)
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "请款任务不存在")
		return
	}
	if j.State == captureStateDone {
		// 已请款成功：不能撤销，只能走订单退款（由调用方决定）。
		shared.Fail(w, r, http.StatusConflict, "请款已完成，不能撤销，请走订单退款")
		return
	}
	if j.State == captureStateDead {
		shared.OK(w, r, map[string]any{"job": j, "idempotent": true})
		return
	}
	_, _ = s.callPayProvider(r.Context(), "void", map[string]any{
		"preauth_id": j.PreauthID, "reason": "invitation_expired", "idem_key": j.IdemKey + ":cancel-void",
	})
	_, _, _ = s.preauths.Mutate(j.PreauthID, func(v *shared.Preauthorization) error {
		if v.State == "authorized" {
			v.State, v.Reason, v.UpdatedAt = "voided", "invitation_expired", shared.Now()
		}
		return nil
	})
	cancelled, _, _ := s.captureJobs.Mutate(id, func(v *shared.CaptureJob) error {
		v.State, v.LastError, v.UpdatedAt = captureStateDead, "cancelled:invitation_expired", shared.Now()
		return nil
	})
	s.auditPay(r, "session-svc", "payment.capture.cancel", id,
		fmt.Sprintf("preauth=%s order=%s reason=invitation_expired", j.PreauthID, j.OrderID))
	shared.OK(w, r, map[string]any{"job": cancelled})
}

func (s *Service) retryCaptureJob(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "仅内网服务可手动触发请款重试")
		return
	}
	id := r.PathValue("id")
	j, ok := s.captureJobs.Get(id)
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "请款任务不存在")
		return
	}
	if j.State == captureStateDone {
		shared.OK(w, r, map[string]any{"job": j, "idempotent": true})
		return
	}
	// 手动重试把任务改回 pending 并立即到期，下一次 dispatch 会认领。
	_, _, _ = s.captureJobs.Mutate(id, func(v *shared.CaptureJob) error {
		if v.State == captureStateDead {
			v.Attempts = 0 // 人工复核后放行，重新计数
		}
		v.State, v.NextAt, v.UpdatedAt = captureStatePending, shared.Now(), shared.Now()
		return nil
	})
	delivered, ok := s.deliverCaptureJob(r.Context(), id)
	shared.OK(w, r, map[string]any{"job": delivered, "delivered": ok})
}
