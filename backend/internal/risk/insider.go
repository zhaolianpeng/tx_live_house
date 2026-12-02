package risk

import (
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.49 内部人操作异常检测（insider anomaly detection）。
//
// v3.48 给证据调阅加了审计，但「留痕」只是记录，不是「发现」——如果没人
// 盯着审计流，管理员账号被盗或内部滥用依然要等到损失发生才被察觉。
// 安全审计的价值不在「记了」，在「异常时有人被叫醒」。
//
// 设计：**聚合在审计流的写入点上**。所有管理动作本来都要过 appendAudit
// 入链（v1.1 的铁律），在 risk 侧对审计流做滑窗聚合，一行调用方代码都不用改：
//   - 证据调阅（evidence.access）每小时 ≥ 10 次——v3.48 诚实边界标注的方向；
//   - 申诉复核（appeal.decide / appeal.overturn_first）每小时 ≥ 15 次；
//   - 安全工单处置（safety.review）每小时 ≥ 15 次；
//   - 管理员停用他人 MFA（admin.mfa.disable）每小时 ≥ 2 次——高危动作，低容忍。
//
// 触发后：写 RiskEvent（管理端风控事件可见）+ 审计 insider.alert +
// 通知**除当事人外**的全部管理员——查证的人不能只听当事人一面之词。
// 同一 (actor, action) 在同一窗口只告一次（幂等），告警之后继续计数，
// 窗口滚过阈值不重复轰炸。
//
// **诚实边界**：本检测只「叫人」不「动手」——不自动封禁管理员账号，
// 处置权与责任在人工与治理层（封禁管理员本身是高危操作，交给自动化
// 等于把双人复核变成了单机自动）。滑窗在内存里，重启清零——审计链本身
// 是持久的，事后仍可全量回溯；窗口只是实时叫醒的手段。
// ---------------------------------------------------------------------------

// insiderWatch 是受监视动作与各自的小时阈值。
var insiderWatch = map[string]int{
	"evidence.access":       10,
	"appeal.decide":         15,
	"appeal.overturn_first": 15,
	"safety.review":         15,
	"admin.mfa.disable":     2,
}

// insiderWindow 是滑窗长度。
const insiderWindow = time.Hour

// insiderCounter 按 (actor, action) 聚合窗口内的动作时间戳。
type insiderCounter struct {
	mu      sync.Mutex
	hits    map[string][]time.Time
	alerted map[string]time.Time // 上次告警时间（同一窗口幂等）
}

func newInsiderCounter() *insiderCounter {
	return &insiderCounter{hits: map[string][]time.Time{}, alerted: map[string]time.Time{}}
}

func key(actor, action string) string { return actor + "|" + action }

// record 记录一次动作，返回窗口内计数与是否需要告警（本窗口未告过且达到阈值）。
func (c *insiderCounter) record(actor, action string, now time.Time) (int, bool) {
	limit, watched := insiderWatch[action]
	if !watched {
		return 0, false
	}
	k := key(actor, action)
	c.mu.Lock()
	defer c.mu.Unlock()
	cutoff := now.Add(-insiderWindow)
	kept := c.hits[k][:0]
	for _, t := range c.hits[k] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	kept = append(kept, now)
	c.hits[k] = kept
	if last, ok := c.alerted[k]; ok && last.After(cutoff) {
		return len(kept), false // 本窗口已告警过，不再重复
	}
	if len(kept) >= limit {
		c.alerted[k] = now
		return len(kept), true
	}
	return len(kept), false
}

// systemActor 是内网服务与系统自身的审计主体：它们是管道不是操作者，
// 高频写入是正常运转，不参与异常计数。
func systemActor(actor string) bool {
	switch actor {
	case "", "system", "safety-svc", "session-svc", "billing-svc", "user-svc", "notify-svc", "risk-svc":
		return true
	}
	return strings.HasSuffix(actor, "-svc") || actor == "auto-policy"
}

// checkInsider 在审计入链后执行（appendAudit 的收尾步骤）。
// 告警动作本身也入链——「风控叫醒过谁」同样要可追责。
func (s *Service) checkInsider(r *http.Request, actor, action, target string) {
	if systemActor(actor) {
		return
	}
	count, alert := s.insider.record(actor, action, time.Now())
	if !alert {
		return
	}
	limit := insiderWatch[action]
	e := shared.RiskEvent{
		ID: shared.NewID("rev"), UserID: actor, Scene: "insider.anomaly", Score: 80,
		Decision: "alert", Reason: "1 小时内 " + action + " 达 " + itoa(count) + " 次（阈值 " + itoa(limit) + "），最近目标 " + target,
		CreatedAt: shared.Now(),
	}
	s.events.Put(e)
	s.writeAudit("risk-svc", "insider.alert", actor,
		"action="+action+" count="+itoa(count)+" window=1h target="+target)
	// 通知除当事人外的全部管理员：查证的人不能只听当事人一面之词。
	var admins struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	if err := shared.Get(r.Context(), "user", "/internal/users/admins", &admins); err == nil {
		for _, adm := range admins.Items {
			if adm.ID == actor {
				continue
			}
			_ = shared.Post(r.Context(), "notify", "/internal/notifications", map[string]any{
				"user_id": adm.ID, "title": "内部操作异常告警",
				"body": "管理员 " + actor + " 在 1 小时内执行 " + action + " 达 " + itoa(count) +
					" 次（阈值 " + itoa(limit) + "），请核实是否为本人操作或账号异常。最近目标：" + target,
			}, nil)
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// listInsider 给管理端看当前窗口的聚合视图（谁在密集执行什么）。
func (s *Service) listInsider(w http.ResponseWriter, r *http.Request) {
	if _, role, _ := shared.Identity(r); role != "admin" && !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "需要管理员权限")
		return
	}
	now := time.Now()
	type view struct {
		Actor  string `json:"actor"`
		Action string `json:"action"`
		Count  int    `json:"count"`
		Limit  int    `json:"limit"`
		Window string `json:"window"`
	}
	items := []view{}
	for k, ts := range s.insider.snapshot(now) {
		parts := strings.SplitN(k, "|", 2)
		if len(parts) != 2 {
			continue
		}
		items = append(items, view{Actor: parts[0], Action: parts[1],
			Count: len(ts), Limit: insiderWatch[parts[1]], Window: "1h"})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Count > items[j].Count })
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}

// snapshot 返回窗口内的计数快照（只含受监视动作）。
func (c *insiderCounter) snapshot(now time.Time) map[string][]time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	cutoff := now.Add(-insiderWindow)
	out := map[string][]time.Time{}
	for k, ts := range c.hits {
		kept := []time.Time{}
		for _, t := range ts {
			if t.After(cutoff) {
				kept = append(kept, t)
			}
		}
		if len(kept) > 0 {
			out[k] = kept
		}
	}
	return out
}
