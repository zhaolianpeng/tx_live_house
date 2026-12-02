package risk

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.61 审计链锚定（checkpoint anchoring）：防「整链重写」。
//
// verifyAudit 重算哈希链只能证明「链内自洽」——持有数据库写权限的内部人
// 可以删除/改写历史条目并重算全部 prev_hash/hash，verify 照样 valid（v3.49
// 的异常检测看的是行为频次，不看存储完整性）。锚定提供外部参照：
//
//   risk 定期把链尾 (seq, hash) 推送到 notify 服务的独立锚点库（另一张表、
//   另一个进程、另一个快照文件）→ 对账时取 notify 最新锚点，与本地链在
//   该 seq 的哈希对比：
//     - 一致 → 锚点之后的新增条目继续用 verifyAudit 校验链内自洽；
//     - 不一致 / 锚点 seq 在本地链中不存在（被截断）→ 疑似整链重写。
//
// 攻击成本对比：重写整链需要同时改写两个服务的存储（且 notify 对同 seq
// 不同 hash 的锚点拒绝覆盖——「锚点被改写」本身会被上报冲突）。
//
// 定时锚定走后台 goroutine（默认 600 秒，AUDIT_ANCHOR_INTERVAL 可调，
// <=0 关闭）；管理员可手动触发；锚定失败只记日志不阻断业务（notify 不可达
// 时的诚实边界：锚点暂时缺失，链内 verify 不受影响）。
// ---------------------------------------------------------------------------

// anchorInterval 读定时锚定间隔（秒）；<=0 关闭定时锚定。
func anchorInterval() time.Duration {
	raw := strings.TrimSpace(shared.Env("AUDIT_ANCHOR_INTERVAL", "600"))
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 0
	}
	if n < 30 {
		n = 30 // 防误配成高频打 notify
	}
	return time.Duration(n) * time.Second
}

// chainTail 返回当前链尾（seq 最大条目）。空链返回 ok=false。
func (s *Service) chainTail() (shared.AuditLog, bool) {
	logs := s.audits.List()
	if len(logs) == 0 {
		return shared.AuditLog{}, false
	}
	sort.Slice(logs, func(i, j int) bool { return logs[i].Seq > logs[j].Seq })
	return logs[0], true
}

// anchorNow 取当前链尾推送锚点到 notify 独立存储。notify 不可达返回错误
// （调用方记日志），锚点暂时缺失不影响链内 verify。
func (s *Service) anchorNow(ctx context.Context) (shared.AuditAnchor, error) {
	tail, ok := s.chainTail()
	if !ok {
		return shared.AuditAnchor{}, fmt.Errorf("审计链为空，无可锚定链尾")
	}
	in := shared.AuditAnchor{
		Service: "risk", Seq: tail.Seq, Hash: tail.Hash, CreatedAt: shared.Now(),
	}
	if err := shared.Post(ctx, "notify", "/internal/audit-anchor",
		map[string]any{"service": in.Service, "seq": in.Seq, "hash": in.Hash, "created_at": in.CreatedAt},
		nil); err != nil {
		return shared.AuditAnchor{}, err
	}
	return in, nil
}

// anchorHandler 手动锚定（管理员；定时器之外的即时核查入口）。锚定动作本身
// 也写审计链——「谁在什么时候锚定过」同样可追责。
func (s *Service) anchorHandler(w http.ResponseWriter, r *http.Request) {
	_, role, _ := shared.Identity(r)
	if role != "admin" {
		shared.Fail(w, r, http.StatusForbidden, "需要管理员权限")
		return
	}
	a, err := s.anchorNow(r.Context())
	if err != nil {
		shared.Fail(w, r, http.StatusBadGateway, "锚定失败："+err.Error())
		return
	}
	s.writeAudit("system", "risk.audit.anchor",
		fmt.Sprintf("seq=%d", a.Seq), "hash="+a.Hash)
	shared.OK(w, r, map[string]any{"anchor": a, "message": "链尾已锚定到 notify 独立存储"})
}

// anchorVerify 对账：notify 最新锚点 vs 本地链在同 seq 的哈希。
// 三种结论：match（锚点与链一致，链头 seq 可能已前进）、mismatch（疑似
// 重写/截断）、no_anchor（尚无锚点——冷启动或 notify 不可达期，显式告知）。
func (s *Service) anchorVerify(w http.ResponseWriter, r *http.Request) {
	_, role, _ := shared.Identity(r)
	if role != "admin" {
		shared.Fail(w, r, http.StatusForbidden, "需要管理员权限")
		return
	}
	var out struct {
		Anchor *shared.AuditAnchor `json:"anchor"`
		Total  int                 `json:"total"`
	}
	if err := shared.Get(r.Context(), "notify", "/internal/audit-anchor/latest?service=risk", &out); err != nil {
		shared.Fail(w, r, http.StatusBadGateway, "取锚点失败："+err.Error())
		return
	}
	if out.Anchor == nil {
		shared.OK(w, r, map[string]any{
			"status": "no_anchor", "anchor": nil,
			"message": "尚无锚点（冷启动或 notify 暂不可达）；链内 verify 不受影响",
		})
		return
	}
	tail, _ := s.chainTail()
	// 本地链在锚点 seq 处的条目（若链被截断到锚点 seq 之前则找不到）。
	var atSeq *shared.AuditLog
	for _, l := range s.audits.List() {
		if l.Seq == out.Anchor.Seq {
			l := l
			atSeq = &l
			break
		}
	}
	if atSeq == nil {
		shared.OK(w, r, map[string]any{
			"status": "mismatch", "anchor": out.Anchor, "tail_seq": tail.Seq,
			"message": fmt.Sprintf("对账失败：锚点 seq=%d 在本地审计链中不存在（链被截断或锚点异常），疑似整链重写，请立即人工核查",
				out.Anchor.Seq),
		})
		return
	}
	if atSeq.Hash != out.Anchor.Hash {
		shared.OK(w, r, map[string]any{
			"status": "mismatch", "anchor": out.Anchor,
			"local_hash": atSeq.Hash,
			"message": fmt.Sprintf("对账失败：锚点 seq=%d 的 hash 与本地链不一致（锚点=%s 本地=%s），疑似整链重写，请立即人工核查",
				out.Anchor.Seq, out.Anchor.Hash, atSeq.Hash),
		})
		return
	}
	shared.OK(w, r, map[string]any{
		"status": "match", "anchor": out.Anchor, "tail_seq": tail.Seq,
		"message": fmt.Sprintf("对账通过：锚点 seq=%d 与本地链一致，链头已前进至 seq=%d（新增部分由 audit-verify 校验）",
			out.Anchor.Seq, tail.Seq),
	})
}

// startAnchorLoop 后台定时锚定：间隔可配（AUDIT_ANCHOR_INTERVAL 秒），
// <=0 关闭；失败只记日志（notify 不可达不阻断业务，下次循环重试）。
func (s *Service) startAnchorLoop() {
	d := anchorInterval()
	if d <= 0 {
		return
	}
	go func() {
		for {
			time.Sleep(d)
			ctx, cancel := context.WithTimeout(context.Background(), shared.SMSTimeout()+3*time.Second)
			a, err := s.anchorNow(ctx)
			cancel()
			if err != nil {
				log.Printf("[risk] audit anchor failed: %v", err)
				continue
			}
			log.Printf("[risk] audit anchored seq=%d hash=%s", a.Seq, a.Hash)
		}
	}()
}
