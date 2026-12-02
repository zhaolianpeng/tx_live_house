package session

import (
	"context"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.42 幂等键定期归档与容量告警
//
// 幂等键记录 done 之后永久堆积（每条含 ≤256KB 响应体），活跃表无界增长是
// 真实的生产风险。归档器把超过保留期的 done 键移入归档表（剥离响应体），
// 并在活跃表容量越过阈值时告警。三条立场：
//   · 归档保留审计面：键、归属、方法、路径、状态、时间——能回答
//     「这个键是否被用过、结果如何」；响应快照本身不留（数据最小化）；
//   · in_progress 永不归档：它可能仍被接管，删了会让并发重试变成两次执行；
//   · 容量告警节流 24h：告警通道只留给「必须有人被叫醒」的事，每小时
//     扫一次的归档器不应该是告警噪声源。
// ---------------------------------------------------------------------------

var (
	idemAlertMu      sync.Mutex
	idemLastAlertAt  time.Time
	idemLastAlertLvl int // 0=未告警 1=warning 2=critical
)

func alertLevel(sev string) int {
	if sev == "critical" {
		return 2
	}
	return 1
}

func idemSweepInterval() time.Duration {
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("IDEM_SWEEP_SECONDS"))); err == nil && v > 0 {
		return time.Duration(v) * time.Second
	}
	return time.Hour
}

// StartIdemArchiver 启动幂等键归档调度器（session 是幂等键唯一接入方）。
func (s *Service) StartIdemArchiver() {
	go func() {
		ticker := time.NewTicker(idemSweepInterval())
		defer ticker.Stop()
		for range ticker.C {
			s.archiveIdemKeys(context.Background())
		}
	}()
}

// idemCapacitySev 按活跃表水位判定告警级别：越阈值 warning，越 2 倍 critical。
func idemCapacitySev(active int) string {
	switch {
	case active >= 2*shared.IdemCapacityAlert():
		return "critical"
	case active >= shared.IdemCapacityAlert():
		return "warning"
	}
	return ""
}

// idemAlertShouldFire 是容量告警的节流闸门：24h 内同级不重复，升级（warning→
// critical）放行。判定与记录原子完成；返回是否应触发。
func idemAlertShouldFire(sev string, now time.Time) bool {
	lvl := alertLevel(sev)
	idemAlertMu.Lock()
	defer idemAlertMu.Unlock()
	if !idemLastAlertAt.IsZero() && now.Sub(idemLastAlertAt) < 24*time.Hour && idemLastAlertLvl >= lvl {
		return false
	}
	idemLastAlertAt, idemLastAlertLvl = now, lvl
	return true
}

// archiveIdemKeys 是归档器的一轮：归档超期键 → 写审计 → 容量告警（节流）。
func (s *Service) archiveIdemKeys(ctx context.Context) {
	cutoff := time.Now().Add(-shared.IdemRetention())
	archived := s.idem.ArchiveClosed(cutoff)
	if archived > 0 {
		_ = shared.Post(ctx, "risk", "/internal/audit", map[string]any{
			"actor": "session-svc", "action": "idem.archive",
			"target": "idem_keys",
			"payload": "archived=" + strconv.Itoa(archived) +
				" retention_hours=" + strconv.Itoa(int(shared.IdemRetention().Hours())) +
				" cutoff=" + cutoff.Format(time.RFC3339),
		}, nil)
		log.Printf("[idem] 归档 %d 条超期幂等键（保留期 %dh）", archived, int(shared.IdemRetention().Hours()))
	}

	// 容量告警：活跃表越过阈值 → warning，越过 2 倍 → critical；24h 节流。
	active, archivedTotal := s.idem.IdemStats()
	sev := idemCapacitySev(active)
	if sev == "" || !idemAlertShouldFire(sev, time.Now()) {
		return
	}
	shared.FireAlert(ctx, sev, "session", "idem_capacity",
		"幂等键活跃表容量超限（"+strconv.Itoa(active)+" 条）",
		"活跃表 "+strconv.Itoa(active)+" 条，超过阈值 "+strconv.Itoa(shared.IdemCapacityAlert())+
			"（归档表 "+strconv.Itoa(archivedTotal)+" 条）。归档器每小时清一次超期键；持续增长说明写入量异常，请检查上游重试行为",
		"idem_keys")
	log.Printf("[idem] 容量告警 %s：active=%d archived=%d", sev, active, archivedTotal)
}

// idemStatus 内网状态端点：保留期、归档进度与容量水位。
func (s *Service) idemStatus(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "仅内网服务可查看幂等键归档状态")
		return
	}
	active, archived := s.idem.IdemStats()
	idemAlertMu.Lock()
	lastAlert := ""
	if !idemLastAlertAt.IsZero() {
		lastAlert = idemLastAlertAt.Format(time.RFC3339)
	}
	idemAlertMu.Unlock()
	shared.OK(w, r, map[string]any{
		"retention_hours": int(shared.IdemRetention().Hours()),
		"sweep_seconds":   int(idemSweepInterval().Seconds()),
		"capacity_alert":  shared.IdemCapacityAlert(),
		"active":          active,
		"archived":        archived,
		"archived_note":   "归档剥离响应体：保留键/归属/方法/路径/状态/时间，不留业务快照",
		"last_alert_at":   lastAlert,
	})
}
