package session

import (
	"net/http"
	"sort"
	"strconv"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// 履约质量汇总（v3.22）
//
// 问题：v3.20 记录「谁取消的」、v3.21 记录「改了几次」，但这两类事实只落在
// 单条预约和审计链里 —— 运营想知道「哪个服务者在反复放鸽子」，仍然得一条条翻。
// 数据不聚合就等于没有数据：它既不能排序、也不能比较、更不能据此做处置。
//
// 口径刻意选了「按服务日期落窗」而不是「按创建时间落窗」：
// 运营关心的是「这周实际该履约的服务里，有多少没履约」，而不是
// 「这周新下了多少单」。两者在长周期上差别不大，但在「临近周末」这类
// 时点上完全不同 —— 后者会把一堆还没到期的单子算进分母，把取消率稀释掉。
//
// 隐私口径：只按服务者档案聚合，不输出用户维度。这条看板回答
// 「服务者的履约质量」，不回答「哪些用户老被取消」（后者容易变成对用户的画像）。
// ---------------------------------------------------------------------------

const (
	fulfillmentDefaultDays = 30
	fulfillmentMinDays     = 7
	fulfillmentMaxDays     = 90
	fulfillmentMaxRows     = 50
	// 与 v3.20 的告警阈值保持一致：看板标红的口径必须和管理员收到的站内信一致，
	// 否则运营会看到「系统说他没问题，但我收到过告警」这种自相矛盾的状态。
	fulfillmentCancelWatch = providerCancelAlertThreshold
	fulfillmentLateWatch   = 2
	// lateCancelHours 是「临场取消」的分界：距开始不足 2 小时才取消，
	// 用户几乎不可能再安排别的事，伤害远大于提前一天说。
	lateCancelHours = 2
)

// fulfillmentSummary 汇总近 N 天的履约情况，按服务者分组。
func (s *Service) fulfillmentSummary(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "仅内部服务可调用")
		return
	}
	days := fulfillmentDefaultDays
	if v := r.URL.Query().Get("days"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			days = n
		}
	}
	if days < fulfillmentMinDays {
		days = fulfillmentMinDays
	}
	if days > fulfillmentMaxDays {
		days = fulfillmentMaxDays
	}
	// 惰性收敛：看板上的状态必须是「已经处理完过期/失效」的口径，
	// 否则运营会看到一堆早已过去却仍显示「待处理」的预约。
	s.expireBookings()

	shared.OK(w, r, summarizeFulfillment(s.bookings.List(), days, time.Now()))
}

// summarizeFulfillment 是纯函数，便于单测直接喂数据（不必起 HTTP）。
func summarizeFulfillment(all []shared.Booking, days int, now time.Time) map[string]any {
	from := now.AddDate(0, 0, -days).Format("2006-01-02")
	to := now.Format("2006-01-02")

	type row struct {
		ProviderID     string
		ProviderUserID string
		Bookings       int
		Completed      int
		ProviderCancel int
		UserCancel     int
		NoShow         int
		Expired        int
		Reschedules    int
		LateCancels    int
		LeadSum        int
		LeadCount      int
		LastEventAt    string
	}
	rows := map[string]*row{}
	totals := &row{}

	for _, b := range all {
		// 只统计窗口内的服务日期（[from, 今天]）；没有日期的历史脏数据直接跳过（不猜测）。
		// 未来单子刻意排除：这块看板回答的是「最近这段时间履约得怎么样」，
		// 把还没到期的单子放进来只会稀释分母 —— 它们的结局还未知。
		if b.Date == "" || b.Date < from || b.Date > to {
			continue
		}
		r := rows[b.ProviderID]
		if r == nil {
			r = &row{ProviderID: b.ProviderID, ProviderUserID: b.ProviderUserID}
			rows[b.ProviderID] = r
		}
		r.Reschedules += b.RescheduleCount
		r.Bookings++
		switch b.Status {
		case "completed":
			r.Completed++
		case "provider_cancelled":
			r.ProviderCancel++
			if b.LeadMinutes >= 0 {
				r.LeadSum += b.LeadMinutes
				r.LeadCount++
				if b.LeadMinutes < lateCancelHours*60 {
					r.LateCancels++
				}
			}
		case "cancelled":
			r.UserCancel++
		case "no_show":
			r.NoShow++
		case "expired":
			r.Expired++
		}
		if t := latestTime(b.DecidedAt, b.CancelledAt, b.ProposedAt, b.CreatedAt); t > r.LastEventAt {
			r.LastEventAt = t
		}
	}

	// 平台口径：把每个服务者的行相加，避免「按服务者去重后漏算」。
	for _, r := range rows {
		totals.Bookings += r.Bookings
		totals.Completed += r.Completed
		totals.ProviderCancel += r.ProviderCancel
		totals.UserCancel += r.UserCancel
		totals.NoShow += r.NoShow
		totals.Expired += r.Expired
		totals.Reschedules += r.Reschedules
		totals.LateCancels += r.LateCancels
		if t := r.LastEventAt; t > totals.LastEventAt {
			totals.LastEventAt = t
		}
	}

	out := make([]map[string]any, 0, len(rows))
	for _, r := range rows {
		avgLead := 0
		if r.LeadCount > 0 {
			avgLead = r.LeadSum / r.LeadCount
		}
		// 履约口径：完成的单 / 已经走到终态的单。
		// 分母刻意排除 requested / confirmed / reschedule_proposed ——
		// 还没发生的服务不该被算成「没履约」。
		settled := r.Completed + r.ProviderCancel + r.UserCancel + r.NoShow + r.Expired
		cancelRate := 0.0
		if settled > 0 {
			cancelRate = float64(r.ProviderCancel) / float64(settled)
		}
		out = append(out, map[string]any{
			"provider_id":             r.ProviderID,
			"provider_user_id":        r.ProviderUserID,
			"bookings":                r.Bookings,
			"completed":               r.Completed,
			"provider_cancelled":      r.ProviderCancel,
			"user_cancelled":          r.UserCancel,
			"no_show":                 r.NoShow,
			"expired":                 r.Expired,
			"reschedules":             r.Reschedules,
			"late_cancels":            r.LateCancels,
			"avg_cancel_lead_minutes": avgLead,
			"provider_cancel_rate":    round2(cancelRate),
			"settled":                 settled,
			"watch":                   r.ProviderCancel >= fulfillmentCancelWatch || r.LateCancels >= fulfillmentLateWatch,
			"last_event_at":           r.LastEventAt,
		})
	}
	// 排序：需要关注的在最前，其次按取消次数、再按单量。
	sort.Slice(out, func(i, j int) bool {
		wi, wj := out[i]["watch"].(bool), out[j]["watch"].(bool)
		if wi != wj {
			return wi
		}
		ci, cj := out[i]["provider_cancelled"].(int), out[j]["provider_cancelled"].(int)
		if ci != cj {
			return ci > cj
		}
		return out[i]["bookings"].(int) > out[j]["bookings"].(int)
	})
	// 列表裁剪只影响展示，totals 始终是全量口径 —— 否则「总数」会随分页变化。
	if len(out) > fulfillmentMaxRows {
		out = out[:fulfillmentMaxRows]
	}

	settledTotal := totals.Completed + totals.ProviderCancel + totals.UserCancel + totals.NoShow + totals.Expired
	totalCancelRate := 0.0
	if settledTotal > 0 {
		totalCancelRate = float64(totals.ProviderCancel) / float64(settledTotal)
	}
	return map[string]any{
		"window_days":   days,
		"from":          from,
		"to":            to,
		"generated_at":  now.Format(time.RFC3339),
		"provider_rows": len(out),
		"totals": map[string]any{
			"bookings":             totals.Bookings,
			"completed":            totals.Completed,
			"provider_cancelled":   totals.ProviderCancel,
			"user_cancelled":       totals.UserCancel,
			"no_show":              totals.NoShow,
			"expired":              totals.Expired,
			"reschedules":          totals.Reschedules,
			"late_cancels":         totals.LateCancels,
			"settled":              settledTotal,
			"provider_cancel_rate": round2(totalCancelRate),
		},
		"providers": out,
		"watch_thresholds": map[string]any{
			"provider_cancelled": fulfillmentCancelWatch,
			"late_cancels":       fulfillmentLateWatch,
			"late_cancel_hours":  lateCancelHours,
		},
		"note": "按服务日期落窗；分母为已到终态的预约（completed / 取消 / 爽约 / 过期），" +
			"未发生的预约不计入，避免把未到期单子算成未履约。",
	}
}

func latestTime(ts ...string) string {
	latest := ""
	var latestT time.Time
	for _, v := range ts {
		if v == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			continue
		}
		if t.After(latestT) {
			latestT, latest = t, v
		}
	}
	return latest
}

func round2(v float64) float64 {
	return float64(int(v*100+0.5)) / 100
}
