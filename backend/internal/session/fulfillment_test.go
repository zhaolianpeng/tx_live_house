package session

import (
	"testing"
	"time"

	"liveplatform/internal/shared"
)

// v3.22 履约质量汇总：口径是这块看板唯一的价值所在，
// 所以测试全部盯「算得对不对」，而不是「接口通不通」。

func fixedNow() time.Time {
	return time.Date(2026, 11, 16, 12, 0, 0, 0, time.Local)
}

func bookingAt(id, providerID, date, status string) shared.Booking {
	return shared.Booking{
		ID: id, ProviderID: providerID, ProviderUserID: "u_" + providerID,
		Date: date, StartTime: "20:00", EndTime: "21:00", Status: status,
		CreatedAt: "2026-11-10T10:00:00+08:00",
	}
}

func rowsOf(out map[string]any) []map[string]any {
	raw, _ := out["providers"].([]map[string]any)
	return raw
}

func rowByProvider(t *testing.T, out map[string]any, pid string) map[string]any {
	t.Helper()
	for _, r := range rowsOf(out) {
		if r["provider_id"] == pid {
			return r
		}
	}
	t.Fatalf("provider %s not found in %v", pid, out["providers"])
	return nil
}

func TestFulfillmentCountsByServiceDateWindow(t *testing.T) {
	now := fixedNow()
	all := []shared.Booking{
		bookingAt("b1", "prv_a", "2026-11-15", "completed"),
		bookingAt("b2", "prv_a", "2026-11-14", "provider_cancelled"),
		// 窗口外（31 天前）且状态极端：不能影响任何计数。
		bookingAt("b3", "prv_a", "2026-10-01", "no_show"),
		// 未来单子：结局未知，整单不计入窗口（否则会稀释取消率）。
		bookingAt("b4", "prv_a", "2026-11-20", "confirmed"),
		// 今天的单：在窗口内，计入 bookings，但尚未终态所以不进 settled。
		bookingAt("b5", "prv_a", "2026-11-16", "confirmed"),
	}
	out := summarizeFulfillment(all, 30, now)

	a := rowByProvider(t, out, "prv_a")
	if a["bookings"].(int) != 3 {
		t.Fatalf("窗口内应为 3 单（b1/b2/今天的 b5），实际 %v", a["bookings"])
	}
	if a["settled"].(int) != 2 {
		t.Fatalf("今天未发生的单不进 settled，实际 %v", a["settled"])
	}
	if a["completed"].(int) != 1 || a["provider_cancelled"].(int) != 1 {
		t.Fatalf("计数错误：%v", a)
	}
	if a["no_show"].(int) != 0 {
		t.Fatalf("窗口外单子不应计入：%v", a["no_show"])
	}
	// 分母只算终态：completed + provider_cancelled = 2，confirmed 不算。
	if a["provider_cancel_rate"].(float64) != 0.5 {
		t.Fatalf("取消率应为 1/2，实际 %v", a["provider_cancel_rate"])
	}
}

func TestFulfillmentLateCancelAndAverageLead(t *testing.T) {
	now := fixedNow()
	early := bookingAt("b1", "prv_b", "2026-11-15", "provider_cancelled")
	early.LeadMinutes = 26 * 60
	late := bookingAt("b2", "prv_b", "2026-11-14", "provider_cancelled")
	late.LeadMinutes = 45 // 距开始不到 2 小时
	past := bookingAt("b3", "prv_b", "2026-11-13", "provider_cancelled")
	past.LeadMinutes = -30 // 已经过点才说

	out := summarizeFulfillment([]shared.Booking{early, late, past}, 30, now)
	r := rowByProvider(t, out, "prv_b")
	if r["provider_cancelled"].(int) != 3 || r["late_cancels"].(int) != 1 {
		t.Fatalf("临场取消应为 1（只有 45 分钟那次），实际 %v / late=%v",
			r["provider_cancelled"], r["late_cancels"])
	}
	// 平均提前量只统计「还没开始就取消」的记录（-30 不参与），
	// 否则一个负数会把平均值拉成负的，看起来像「提前量为负」这种荒谬结论。
	if r["avg_cancel_lead_minutes"].(int) != (26*60+45)/2 {
		t.Fatalf("平均提前量错误：%v", r["avg_cancel_lead_minutes"])
	}
}

func TestFulfillmentWatchFlagsAndOrdering(t *testing.T) {
	now := fixedNow()
	var all []shared.Booking
	// prv_watch：3 次取消 → 命中阈值
	for i := 0; i < 3; i++ {
		b := bookingAt("w"+string(rune('1'+i)), "prv_watch", "2026-11-15", "provider_cancelled")
		b.LeadMinutes = 600
		all = append(all, b)
	}
	// prv_late：2 次临场取消 → 也命中（次数没到 3，但每次都在临开场前）
	for i := 0; i < 2; i++ {
		b := bookingAt("l"+string(rune('1'+i)), "prv_late", "2026-11-15", "provider_cancelled")
		b.LeadMinutes = 30
		all = append(all, b)
	}
	// prv_ok：2 次普通取消 + 8 次完成 → 不该被标红
	for i := 0; i < 2; i++ {
		b := bookingAt("o"+string(rune('1'+i)), "prv_ok", "2026-11-15", "provider_cancelled")
		b.LeadMinutes = 3000
		all = append(all, b)
	}
	for i := 0; i < 8; i++ {
		all = append(all, bookingAt("c"+string(rune('1'+i)), "prv_ok", "2026-11-15", "completed"))
	}

	out := summarizeFulfillment(all, 30, now)
	if rowByProvider(t, out, "prv_watch")["watch"] != true {
		t.Fatal("3 次取消应标记为需关注")
	}
	if rowByProvider(t, out, "prv_late")["watch"] != true {
		t.Fatal("2 次临场取消应标记为需关注")
	}
	if rowByProvider(t, out, "prv_ok")["watch"] != false {
		t.Fatal("2 次提前一天的取消不该被标红（否则运营会麻木）")
	}
	// 排序：需关注的必须在前，否则运营得翻页才能找到问题。
	if rowsOf(out)[0]["watch"] != true {
		t.Fatalf("首行应是一条需关注的记录，实际 %v", rowsOf(out)[0])
	}

	totals := out["totals"].(map[string]any)
	if totals["provider_cancelled"].(int) != 7 || totals["completed"].(int) != 8 {
		t.Fatalf("全量口径错误：%v", totals)
	}
}

func TestFulfillmentTotalsCoverTrimmedRows(t *testing.T) {
	now := fixedNow()
	var all []shared.Booking
	// 造 60 个服务者，触发行数上限（50）。
	for i := 0; i < 60; i++ {
		pid := "prv_" + string(rune('A'+i%26)) + string(rune('a'+i/26))
		all = append(all, bookingAt("x"+pid, pid, "2026-11-15", "completed"))
	}
	out := summarizeFulfillment(all, 30, now)
	if out["provider_rows"].(int) != 50 {
		t.Fatalf("展示应裁剪到 50 行，实际 %v", out["provider_rows"])
	}
	// 关键：裁剪只影响展示，totals 必须是全量 ——
	// 否则「总数」会随分页变化，看板数字会自己撒谎。
	totals := out["totals"].(map[string]any)
	if totals["bookings"].(int) != 60 {
		t.Fatalf("totals 应统计全部 60 单，实际 %v", totals["bookings"])
	}
}

func TestFulfillmentIgnoresRowsWithoutDate(t *testing.T) {
	out := summarizeFulfillment([]shared.Booking{
		{ID: "legacy", ProviderID: "prv_x", Status: "completed"},
	}, 30, fixedNow())
	if rowsOf(out) != nil && len(rowsOf(out)) != 0 {
		t.Fatalf("没有服务日期的历史记录不应被猜测归入窗口：%v", rowsOf(out))
	}
}
