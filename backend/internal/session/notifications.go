package session

import (
	"net/http"
	"strings"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.31 预约类主动触达
//
// v3.30 只把即时匹配切到了多渠道；预约确认与提醒仍只有站内信。用户不登录
// 就不知道服务者改期或提醒开播。这里把预约事件接到同一出口，并附带日历
// 生成所需的 start_at / end_at（都是服务端按预约时段算出的 UTC 可解析时间，
// 不接受前端传值）。
// ---------------------------------------------------------------------------

func (s *Service) notifyFull(r *http.Request, userID, title, body, template, dedupe, priority string,
	channels []string, params map[string]any) {
	if len(channels) == 0 {
		channels = []string{"inbox"}
	}
	_ = shared.Post(r.Context(), "notify", "/internal/notifications", map[string]any{
		"user_id": userID, "title": title, "body": body, "channels": channels,
		"template": template, "dedupe_key": dedupe, "priority": priority,
		"params": params,
	}, nil)
}

// bookingNotifyParams 只输出日历需要的最小字段：时间、预约号、标题。
// 服务说明与备注可能含个人状况，绝不进附件。
func bookingNotifyParams(b shared.Booking) map[string]any {
	loc := time.FixedZone("CST", 8*60*60)
	parse := func(day, clock string) (time.Time, bool) {
		day = strings.TrimSpace(day)
		clock = strings.TrimSpace(clock)
		for _, layout := range []string{"2006-01-02 15:04", "2006-01-02 15:04:05", "2006-01-02 15:04:05Z07:00"} {
			if t, err := time.ParseInLocation(layout, day+" "+clock, loc); err == nil {
				return t, true
			}
		}
		return time.Time{}, false
	}
	start, ok1 := parse(b.Date, b.StartTime)
	end, ok2 := parse(b.Date, b.EndTime)
	if !ok1 || !ok2 || !end.After(start) {
		return nil
	}
	return map[string]any{
		"start_at": start.Format(time.RFC3339),
		"end_at":   end.Format(time.RFC3339),
		"uid":      b.ID,
		"title":    "一对一预约",
	}
}
