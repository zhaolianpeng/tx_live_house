package notify

import (
	"fmt"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// v3.31 日历附件
//
// 预约提醒只有「站内信 + push」时，用户看完就忘；.ics 是唯一能直接落进
// Google/Apple/Outlook 日历的通用格式，不需要 OAuth，也不需要平台持有
// 用户的日历凭据。附件内容只包含时间、标题与预约号，不写服务说明等私密文本。
// ---------------------------------------------------------------------------

type calendarAttachmentData struct {
	Filename string
	Content  string
}

func stringParam(params map[string]any, key string) string {
	v, _ := params[key].(string)
	return strings.TrimSpace(v)
}

// escapeICS 按 RFC 5545 转义 TEXT 值，并拒绝把换行带进单行字段。
func escapeICS(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, ";", `\;`)
	s = strings.ReplaceAll(s, ",", `\,`)
	s = strings.ReplaceAll(s, "\r\n", `\n`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return s
}

// icsTime 把 RFC3339 时间转成 UTC 的 basic 格式；解析失败则返回空串，
// 宁可不带附件，也不生成一张时间错误的日历。
func icsTime(raw string) string {
	if raw == "" {
		return ""
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return ""
	}
	return t.UTC().Format("20060102T150405Z")
}

// foldICS 按 75 个八位组折行（RFC 5545 要求），续行以空格开头。
func foldICS(line string) string {
	if len(line) <= 75 {
		return line
	}
	var b strings.Builder
	for len(line) > 75 {
		b.WriteString(line[:75])
		b.WriteString("\r\n ")
		line = line[75:]
	}
	b.WriteString(line)
	return b.String()
}

// calendarAttachment 只对预约类模板生成附件；即时匹配等事件没有日历语义。
func calendarAttachment(template string, params map[string]any) (calendarAttachmentData, bool) {
	if template != "booking.confirmed" && template != "booking.reminder" {
		return calendarAttachmentData{}, false
	}
	start := icsTime(stringParam(params, "start_at"))
	end := icsTime(stringParam(params, "end_at"))
	if start == "" || end == "" {
		return calendarAttachmentData{}, false
	}
	uid := stringParam(params, "uid")
	if uid == "" {
		uid = fmt.Sprintf("booking-%d", time.Now().UnixNano())
	}
	title := stringParam(params, "title")
	if title == "" {
		title = "一对一预约"
	}
	lines := []string{
		"BEGIN:VCALENDAR",
		"VERSION:2.0",
		"PRODID:-//live-platform//booking//CN",
		"CALSCALE:GREGORIAN",
		"METHOD:PUBLISH",
		"BEGIN:VEVENT",
		"UID:" + escapeICS(uid) + "@live-platform",
		"DTSTAMP:" + time.Now().UTC().Format("20060102T150405Z"),
		"DTSTART:" + start,
		"DTEND:" + end,
		"SUMMARY:" + escapeICS(title),
		"DESCRIPTION:" + escapeICS("一对一预约；平台不录制音视频内容"),
		"END:VEVENT",
		"END:VCALENDAR",
	}
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		out = append(out, foldICS(l))
	}
	return calendarAttachmentData{
		Filename: "booking.ics",
		Content:  strings.Join(out, "\r\n") + "\r\n",
	}, true
}
