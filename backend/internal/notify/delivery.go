package notify

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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
// v3.30 用户触达出口
//
// 此前 notify 只把站内信写进 outbox 并打一条日志：预约改期、匹配成功、
// 退款到账这些「必须让人知道」的事件，用户不登录就永远看不到。
//
// 三条立场与告警出口一致但用途不同：
//   · 外推 best-effort：失败只记 failed + 原因，绝不阻塞建单/退款主流程；
//   · 每条渠道动作都落 delivery 台账，未配置出口时如实标 disabled；
//   · dedupe_key 让同一事件的重复投递可识别，避免一次抖动把用户短信刷爆。
// ---------------------------------------------------------------------------

var notifyHTTP = &http.Client{Timeout: 3 * time.Second}

const (
	deliverySent       = "sent"
	deliveryFailed     = "failed"
	deliveryDisabled   = "disabled"
	deliveryDuplicate  = "duplicate"
	deliverySuppressed = "suppressed"
)

type notifyIn struct {
	UserID    string         `json:"user_id"`
	Title     string         `json:"title"`
	Body      string         `json:"body"`
	Channel   string         `json:"channel"`
	Channels  []string       `json:"channels"`
	Template  string         `json:"template"`
	Params    map[string]any `json:"params"`
	DedupeKey string         `json:"dedupe_key"`
	Priority  string         `json:"priority"`
}

type userContact struct {
	Phone string `json:"phone"`
	Email string `json:"email"`
}

func notifyProvider() string {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("NOTIFY_PROVIDER")))
	if v == "http" {
		return "http"
	}
	return "log"
}

func quietHours() string {
	v := strings.TrimSpace(os.Getenv("NOTIFY_QUIET_HOURS"))
	if v == "" {
		return "22:00-08:00"
	}
	return v
}

// inQuietHours 处理跨午夜区间；解析失败时按「不静默」处理，避免误配把所有通知吞掉。
func inQuietHours(window string, now time.Time) bool {
	parts := strings.Split(window, "-")
	if len(parts) != 2 {
		return false
	}
	parse := func(s string) (int, bool) {
		hour := strings.TrimSpace(strings.Split(s, ":")[0])
		v, err := strconv.Atoi(hour)
		return v, err == nil && v >= 0 && v <= 24
	}
	start, ok1 := parse(parts[0])
	end, ok2 := parse(parts[1])
	if !ok1 || !ok2 {
		return false
	}
	h := now.Hour()
	if start <= end {
		return h >= start && h < end
	}
	return h >= start || h < end
}

// allowedChannel 按用户偏好收敛渠道。inbox 与 critical 事件不受偏好关闭影响。
func allowedChannel(pref shared.NotificationPreference, channel, priority string) bool {
	if channel == "inbox" || priority == "critical" {
		return true
	}
	if len(pref.Channels) == 0 {
		return channel == "push"
	}
	for _, c := range pref.Channels {
		if c == channel {
			return true
		}
	}
	return false
}

func (s *Service) deliverOne(r *http.Request, userID, channel, template, title, body, dedupe, priority, quietWindow string, params map[string]any) (state, errText string) {
	key := strings.TrimSpace(dedupe)
	if key != "" {
		for _, d := range s.deliveries.Find(func(v shared.NotificationDelivery) bool {
			return v.DedupeKey == key && v.Channel == channel
		}) {
			_ = d
			return deliveryDuplicate, ""
		}
	}
	if priority != "critical" && inQuietHours(quietWindow, time.Now()) && channel != "inbox" {
		return deliverySuppressed, ""
	}
	if channel == "inbox" {
		return deliverySent, ""
	}
	var contact userContact
	if channel == "sms" || channel == "email" {
		if err := shared.Get(r.Context(), "user", "/internal/users/"+userID+"/contact", &contact); err != nil {
			return deliveryFailed, "解析联系方式失败：" + err.Error()
		}
		if (channel == "sms" && contact.Phone == "") || (channel == "email" && contact.Email == "") {
			return deliveryFailed, "该渠道未配置联系方式"
		}
	}
	if notifyProvider() == "log" {
		log.Printf("[notify] delivery channel=%s user=%s template=%s dedupe=%s title=%s", channel, userID, template, key, title)
		return deliverySent, ""
	}
	endpoint := strings.TrimSpace(os.Getenv("NOTIFY_ENDPOINT"))
	if endpoint == "" {
		return deliveryDisabled, "NOTIFY_ENDPOINT 未配置"
	}
	message := map[string]any{
		"user_id": userID, "channel": channel, "template": template,
		"params": params, "title": title, "body": body,
		"phone": contact.Phone, "email": contact.Email,
		"dedupe_key": key, "priority": priority, "at": shared.Now(),
	}
	// 日历附件只走邮件渠道：短信没有附件语义，push 也不该塞 1KB 文本。
	if channel == "email" {
		if att, ok := calendarAttachment(template, params); ok {
			message["attachments"] = []map[string]any{{
				"filename": att.Filename, "content_type": "text/calendar",
				"content_base64": base64.StdEncoding.EncodeToString([]byte(att.Content)),
			}}
		}
	}
	payload, _ := json.Marshal(message)
	var lastErr string
	for attempt := 0; attempt < 2; attempt++ {
		req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, endpoint, bytes.NewReader(payload))
		if err != nil {
			return deliveryFailed, err.Error()
		}
		req.Header.Set("Content-Type", "application/json")
		if secret := strings.TrimSpace(os.Getenv("NOTIFY_SECRET")); secret != "" {
			mac := hmac.New(sha256.New, []byte(secret))
			_, _ = mac.Write(payload)
			req.Header.Set("X-Notify-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		}
		resp, err := notifyHTTP.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				return deliverySent, ""
			}
			lastErr = "服务商返回 " + strconv.Itoa(resp.StatusCode)
		} else {
			lastErr = err.Error()
		}
		time.Sleep(200 * time.Millisecond)
	}
	return deliveryFailed, lastErr
}

func (s *Service) preferenceOf(userID string) shared.NotificationPreference {
	p, ok := s.preferences.Get(userID)
	if !ok {
		return shared.NotificationPreference{UserID: userID, Channels: []string{"inbox", "push"}}
	}
	return p
}

// dispatch 落 delivery 台账；任何渠道失败都不改变返回值。
func (s *Service) dispatch(r *http.Request, in notifyIn, notificationID string) []shared.NotificationDelivery {
	channels := in.Channels
	if len(channels) == 0 {
		channels = []string{in.Channel}
	}
	pref := s.preferenceOf(in.UserID)
	quietWindow := quietHours()
	if strings.TrimSpace(pref.QuietHours) != "" {
		quietWindow = pref.QuietHours
	}
	out := make([]shared.NotificationDelivery, 0, len(channels))
	for _, channel := range channels {
		channel = strings.ToLower(strings.TrimSpace(channel))
		if channel == "" {
			continue
		}
		if !allowedChannel(pref, channel, in.Priority) {
			continue
		}
		state, errText := s.deliverOne(r, in.UserID, channel, in.Template, in.Title, in.Body, in.DedupeKey, in.Priority, quietWindow, in.Params)
		d := shared.NotificationDelivery{
			ID: shared.NewID("nd"), NotificationID: notificationID, UserID: in.UserID,
			Channel: channel, Template: in.Template, State: state,
			DedupeKey: in.DedupeKey, Error: errText, CreatedAt: shared.Now(),
		}
		s.deliveries.Put(d)
		out = append(out, d)
		if state == deliveryFailed {
			shared.FireAlert(r.Context(), "warn", "notify", "notification.delivery_failed",
				"用户通知投递失败："+in.Title,
				fmt.Sprintf("user=%s channel=%s template=%s err=%s", in.UserID, channel, in.Template, errText),
				notificationID)
		}
	}
	return out
}

func (s *Service) getPreferences(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	shared.OK(w, r, s.preferenceOf(uid))
}

func (s *Service) putPreferences(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	var in struct {
		Channels   []string `json:"channels"`
		QuietHours string   `json:"quiet_hours"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	valid := map[string]bool{"inbox": true, "push": true, "sms": true, "email": true}
	channels := []string{"inbox"}
	for _, c := range in.Channels {
		if valid[c] && c != "inbox" {
			channels = append(channels, c)
		}
	}
	if in.QuietHours != "" && !strings.Contains(in.QuietHours, "-") {
		shared.Fail(w, r, http.StatusBadRequest, "quiet_hours 格式应为 HH:MM-HH:MM")
		return
	}
	pref := shared.NotificationPreference{UserID: uid, Channels: channels, QuietHours: in.QuietHours, UpdatedAt: shared.Now()}
	s.preferences.Put(pref)
	shared.OK(w, r, pref)
}

func (s *Service) listDeliveries(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	items := s.deliveries.Find(func(v shared.NotificationDelivery) bool {
		return role == "admin" || v.UserID == uid
	})
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}
