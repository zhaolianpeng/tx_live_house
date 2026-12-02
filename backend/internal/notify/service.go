package notify

import (
	"strings"

	"log"
	"net/http"

	"liveplatform/internal/shared"
)

type Service struct {
	items shared.Storer[shared.Notification]
	// 告警台账（v3.29）：资金域「必须有人被叫醒」的事件统一落在这里，
	// 站内信之外增加 webhook 外推出口。
	alerts shared.Storer[shared.Alert]
	// v3.30 用户触达：逐渠道投递台账与用户渠道偏好。
	deliveries  shared.Storer[shared.NotificationDelivery]
	preferences shared.Storer[shared.NotificationPreference]
	// v3.61 审计链锚点库：与 risk 的审计链**物理分离**的 checkpoint 存储，
	// 供链重写检测（见 anchor.go）。
	anchors shared.Storer[shared.AuditAnchor]
}

func New() *Service {
	return &Service{
		items:       shared.NewTable[shared.Notification]("notifications"),
		alerts:      shared.NewTable[shared.Alert]("alerts"),
		deliveries:  shared.NewTable[shared.NotificationDelivery]("notification_deliveries"),
		preferences: shared.NewTable[shared.NotificationPreference]("notification_preferences"),
		anchors:     shared.NewTable[shared.AuditAnchor]("audit_anchors"),
	}
}

func (s *Service) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /internal/notifications", s.create)
	mux.HandleFunc("GET /internal/notifications", s.listAll)
	mux.HandleFunc("GET /api/v1/notifications", s.listMine)
	mux.HandleFunc("POST /api/v1/notifications/read", s.markRead)
	// v3.58 站内信生命周期：删除权在通知上的落地（清空已读 / 单条删除）。
	mux.HandleFunc("POST /api/v1/notifications/clear-read", s.clearRead)
	mux.HandleFunc("POST /api/v1/notifications/{id}/delete", s.deleteOne)
	// v3.30 用户触达：渠道偏好与逐渠道投递结果（本人可读）。
	mux.HandleFunc("GET /api/v1/notifications/preferences", s.getPreferences)
	mux.HandleFunc("POST /api/v1/notifications/preferences", s.putPreferences)
	mux.HandleFunc("GET /api/v1/notifications/deliveries", s.listDeliveries)
	// v3.29 统一告警出口：台账 + best-effort webhook。
	mux.HandleFunc("POST /internal/alerts", s.createAlert)
	mux.HandleFunc("GET /internal/alerts", s.listAlerts)
	// v3.61 审计链锚点：risk 推送的链尾 checkpoint 独立存储（防整链重写）。
	mux.HandleFunc("POST /internal/audit-anchor", s.createAnchor)
	mux.HandleFunc("GET /internal/audit-anchor/latest", s.latestAnchor)
	mux.HandleFunc("GET /internal/audit-anchor/list", s.listAnchors)
}

func (s *Service) create(w http.ResponseWriter, r *http.Request) {
	var in notifyIn
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if in.Channel == "" {
		in.Channel = "inbox"
	}
	n := shared.Notification{
		ID: shared.NewID("ntf"), UserID: in.UserID, Title: in.Title, Body: in.Body,
		Channel: in.Channel, Read: false, CreatedAt: shared.Now(),
	}
	s.items.Put(n)
	log.Printf("[notify] outbox channel=%s user=%s title=%s", n.Channel, n.UserID, n.Title)
	// 老调用方只传 title/body/channel 时仍只投递 inbox，行为完全不变。
	deliveries := s.dispatch(r, in, n.ID)
	shared.Created(w, r, map[string]any{
		"notification": n, "deliveries": deliveries,
	})
}

func (s *Service) listAll(w http.ResponseWriter, r *http.Request) {
	// v3.55 导出覆盖面：支持 ?uid= 过滤——user 服务的导出聚合用它拉取
	// 本人通知域。只应带内部调用头与明确的 uid；不给 uid 时保持全量
	// （运维视角），过滤本身不区分匿名（内网端点由网关隔离，外部不可达）。
	items := s.items.List()
	if uid := strings.TrimSpace(r.URL.Query().Get("uid")); uid != "" {
		filtered := make([]shared.Notification, 0, len(items))
		for _, n := range items {
			if n.UserID == uid {
				filtered = append(filtered, n)
			}
		}
		items = filtered
	}
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}

func (s *Service) listMine(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	// v3.53 保存期限治理：本人读取路径惰性清理已读超期通知。
	// 管理员视角是运营视图（可见全量），不触发清理；匿名视图同理。
	if uid != "" && role != "admin" {
		s.pruneReadNotifications(uid)
	}
	items := s.items.Find(func(n shared.Notification) bool {
		return role == "admin" || n.UserID == uid || uid == ""
	})
	shared.OK(w, r, map[string]any{
		"items": items, "total": len(items),
		// v3.53 口径自描述：已读通知的保存期（管理员/匿名视图同样告知口径）。
		"retention_days": readRetentionDays(),
	})
}

func (s *Service) markRead(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID  string   `json:"id"`
		IDs []string `json:"ids"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	ids := in.IDs
	if in.ID != "" {
		ids = append(ids, in.ID)
	}
	count := 0
	for _, id := range ids {
		if _, ok, _ := s.items.Mutate(id, func(v *shared.Notification) error {
			v.Read = true
			return nil
		}); ok {
			count++
		}
	}
	shared.OK(w, r, map[string]any{"updated": count})
}
