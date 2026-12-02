package session

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.30 即时倾诉 / 按需匹配
//
// 取值范围刻意收窄：只匹配「已开播且显式开启即时接单」的服务者，仍然一对一，
// 接麦后才建房间与全量抽检。排队不扣费，匹配成功那一刻才扣金币；
// 任何未开始服务的终态都走现有退款链路退回金币余额。
//
// 并发不靠进程锁：instant_claims 用 (broadcastID 派生的主键) 抢租约，
// 同一服务者同时只会有一单被分配；崩溃后租约到期可被接管。
// ---------------------------------------------------------------------------

const (
	instantStateQueued    = "queued"
	instantStateOffered   = "offered"
	instantStateAccepted  = "accepted"
	instantStateCancelled = "cancelled"
	instantStateExpired   = "expired"
	instantStateFailed    = "failed"
)

var instantCategories = map[string]bool{"styling": true, "emotion": true, "relation": true}

func envDurationSeconds(name string, def, min, max time.Duration) time.Duration {
	if v, err := strconv.Atoi(strings.TrimSpace(getenv(name))); err == nil && v > 0 {
		d := time.Duration(v) * time.Second
		if d < min {
			return min
		}
		if d > max {
			return max
		}
		return d
	}
	return def
}

func getenv(name string) string { return os.Getenv(name) }

func instantQueueTTL() time.Duration {
	return envDurationSeconds("INSTANT_QUEUE_TTL", 90*time.Second, 30*time.Second, 5*time.Minute)
}
func instantOfferTTL() time.Duration {
	return envDurationSeconds("INSTANT_OFFER_TTL", 20*time.Second, 5*time.Second, 2*time.Minute)
}
func instantConsentTTL() time.Duration {
	return envDurationSeconds("INSTANT_CONSENT_TTL", 5*time.Minute, time.Minute, 30*time.Minute)
}

func instantClaimID(broadcastID string) string {
	sum := sha256.Sum256([]byte(broadcastID))
	return "ic_" + hex.EncodeToString(sum[:])[:20]
}

// synthRequest 用可信身份头构造一次内部调用。业务服务的 requireRole 仍会执行，
// 因此这里必须显式给出正确的角色；网关剥离客户端伪造头的规则不受影响。
func synthRequest(r *http.Request, role, uid, body string, headers map[string]string) *http.Request {
	q := r.Clone(r.Context())
	q.Header = http.Header{}
	q.Header.Set("X-Gateway", "1")
	q.Header.Set("X-User-ID", uid)
	q.Header.Set("X-User-Role", role)
	q.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		q.Header.Set(k, v)
	}
	q.Body = io.NopCloser(bytes.NewReader([]byte(body)))
	q.ContentLength = int64(len(body))
	return q
}

func decodeData(rr *httptest.ResponseRecorder) (map[string]any, error) {
	var env shared.Envelope
	if err := json.Unmarshal(rr.Body.Bytes(), &env); err != nil {
		return nil, fmt.Errorf("内部调用返回无法解析：%w", err)
	}
	if env.Code != 0 {
		return nil, fmt.Errorf("%s", env.Message)
	}
	data, _ := env.Data.(map[string]any)
	return data, nil
}

func stringField(data map[string]any, key string) string {
	v, _ := data[key].(map[string]any)
	if v == nil {
		return ""
	}
	s, _ := v["id"].(string)
	return s
}

// notifyChannels 是 v3.30 的新出口：老调用方只传 title/body 时 notify 仍默认 inbox。
// v3.31 起统一委托给 notifyFull，避免两条出口渐渐分叉。
func (s *Service) notifyChannels(r *http.Request, userID, title, body, template, dedupe, priority string, channels []string) {
	s.notifyFull(r, userID, title, body, template, dedupe, priority, channels, nil)
}

func (s *Service) instantConfig(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	shared.OK(w, r, map[string]any{
		"categories":          []string{"emotion", "relation", "styling"},
		"min_minutes":         1,
		"max_minutes":         60,
		"queue_ttl_seconds":   int(instantQueueTTL().Seconds()),
		"offer_ttl_seconds":   int(instantOfferTTL().Seconds()),
		"pricing":             "1 元 = 10 金币；匹配成功才扣金币，未接通原路退回金币余额",
		"instant_rmb_enabled": shared.InstantRmbEnabled(),
		"compliance": map[string]any{
			"anonymous": "仅对端不可见真实身份；平台仍保留实名、全量抽检与审计链",
			"recording": "不录制、不提供回放",
			"crisis":    "危机表达不拦截、不断流，并推送 12356 援助热线",
		},
	})
}

// createInstantRequest 只占位不扣费；匹配由 assignInstant 在同一请求内尽力完成一次。
func (s *Service) createInstantRequest(w http.ResponseWriter, r *http.Request) {
	uid, ok := requireRole(w, r, "user")
	if !ok {
		return
	}
	var in struct {
		Category  string `json:"category"`
		Minutes   int    `json:"minutes"`
		Anonymous bool   `json:"anonymous"`
		Note      string `json:"note"`
		Mood      int    `json:"mood"`
		// v3.36：rmb 需显式携带预授权绑定后的 method_id，且仅在 feature flag 开启时可用。
		PayWith  string `json:"pay_with"`
		MethodID string `json:"method_id"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	category := strings.TrimSpace(in.Category)
	if !instantCategories[category] {
		shared.Fail(w, r, http.StatusBadRequest, "category 只能是 emotion / relation / styling")
		return
	}
	minutes := clampMinutes(in.Minutes)
	note := strings.TrimSpace(in.Note)
	if len([]rune(note)) > 200 {
		shared.Fail(w, r, http.StatusBadRequest, "说明不得超过 200 字")
		return
	}
	if note != "" {
		if allowed, reason := shared.ModerateTextIn("instant_note", note); !allowed {
			shared.Fail(w, r, http.StatusBadRequest, "说明未通过内容安全："+reason)
			return
		}
	}
	if in.Mood < 0 || in.Mood > 5 {
		shared.Fail(w, r, http.StatusBadRequest, "情绪自评需为 1~5 分（0 表示不填写）")
		return
	}
	if in.Mood > 0 && category == "styling" {
		shared.Fail(w, r, http.StatusBadRequest, "情绪自评仅适用于情感倾听 / 关系咨询")
		return
	}
	payWith := strings.TrimSpace(in.PayWith)
	if payWith == "" {
		payWith = "coins"
	}
	if payWith == "rmb" {
		if !shared.InstantRmbEnabled() {
			shared.Fail(w, r, http.StatusBadRequest, "人民币即时支付尚未开放，当前仅支持金币余额")
			return
		}
		if strings.TrimSpace(in.MethodID) == "" {
			shared.Fail(w, r, http.StatusBadRequest, "rmb 支付需先绑定支付方式（method_id）")
			return
		}
		payWith = "preauth"
	} else if payWith != "coins" {
		shared.Fail(w, r, http.StatusBadRequest, "pay_with 只能是 coins 或 rmb")
		return
	}
	if err := s.riskGate(r, uid, "instant.request.create", 0); err != nil {
		shared.Fail(w, r, http.StatusForbidden, "即时匹配前置风控拒绝："+err.Error())
		return
	}
	active := s.instantRequests.Find(func(v shared.InstantRequest) bool {
		return v.UserID == uid && (v.State == instantStateQueued || v.State == instantStateOffered || v.State == instantStateAccepted)
	})
	if len(active) > 0 {
		shared.Fail(w, r, http.StatusConflict, "已有进行中的即时匹配，请先完成后再发起")
		return
	}
	now := time.Now()
	alias := "匿名访客 #" + strings.ToUpper(shared.ShortHash(uid)[:4])
	if !in.Anonymous {
		alias = "访客 #" + strings.ToUpper(shared.ShortHash(uid)[:4])
	}
	req := shared.InstantRequest{
		ID: shared.NewID("irq"), UserID: uid, Category: category, Minutes: minutes,
		Anonymous: in.Anonymous, Note: note, Mood: in.Mood, State: instantStateQueued,
		PayWith: payWith, MethodID: strings.TrimSpace(in.MethodID),
		AnonAlias: alias, CreatedAt: shared.Now(),
		ExpiresAt: now.Add(instantQueueTTL()).Format(time.RFC3339),
	}
	s.instantRequests.Put(req)
	s.audit(r, uid, "instant.request.create", req.ID,
		fmt.Sprintf("category=%s minutes=%d anonymous=%v", category, minutes, in.Anonymous))
	s.notifyChannels(r, uid, "正在为你寻找倾听者", "匹配成功前不会扣费；你可以随时取消。",
		"instant.queued", req.ID+":queued", "normal", []string{"inbox"})
	// 尽力同步分配一次；失败仍留在队列，由下一次请求或人工触发 /internal/instant/assign 收敛。
	_ = s.assignInstant(r)
	fresh, _ := s.instantRequests.Get(req.ID)
	position := 0
	position = len(s.instantRequests.Find(func(x shared.InstantRequest) bool {
		return x.State == instantStateQueued && x.CreatedAt < fresh.CreatedAt
	}))
	shared.Created(w, r, map[string]any{
		"request":        fresh,
		"queue_position": position,
		"compliance": map[string]any{
			"charged_on": "match", "refund": map[string]string{
				"coins": "原路退回金币余额", "preauth": "撤销预授权或按订单原路退款",
			}[payWith], "anon_to_provider": in.Anonymous,
			"recorded": "metadata_only",
		},
	})
}

func (s *Service) listInstantRequests(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	scope := r.URL.Query().Get("scope")
	if scope == "" {
		scope = "mine"
	}
	items := s.instantRequests.Find(func(v shared.InstantRequest) bool {
		switch {
		case role == "admin" && scope == "all":
			return true
		case scope == "incoming" && role == "provider":
			return v.ProviderUserID == uid
		default:
			return v.UserID == uid
		}
	})
	sort.Slice(items, func(i, j int) bool { return items[i].CreatedAt > items[j].CreatedAt })
	shared.OK(w, r, map[string]any{"items": items, "total": len(items), "scope": scope})
}

func (s *Service) getInstantRequest(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	req, exists := s.instantRequests.Get(r.PathValue("id"))
	if !exists {
		shared.Fail(w, r, http.StatusNotFound, "匹配请求不存在")
		return
	}
	if role != "admin" && req.UserID != uid && req.ProviderUserID != uid {
		shared.Fail(w, r, http.StatusForbidden, "非本匹配请求的参与者")
		return
	}
	shared.OK(w, r, req)
}

// enableInstant 在开播场次上打开/关闭即时接单。不开播不参与匹配。
func (s *Service) enableInstant(w http.ResponseWriter, r *http.Request) {
	uid, ok := requireRole(w, r, "provider")
	if !ok {
		return
	}
	var in struct {
		Enabled    bool `json:"enabled"`
		AutoAccept bool `json:"auto_accept"`
		MaxMinutes int  `json:"max_minutes"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if in.MaxMinutes < 0 || in.MaxMinutes > 60 {
		shared.Fail(w, r, http.StatusBadRequest, "max_minutes 需在 0~60 之间（0 表示不限制）")
		return
	}
	b, exists := s.broadcasts.Get(r.PathValue("id"))
	if !exists || b.UserID != uid {
		shared.Fail(w, r, http.StatusNotFound, "开播场次不存在")
		return
	}
	if b.State != "live" {
		shared.Fail(w, r, http.StatusConflict, "只有可受邀状态才能开启即时接单")
		return
	}
	updated, _, _ := s.broadcasts.Mutate(b.ID, func(v *shared.Broadcast) error {
		v.InstantEnabled, v.InstantAutoAccept, v.InstantMaxMinutes = in.Enabled, in.AutoAccept, in.MaxMinutes
		return nil
	})
	s.audit(r, uid, "instant.broadcast.toggle", b.ID,
		fmt.Sprintf("enabled=%v auto=%v max=%d", in.Enabled, in.AutoAccept, in.MaxMinutes))
	if in.Enabled {
		_ = s.assignInstant(r)
	}
	shared.OK(w, r, updated)
}

// cancelInstantRequest 覆盖排队、待接与已建会话未开始三种情形；
// 后两种都通过既有 cancelInvitation / terminate 退款，不新写资金逻辑。
func (s *Service) cancelInstantRequest(w http.ResponseWriter, r *http.Request) {
	uid, ok := requireRole(w, r, "user")
	if !ok {
		return
	}
	req, exists := s.instantRequests.Get(r.PathValue("id"))
	if !exists || req.UserID != uid {
		shared.Fail(w, r, http.StatusNotFound, "匹配请求不存在")
		return
	}
	switch req.State {
	case instantStateQueued:
		updated, _, _ := s.instantRequests.Mutate(req.ID, func(v *shared.InstantRequest) error {
			v.State, v.Reason = instantStateCancelled, "用户取消排队"
			return nil
		})
		s.audit(r, uid, "instant.request.cancel", req.ID, "queued")
		s.notifyChannels(r, uid, "已取消匹配", "排队阶段未产生任何费用。", "instant.cancelled", req.ID+":cancelled", "normal", []string{"inbox"})
		shared.OK(w, r, updated)
	case instantStateOffered:
		q := synthRequest(r, "user", uid, `{}`, nil)
		q.SetPathValue("id", req.InvitationID)
		rr := httptest.NewRecorder()
		s.cancelInvitation(rr, q)
		if rr.Code != http.StatusOK {
			shared.Fail(w, r, http.StatusConflict, "邀请已变化，请刷新后重试")
			return
		}
		s.releaseInstantClaim(req.BroadcastID, req.ID)
		updated, _, _ := s.instantRequests.Mutate(req.ID, func(v *shared.InstantRequest) error {
			v.State, v.Reason = instantStateCancelled, "用户在接单前取消"
			return nil
		})
		s.audit(r, uid, "instant.request.cancel", req.ID, "offered-refund")
		s.notifyChannels(r, uid, "已取消匹配", "金币将退回余额。", "instant.refunded", req.ID+":refunded", "high", []string{"inbox", "push"})
		shared.OK(w, r, updated)
	case instantStateAccepted:
		sess, exists := s.sessions.Get(req.SessionID)
		if !exists || sess.State != "created" {
			shared.Fail(w, r, http.StatusConflict, "服务已开始，请通过连线页结束服务")
			return
		}
		q := synthRequest(r, "user", uid, `{"reason":"即时服务开始前用户取消"}`, nil)
		q.SetPathValue("id", sess.ID)
		rr := httptest.NewRecorder()
		s.terminate(rr, q)
		if rr.Code != http.StatusOK {
			shared.Fail(w, r, http.StatusConflict, "会话状态已变化，请刷新后重试")
			return
		}
		s.releaseInstantClaim(req.BroadcastID, req.ID)
		updated, _, _ := s.instantRequests.Mutate(req.ID, func(v *shared.InstantRequest) error {
			v.State, v.Reason = instantStateCancelled, "服务开始前取消"
			return nil
		})
		s.audit(r, uid, "instant.request.cancel", req.ID, "accepted-refund")
		s.notifyChannels(r, uid, "已取消即时服务", "服务未开始，金币原路退回余额。", "instant.refunded", req.ID+":refunded", "high", []string{"inbox", "push"})
		shared.OK(w, r, updated)
	default:
		shared.Fail(w, r, http.StatusConflict, "当前状态不可取消")
	}
}

func (s *Service) acceptInstantRequest(w http.ResponseWriter, r *http.Request) {
	uid, ok := requireRole(w, r, "provider")
	if !ok {
		return
	}
	req, exists := s.instantRequests.Get(r.PathValue("id"))
	if !exists || req.ProviderUserID != uid {
		shared.Fail(w, r, http.StatusNotFound, "匹配请求不存在")
		return
	}
	if req.State != instantStateOffered {
		shared.Fail(w, r, http.StatusConflict, "当前状态不允许接单")
		return
	}
	q := synthRequest(r, "provider", uid, `{"note":"即时匹配接单"}`, nil)
	q.SetPathValue("id", req.InvitationID)
	rr := httptest.NewRecorder()
	s.acceptInvitation(rr, q)
	data, err := decodeData(rr)
	if err != nil {
		shared.Fail(w, r, http.StatusBadGateway, "接麦失败："+err.Error())
		return
	}
	sessID := stringField(data, "session")
	updated, _, _ := s.instantRequests.Mutate(req.ID, func(v *shared.InstantRequest) error {
		v.State, v.SessionID, v.MatchedAt = instantStateAccepted, sessID, shared.Now()
		return nil
	})
	if sessID != "" {
		_, _, _ = s.sessions.Mutate(sessID, func(v *shared.Session) error {
			v.InstantRequestID = req.ID
			return nil
		})
	}
	s.releaseInstantClaim(req.BroadcastID, req.ID)
	s.audit(r, uid, "instant.match.accept", req.ID, "session="+sessID)
	s.notifyChannels(r, req.UserID, "倾听者已接单", "请进入连线页签署知情同意书后开始服务。",
		"instant.matched", req.ID+":matched", "critical", []string{"inbox", "push"})
	shared.OK(w, r, updated)
}

func (s *Service) declineInstantRequest(w http.ResponseWriter, r *http.Request) {
	uid, ok := requireRole(w, r, "provider")
	if !ok {
		return
	}
	req, exists := s.instantRequests.Get(r.PathValue("id"))
	if !exists || req.ProviderUserID != uid {
		shared.Fail(w, r, http.StatusNotFound, "匹配请求不存在")
		return
	}
	if req.State != instantStateOffered {
		shared.Fail(w, r, http.StatusConflict, "当前状态不允许忽略")
		return
	}
	q := synthRequest(r, "provider", uid, `{"reason":"服务者暂时不便接单"}`, nil)
	q.SetPathValue("id", req.InvitationID)
	rr := httptest.NewRecorder()
	s.rejectInvitation(rr, q)
	if rr.Code != http.StatusOK {
		shared.Fail(w, r, http.StatusConflict, "邀请状态已变化，请刷新后重试")
		return
	}
	s.releaseInstantClaim(req.BroadcastID, req.ID)
	// 只放回队列一次：反复忽略不能让一个请求无限占用队列。
	if req.RequeueCount >= 1 {
		updated, _, _ := s.instantRequests.Mutate(req.ID, func(v *shared.InstantRequest) error {
			v.State, v.Reason = instantStateCancelled, "服务者忽略且已放回过一次"
			return nil
		})
		s.notifyChannels(r, req.UserID, "未能匹配到倾听者", "本次匹配已结束，未产生费用。",
			"instant.cancelled", req.ID+":cancelled", "normal", []string{"inbox"})
		shared.OK(w, r, updated)
		return
	}
	updated, _, _ := s.instantRequests.Mutate(req.ID, func(v *shared.InstantRequest) error {
		v.State, v.ProviderUserID, v.BroadcastID, v.InvitationID, v.Reason = instantStateQueued, "", "", "", ""
		v.RequeueCount++
		v.ExpiresAt = time.Now().Add(instantQueueTTL()).Format(time.RFC3339)
		return nil
	})
	s.audit(r, uid, "instant.match.decline", req.ID, "requeued")
	_ = s.assignInstant(r)
	shared.OK(w, r, updated)
}

// claimInstant 抢服务者租约：首次用 Create 的幂等性保证单写者；
// 已释放或已过期的租约用 CAS Mutate 接管——Create 遇到已存在的主键永远返回
// false，若只靠 Create，一条历史租约会把这个服务者永久挡在匹配池外。
func (s *Service) claimInstant(broadcastID, requestID string, lease time.Duration) bool {
	id := instantClaimID(broadcastID)
	expires := time.Now().Add(lease).Format(time.RFC3339)
	cur, exists := s.instantClaims.Get(id)
	if !exists {
		_, created := s.instantClaims.Create(shared.InstantClaim{
			ID: id, BroadcastID: broadcastID, RequestID: requestID,
			ExpiresAt: expires, CreatedAt: shared.Now(),
		})
		return created
	}
	if cur.RequestID == requestID || !time.Now().After(parseTime(cur.ExpiresAt)) {
		return false
	}
	_, ok, err := s.instantClaims.Mutate(id, func(v *shared.InstantClaim) error {
		if !time.Now().After(parseTime(v.ExpiresAt)) {
			return shared.ErrBadRequest // 被别的执行者先接管了
		}
		v.RequestID, v.ExpiresAt, v.CreatedAt = requestID, expires, shared.Now()
		return nil
	})
	return ok && err == nil
}

func (s *Service) releaseInstantClaim(broadcastID, requestID string) {
	if broadcastID == "" {
		return
	}
	_, _, _ = s.instantClaims.Mutate(instantClaimID(broadcastID), func(v *shared.InstantClaim) error {
		if v.RequestID == requestID {
			v.ExpiresAt = time.Now().Add(-time.Second).Format(time.RFC3339)
		}
		return nil
	})
}

// assignInstant 为最早排队的请求找一位空闲服务者。一次调用最多成交一单，
// 避免一次请求里连续扣多笔金币而中途失败造成难对账的半成品。
func (s *Service) assignInstant(r *http.Request) error {
	queued := s.instantRequests.Find(func(v shared.InstantRequest) bool { return v.State == instantStateQueued })
	if len(queued) == 0 {
		return nil
	}
	sort.Slice(queued, func(i, j int) bool {
		if queued[i].CreatedAt == queued[j].CreatedAt {
			return queued[i].ID < queued[j].ID
		}
		return queued[i].CreatedAt < queued[j].CreatedAt
	})
	for _, req := range queued {
		claimed := s.tryInstantMatch(r, req)
		if claimed {
			return nil
		}
	}
	return nil
}

func (s *Service) tryInstantMatch(r *http.Request, req shared.InstantRequest) bool {
	candidates := s.broadcasts.Find(func(b shared.Broadcast) bool {
		if b.State != "live" || !b.InstantEnabled || b.UserID == req.UserID || b.Category != req.Category {
			return false
		}
		if b.InstantMaxMinutes > 0 && req.Minutes > b.InstantMaxMinutes {
			return false
		}
		claim, exists := s.instantClaims.Get(instantClaimID(b.ID))
		return !exists || time.Now().After(parseTime(claim.ExpiresAt))
	})
	if len(candidates) == 0 {
		return false
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].StartedAt < candidates[j].StartedAt })
	lease := instantOfferTTL()
	if candidates[0].InstantAutoAccept {
		lease = instantQueueTTL()
	}
	if !s.claimInstant(candidates[0].ID, req.ID, lease) {
		return false
	}
	b := candidates[0]
	// 复用-createInvitation 的全部闸门（风控、券、金币扣减/预授权、订单、审计与通知）。
	payWith := req.PayWith
	if payWith == "" {
		payWith = "coins"
	}
	rawBody, _ := json.Marshal(map[string]any{
		"broadcast_id": b.ID, "minutes": req.Minutes, "note": req.Note,
		"pay_with": payWith, "method_id": req.MethodID,
	})
	q := synthRequest(r, "user", req.UserID, string(rawBody), map[string]string{
		"Idempotency-Key": "inst:" + req.ID, "X-Internal-Call": "instant",
	})
	rr := httptest.NewRecorder()
	s.createInvitation(rr, q)
	data, err := decodeData(rr)
	if err != nil {
		s.releaseInstantClaim(b.ID, req.ID)
		_, _, _ = s.instantRequests.Mutate(req.ID, func(v *shared.InstantRequest) error {
			v.State, v.Reason = instantStateFailed, "建单失败："+err.Error()
			return nil
		})
		s.audit(r, "instant-matcher", "instant.match.fail", req.ID, err.Error())
		s.notifyChannels(r, req.UserID, "即时匹配未完成", "本次未扣费，请重新发起。",
			"instant.failed", req.ID+":failed", "high", []string{"inbox", "push"})
		return false
	}
	invID := stringField(data, "invitation")
	orderID := stringField(data, "order")
	_, _, _ = s.invitations.Mutate(invID, func(v *shared.Invitation) error {
		v.InstantRequestID = req.ID
		return nil
	})
	_ = orderID

	matched, _, _ := s.instantRequests.Mutate(req.ID, func(v *shared.InstantRequest) error {
		v.ProviderUserID, v.BroadcastID, v.InvitationID, v.MatchedAt = b.UserID, b.ID, invID, shared.Now()
		return nil
	})
	if b.InstantAutoAccept {
		aq := synthRequest(r, "provider", b.UserID, `{"note":"即时匹配自动接麦"}`, nil)
		aq.SetPathValue("id", invID)
		arr := httptest.NewRecorder()
		s.acceptInvitation(arr, aq)
		adata, aerr := decodeData(arr)
		if aerr != nil {
			job := s.refundOrder(r, orderID, "", "", "即时匹配接麦失败："+aerr.Error())
			s.releaseInstantClaim(b.ID, req.ID)
			_, _, _ = s.instantRequests.Mutate(req.ID, func(v *shared.InstantRequest) error {
				v.State, v.Reason = instantStateFailed, "接麦失败，已退回金币："+job.State
				return nil
			})
			s.audit(r, "instant-matcher", "instant.match.accept_fail", req.ID, aerr.Error())
			s.notifyChannels(r, req.UserID, "即时匹配未完成", "服务未开始，金币已退回余额。",
				"instant.refunded", req.ID+":refunded", "high", []string{"inbox", "push"})
			return false
		}
		sessID := stringField(adata, "session")
		_, _, _ = s.instantRequests.Mutate(req.ID, func(v *shared.InstantRequest) error {
			v.State, v.SessionID = instantStateAccepted, sessID
			return nil
		})
		if sessID != "" {
			_, _, _ = s.sessions.Mutate(sessID, func(v *shared.Session) error {
				v.InstantRequestID = req.ID
				return nil
			})
		}
		s.releaseInstantClaim(b.ID, req.ID)
		s.audit(r, "instant-matcher", "instant.match.assign", req.ID,
			fmt.Sprintf("broadcast=%s invitation=%s session=%s auto=true", b.ID, invID, sessID))
		s.notifyChannels(r, req.UserID, "已匹配到倾听者", "请进入连线页签署知情同意书后开始服务。",
			"instant.matched", req.ID+":matched", "critical", []string{"inbox", "push"})
		return true
	}
	_, _, _ = s.instantRequests.Mutate(req.ID, func(v *shared.InstantRequest) error {
		v.State = instantStateOffered
		return nil
	})
	s.audit(r, "instant-matcher", "instant.match.assign", req.ID,
		fmt.Sprintf("broadcast=%s invitation=%s auto=false", b.ID, invID))
	s.notifyChannels(r, b.UserID, "收到即时倾诉请求", "请在主播端工作台接单或忽略，超时将自动释放。",
		"instant.provider.assigned", req.ID+":assigned", "critical", []string{"inbox", "push"})
	s.notifyChannels(r, req.UserID, "正在为你接单", "服务者已收到请求，接通前不扣费。",
		"instant.queued", req.ID+":offered", "normal", []string{"inbox"})
	_ = matched
	return true
}

func parseTime(v string) time.Time {
	t, _ := time.Parse(time.RFC3339, v)
	return t
}

// expireInstantSweep 回收排队/待接租约，并对「已扣费但未签同意书」的会话做超时退款。
func (s *Service) expireInstantSweep(r *http.Request) {
	now := time.Now()
	for _, req := range s.instantRequests.Find(func(v shared.InstantRequest) bool {
		return v.State == instantStateQueued || v.State == instantStateOffered
	}) {
		if now.Before(parseTime(req.ExpiresAt)) {
			continue
		}
		_, _, _ = s.instantRequests.Mutate(req.ID, func(v *shared.InstantRequest) error {
			v.State, v.Reason = instantStateExpired, "匹配超时"
			return nil
		})
		s.releaseInstantClaim(req.BroadcastID, req.ID)
		s.audit(r, "instant-sweeper", "instant.request.expire", req.ID, req.State)
		s.notifyChannels(r, req.UserID, "本次即时匹配已结束", "排队超时未扣费，可重新发起。",
			"instant.expired", req.ID+":expired", "normal", []string{"inbox"})
	}
	for _, req := range s.instantRequests.Find(func(v shared.InstantRequest) bool {
		return v.State == instantStateAccepted
	}) {
		sess, exists := s.sessions.Get(req.SessionID)
		if !exists || sess.State != "created" || s.hasConsent(sess.ID, req.UserID) {
			continue
		}
		if now.Before(parseTime(sess.CreatedAt).Add(instantConsentTTL())) {
			continue
		}
		q := synthRequest(r, "user", req.UserID, `{"reason":"即时服务同意书超时未签署"}`, nil)
		q.SetPathValue("id", sess.ID)
		rr := httptest.NewRecorder()
		s.terminate(rr, q)
		if rr.Code != http.StatusOK {
			continue
		}
		_, _, _ = s.instantRequests.Mutate(req.ID, func(v *shared.InstantRequest) error {
			v.State, v.Reason = instantStateExpired, "同意书超时未签署，服务未开始"
			return nil
		})
		s.releaseInstantClaim(req.BroadcastID, req.ID)
		s.audit(r, "instant-sweeper", "instant.consent.timeout", req.ID, "session="+sess.ID)
		s.notifyChannels(r, req.UserID, "即时服务已取消", "同意书未在有效期内签署，金币已原路退回。",
			"instant.refunded", req.ID+":consent-refund", "high", []string{"inbox", "push"})
	}
}

func (s *Service) internalInstantAssign(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "仅内网服务可触发即时匹配")
		return
	}
	_ = s.assignInstant(r)
	queued := len(s.instantRequests.Find(func(v shared.InstantRequest) bool { return v.State == instantStateQueued }))
	shared.OK(w, r, map[string]any{"queued": queued, "swept_at": shared.Now()})
}

func (s *Service) internalInstantQueue(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "仅内网服务可查看匹配队列")
		return
	}
	items := s.instantRequests.List()
	counts := map[string]int{}
	for _, v := range items {
		counts[v.State]++
	}
	// claims 也一并暴露：队列里有单却匹配不上时，第一件事就是看租约是否被占住。
	shared.OK(w, r, map[string]any{"items": items, "total": len(items), "counts": counts,
		"claims": s.instantClaims.List()})
}
