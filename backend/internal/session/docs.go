package session

import (
	"fmt"
	"net/http"
	"sort"
	"strings"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// 课前资料 / 知情同意 / 服务小结（v1.4 / P0）
//
// 合规要点：
//   - 知情同意书必须由用户本人在连线开始前签署，服务端强制校验；未签署不可 start / 接听；
//   - 课前资料与小结只保存文本，不做文件托管、不上传任何私密音视频；
//   - 所有文本与会话消息一样过内容安全规则，命中即拦截且不向对端展示原文；
//   - 平台不录制、不提供可回放的私密视频，小结属于服务记录而非媒体留存。
// ---------------------------------------------------------------------------

const ConsentVersion = "v2.0-2026-11"

const ConsentText = `一对一音视频服务知情同意书

1. 服务性质：本平台提供一对一在线服务，聚焦穿搭顾问（外穿服饰的搭配建议与试穿反馈）与情感倾听 / 关系咨询（倾诉陪伴与关系建议）。不属于娱乐直播，不提供公开围观、连麦 PK、礼物打赏、虚拟币或充值提现。
2. 非医疗声明：情感倾听与关系咨询属于倾听与建议类服务，不构成医疗诊断、心理治疗或精神科诊疗。如有相关需要，请前往正规医疗机构就诊。
3. 危机干预：如您正经历强烈的痛苦或出现自伤 / 自杀念头，请立即拨打全国统一心理援助热线 12356（24 小时免费），紧急情况拨打 110 / 120。平台检测到危机信号时会向您与对端推送援助渠道，并可能按法律要求联系紧急服务或有权机关。
4. 试穿边界：穿搭顾问服务仅限外穿服饰。试穿 / 展示贴身衣物、内衣、泳装或引导裸露的请求将被内容安全策略拦截并留痕。
5. 内容范围：服务全过程（画面、语音、文字消息、资料与小结）均处于内容安全抽检范围内。命中涉黄低俗、赌博引流、站外交易等规则将立即拦截或断流，并按规则留痕。
6. 不录制承诺：平台不录制、不存储可回放的一对一私密视频；试穿画面仅实时用于搭配建议。仅在违规处置时保留最小必要的证据摘要与哈希，不对普通用户提供回放。
7. 用户端摄像头：用户端默认不采集音视频。是否开启本地摄像头或麦克风由本人显式选择，服务者无法代为开启。
8. 计费与退款：按实际服务分钟以人民币直付订单结算，未消耗金额原路退回；未接、拒接、爽约不产生平台余额或代金券。
9. 个人信息：仅收集完成服务与法定义务所必需的信息；可在账户中心导出本人数据，也可对处置结论发起申诉复核。
10. 法定例外：涉及人身安全等法定情形时，平台可能按法律要求向有权机关提供必要信息。

我已阅读并同意上述条款，理解并同意本端设备采集范围由本人控制。`

func consentHash() string {
	return shared.HashChain("", ConsentVersion+"|"+ConsentText)
}

func (s *Service) hasConsent(sessionID, userID string) bool {
	return len(s.consents.Find(func(v shared.Consent) bool {
		return v.SessionID == sessionID && v.UserID == userID && v.ContentHash == consentHash()
	})) > 0
}

// consentPolicy 返回当前生效的同意书全文与版本，供前端展示与显式勾选。
func (s *Service) consentPolicy(w http.ResponseWriter, r *http.Request) {
	shared.OK(w, r, map[string]any{
		"version": ConsentVersion, "text": ConsentText,
		"content_hash": consentHash(), "required_before": "session.start / call.answer",
		"no_recording": true, "camera_default": "unset",
	})
}

func (s *Service) signConsent(w http.ResponseWriter, r *http.Request) {
	uid, ok := requireRole(w, r, "user")
	if !ok {
		return
	}
	id := r.PathValue("id")
	sess, exists := s.sessions.Get(id)
	if !exists {
		shared.Fail(w, r, http.StatusNotFound, "会话不存在")
		return
	}
	if sess.UserID != uid {
		shared.Fail(w, r, http.StatusForbidden, "只能签署本人会话的知情同意书")
		return
	}
	if sess.State != "created" {
		shared.Fail(w, r, http.StatusConflict, "知情同意书需在连线开始前签署")
		return
	}
	var in struct {
		Version string `json:"version"`
		Agreed  bool   `json:"agreed"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if !in.Agreed {
		shared.Fail(w, r, http.StatusBadRequest, "必须明确勾选同意后才可开始连线")
		return
	}
	if in.Version != "" && in.Version != ConsentVersion {
		shared.Fail(w, r, http.StatusConflict, "同意书版本已更新，请重新阅读后再签署")
		return
	}
	if s.hasConsent(id, uid) {
		existing := s.consents.Find(func(v shared.Consent) bool {
			return v.SessionID == id && v.UserID == uid
		})
		shared.OK(w, r, map[string]any{"consent": existing[0], "idempotent": true})
		return
	}
	c := shared.Consent{
		ID: shared.NewID("cst"), SessionID: id, UserID: uid,
		Version: ConsentVersion, ContentHash: consentHash(),
		AgreedAt: shared.Now(), CreatedAt: shared.Now(),
	}
	s.consents.Put(c)
	s.audit(r, uid, "consent.sign", c.ID, ConsentVersion+" hash="+c.ContentHash[:16])
	shared.Created(w, r, c)
}

func (s *Service) getConsent(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	sess, exists := s.sessions.Get(r.PathValue("id"))
	if !exists {
		shared.Fail(w, r, http.StatusNotFound, "会话不存在")
		return
	}
	if !canAccess(sess, uid, role) {
		shared.Fail(w, r, http.StatusForbidden, "非本会话参与者")
		return
	}
	items := s.consents.Find(func(v shared.Consent) bool { return v.SessionID == sess.ID })
	shared.OK(w, r, map[string]any{
		"signed": len(items) > 0,
		"consent": func() any {
			if len(items) == 0 {
				return nil
			}
			return items[0]
		}(),
		"version": ConsentVersion, "content_hash": consentHash(),
	})
}

// ---------------- 课前资料 ----------------

func (s *Service) postMaterial(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	id := r.PathValue("id")
	sess, exists := s.sessions.Get(id)
	if !exists {
		shared.Fail(w, r, http.StatusNotFound, "会话不存在")
		return
	}
	if !canAccess(sess, uid, role) {
		shared.Fail(w, r, http.StatusForbidden, "非本会话参与者")
		return
	}
	if sess.State == "terminated" {
		shared.Fail(w, r, http.StatusConflict, "会话已被安全策略终止")
		return
	}
	var in struct {
		Title string `json:"title"`
		Body  string `json:"body"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	title := strings.TrimSpace(in.Title)
	body := strings.TrimSpace(in.Body)
	if title == "" || len([]rune(title)) > 60 || body == "" || len([]rune(body)) > 1000 {
		shared.Fail(w, r, http.StatusBadRequest, "标题需 1~60 字，内容需 1~1000 字")
		return
	}
	allowed, reason := shared.ModerateText(title+"\n"+body, shared.SceneMaterial)
	m := shared.SessionMaterial{
		ID: shared.NewID("mat"), SessionID: id, FromUserID: uid,
		Title: title, Body: body, State: "approved", CreatedAt: shared.Now(),
	}
	if !allowed {
		m.State, m.ModerationReason = "blocked", reason
	}
	s.materials.Put(m)
	if allowed {
		s.audit(r, uid, "material.post", m.ID, fmt.Sprintf("len=%d", len([]rune(body))))
	} else {
		s.audit(r, uid, "material.blocked", m.ID, reason)
	}
	shared.Created(w, r, map[string]any{
		"material": m, "blocked": !allowed,
		"hint": func() string {
			if allowed {
				return "课前资料已同步给会话双方"
			}
			return "课前资料命中内容安全规则，未投递给对端"
		}(),
	})
}

func (s *Service) listMaterials(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	id := r.PathValue("id")
	sess, exists := s.sessions.Get(id)
	if !exists {
		shared.Fail(w, r, http.StatusNotFound, "会话不存在")
		return
	}
	if !canAccess(sess, uid, role) {
		shared.Fail(w, r, http.StatusForbidden, "非本会话参与者")
		return
	}
	items := s.materials.Find(func(v shared.SessionMaterial) bool { return v.SessionID == id })
	sort.Slice(items, func(i, j int) bool { return items[i].CreatedAt < items[j].CreatedAt })
	for i := range items {
		if items[i].State == "blocked" && items[i].FromUserID != uid && role != "admin" {
			items[i].Title = "[课前资料已被内容安全策略拦截]"
			items[i].Body = items[i].ModerationReason
		}
	}
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}

// ---------------- 服务小结 ----------------

func (s *Service) putSummary(w http.ResponseWriter, r *http.Request) {
	uid, ok := requireRole(w, r, "provider")
	if !ok {
		return
	}
	id := r.PathValue("id")
	sess, exists := s.sessions.Get(id)
	if !exists {
		shared.Fail(w, r, http.StatusNotFound, "会话不存在")
		return
	}
	if sess.ProviderUserID != uid {
		shared.Fail(w, r, http.StatusForbidden, "只能填写本人服务的小结")
		return
	}
	if sess.State != "ended" && sess.State != "terminated" {
		shared.Fail(w, r, http.StatusConflict, "服务结束后才可填写小结")
		return
	}
	var in struct {
		Content  string `json:"content"`
		FollowUp string `json:"follow_up"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	content := strings.TrimSpace(in.Content)
	follow := strings.TrimSpace(in.FollowUp)
	if content == "" || len([]rune(content)) > 1000 || len([]rune(follow)) > 500 {
		shared.Fail(w, r, http.StatusBadRequest, "小结需 1~1000 字，后续建议不超过 500 字")
		return
	}
	allowed, reason := shared.ModerateText(content+"\n"+follow, shared.SceneSummary)
	now := shared.Now()
	sum := shared.SessionSummary{
		ID: shared.NewID("sum"), SessionID: id, AuthorID: uid,
		Content: content, FollowUp: follow, State: "approved",
		CreatedAt: now, UpdatedAt: now,
	}
	if !allowed {
		sum.State, sum.ModerationReason = "blocked", reason
	}
	// 每个会话只保留一份小结：覆盖写而非追加，避免形成多余留痕。
	for _, old := range s.summaries.Find(func(v shared.SessionSummary) bool { return v.SessionID == id }) {
		s.summaries.Delete(old.ID)
	}
	s.summaries.Put(sum)
	s.audit(r, uid, "summary.save", sum.ID, sum.State)
	shared.OK(w, r, map[string]any{"summary": sum, "blocked": !allowed})
}

func (s *Service) getSummary(w http.ResponseWriter, r *http.Request) {
	uid, role, _ := shared.Identity(r)
	sess, exists := s.sessions.Get(r.PathValue("id"))
	if !exists {
		shared.Fail(w, r, http.StatusNotFound, "会话不存在")
		return
	}
	if !canAccess(sess, uid, role) {
		shared.Fail(w, r, http.StatusForbidden, "非本会话参与者")
		return
	}
	items := s.summaries.Find(func(v shared.SessionSummary) bool { return v.SessionID == sess.ID })
	var out any
	if len(items) > 0 {
		sum := items[0]
		if sum.State == "blocked" && sum.AuthorID != uid && role != "admin" {
			sum.Content = "[服务小结已被内容安全策略拦截]"
			sum.FollowUp = sum.ModerationReason
		}
		out = sum
	}
	shared.OK(w, r, map[string]any{
		"summary": out, "found": len(items) > 0,
		// v2.1 情感垂类：随小结附带服务前后情绪自评与变化量（无则不出现该字段）。
		"mood_check": s.moodView(sess.ID),
	})
}
