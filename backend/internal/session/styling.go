package session

import (
	"net/http"
	"sort"
	"strconv"
	"strings"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// 衣橱档案 + 搭配清单（v2.1 穿搭垂类）
//
// 结构化会前资料：用户在连线开始前提交「现有外穿服饰清单 + 场合与风格期望」，
// 顾问据此准备搭配建议。设计要点：
//   - 只有用户本人可提交自己的衣橱（顾问与管理员只读，防止代填误导）；
//   - 所有文本字段逐条过内容安全，命中即整体拒绝（会前输入无需像消息那样投递），
//     服饰类目受控清单校验，杜绝把「贴身/内衣」类目写进结构化字段；
//   - 衣橱是会话级资料：复用 materials 存储与参与者可见性，不跨会话聚合画像。
// ---------------------------------------------------------------------------

var wardrobeCategories = map[string]string{
	"top":       "上衣",
	"bottom":    "裤装/裙装",
	"dress":     "连衣裙",
	"outerwear": "外套",
	"shoes":     "鞋",
	"accessory": "配饰",
}

func (s *Service) postWardrobe(w http.ResponseWriter, r *http.Request) {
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
		shared.Fail(w, r, http.StatusForbidden, "只能提交本人的衣橱档案")
		return
	}
	var in struct {
		Scene string                 `json:"scene"`
		Style string                 `json:"style"`
		Items []shared.WardrobeEntry `json:"items"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if len(in.Items) == 0 || len(in.Items) > 30 {
		shared.Fail(w, r, http.StatusBadRequest, "衣橱清单需 1~30 件")
		return
	}
	// 所有文本字段拼接送检：命中即拒绝，不落库。
	var texts []string
	if in.Scene != "" {
		texts = append(texts, in.Scene)
	}
	if in.Style != "" {
		texts = append(texts, in.Style)
	}
	for _, it := range in.Items {
		if _, valid := wardrobeCategories[it.Category]; !valid {
			shared.Fail(w, r, http.StatusBadRequest, "服饰类目不在受控清单内（仅外穿服饰）")
			return
		}
		if len([]rune(it.Color)) > 20 || len([]rune(it.Fit)) > 20 || len([]rune(it.Note)) > 60 {
			shared.Fail(w, r, http.StatusBadRequest, "单件字段过长：颜色/版型 ≤20 字，备注 ≤60 字")
			return
		}
		if it.Color == "" {
			shared.Fail(w, r, http.StatusBadRequest, "每件衣物需填写颜色")
			return
		}
		if it.Note != "" {
			texts = append(texts, it.Note)
		}
	}
	if len([]rune(in.Scene)) > 30 || len([]rune(in.Style)) > 30 {
		shared.Fail(w, r, http.StatusBadRequest, "场合与风格各不超过 30 字")
		return
	}
	if allowed, reason := shared.ModerateText(strings.Join(texts, "\n"), shared.SceneWardrobe); !allowed {
		shared.Fail(w, r, http.StatusBadRequest, "衣橱档案命中内容安全规则，未保存："+reason)
		return
	}
	m := shared.SessionMaterial{
		ID: shared.NewID("wrd"), SessionID: id, FromUserID: uid,
		Title: "衣橱档案与搭配需求", Body: in.Scene, Kind: "wardrobe",
		Items: in.Items, Scene: in.Scene, Style: in.Style,
		State: "approved", CreatedAt: shared.Now(),
	}
	// 覆盖写：一个会话只保留最新一份衣橱，避免旧清单误导顾问。
	for _, old := range s.materials.Find(func(v shared.SessionMaterial) bool {
		return v.SessionID == id && v.Kind == "wardrobe" && v.FromUserID == uid
	}) {
		s.materials.Delete(old.ID)
	}
	s.materials.Put(m)
	s.audit(r, uid, "wardrobe.submit", m.ID, "items="+strconv.Itoa(len(in.Items)))
	shared.Created(w, r, map[string]any{
		"wardrobe":       m,
		"category_names": wardrobeCategories,
		"hint":           "衣橱档案已同步给会话双方",
	})
}

func (s *Service) listWardrobe(w http.ResponseWriter, r *http.Request) {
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
	items := s.materials.Find(func(v shared.SessionMaterial) bool {
		return v.SessionID == id && v.Kind == "wardrobe"
	})
	sort.Slice(items, func(i, j int) bool { return items[i].CreatedAt > items[j].CreatedAt })
	shared.OK(w, r, map[string]any{
		"wardrobe": func() any {
			if len(items) == 0 {
				return nil
			}
			return items[0]
		}(),
		"found":          len(items) > 0,
		"category_names": wardrobeCategories,
	})
}
