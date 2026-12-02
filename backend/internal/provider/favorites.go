package provider

import (
	"net/http"

	"liveplatform/internal/shared"
)

// 收藏是用户私有的便捷入口，不参与任何公开排序、推荐或展示逻辑。
func (s *Service) listFavorites(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	items := s.favorites.Find(func(v shared.Favorite) bool { return v.UserID == uid })
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}

func (s *Service) addFavorite(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	var in struct {
		ProviderID string `json:"provider_id"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	p, ok := s.providers.Get(in.ProviderID)
	if !ok || p.ReviewStatus != "approved" {
		shared.Fail(w, r, http.StatusNotFound, "仅可收藏已审核通过的服务者")
		return
	}
	for _, v := range s.favorites.Find(func(x shared.Favorite) bool {
		return x.UserID == uid && x.ProviderID == in.ProviderID
	}) {
		shared.OK(w, r, v)
		return
	}
	f := shared.Favorite{
		ID: shared.NewID("fav"), UserID: uid, ProviderID: in.ProviderID, CreatedAt: shared.Now(),
	}
	s.favorites.Put(f)
	shared.Created(w, r, f)
}

func (s *Service) removeFavorite(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	f, ok := s.favorites.Get(r.PathValue("id"))
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "收藏不存在")
		return
	}
	if f.UserID != uid {
		shared.Fail(w, r, http.StatusForbidden, "只能移除自己的收藏")
		return
	}
	s.favorites.Delete(f.ID)
	shared.OK(w, r, map[string]any{"id": f.ID, "removed": true})
}

func (s *Service) internalFavorites(w http.ResponseWriter, r *http.Request) {
	uid := r.URL.Query().Get("user_id")
	items := s.favorites.Find(func(v shared.Favorite) bool { return uid == "" || v.UserID == uid })
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}
