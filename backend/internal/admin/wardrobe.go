package admin

import (
	"io"
	"net/http"

	"liveplatform/internal/shared"
)

// 私有衣橱照片的人工审核（v3.33）：管理端只做「看 pending → 决定 → 留痕」，
// 真正的状态变更在 session-svc 内部端点，绕过 admin 直连也过不了状态闸门。
func (s *Service) pendingWardrobeImages(w http.ResponseWriter, r *http.Request) {
	var out any
	if err := shared.Get(r.Context(), "session", "/internal/wardrobe-images/pending", &out); err != nil {
		shared.Fail(w, r, http.StatusBadGateway, err.Error())
		return
	}
	shared.OK(w, r, out)
}

func (s *Service) reviewWardrobeImage(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if in.Decision != "approve" && in.Decision != "reject" {
		shared.Fail(w, r, http.StatusBadRequest, "decision 仅支持 approve / reject")
		return
	}
	id := r.PathValue("id")
	var pend struct {
		Items []shared.WardrobeImage `json:"items"`
	}
	if err := shared.Get(r.Context(), "session", "/internal/wardrobe-images/pending", &pend); err != nil {
		shared.Fail(w, r, http.StatusBadGateway, err.Error())
		return
	}
	found := false
	for _, v := range pend.Items {
		if v.ID == id {
			found = true
			break
		}
	}
	if !found {
		shared.Fail(w, r, http.StatusConflict, "图片不存在或已审核，不可重复处理")
		return
	}
	actor, _, _ := shared.Identity(r)
	var out any
	if err := shared.Post(r.Context(), "session", "/internal/wardrobe-images/"+id+"/review", map[string]any{
		"decision": in.Decision, "reason": in.Reason, "actor": actor,
	}, &out); err != nil {
		shared.Fail(w, r, http.StatusBadGateway, err.Error())
		return
	}
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": actor, "action": "admin.wardrobe_image.review", "target": id,
		"payload": in.Decision + ":" + in.Reason,
	}, nil)
	shared.OK(w, r, out)
}

// file 用裸 HTTP 代理而不是 shared.Get：内部客户端有 1MB 响应上限，
// 会把 5MB 的图片截断。响应头保持 no-store，审核页本身也不缓存。
func (s *Service) wardrobeImageFile(w http.ResponseWriter, r *http.Request) {
	url := shared.ServiceURL("session") + "/internal/wardrobe-images/" + r.PathValue("id") + "/file"
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, url, nil)
	if err != nil {
		shared.Fail(w, r, http.StatusBadGateway, err.Error())
		return
	}
	req.Header.Set("X-Internal-Token", shared.InternalToken())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		shared.Fail(w, r, http.StatusBadGateway, err.Error())
		return
	}
	defer resp.Body.Close()
	for _, h := range []string{"Content-Type", "Content-Length", "Cache-Control", "X-Content-Type-Options", "Content-Disposition"} {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 8<<20))
}
