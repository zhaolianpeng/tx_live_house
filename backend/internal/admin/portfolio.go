package admin

import (
	"net/http"

	"liveplatform/internal/shared"
)

// 作品集审核（v2.2）：管理端统一入口，转发 provider-svc 内部审核端点并留痕。
func (s *Service) pendingPortfolios(w http.ResponseWriter, r *http.Request) {
	var out any
	if err := shared.Get(r.Context(), "provider", "/internal/portfolios/pending", &out); err != nil {
		shared.Fail(w, r, http.StatusBadGateway, err.Error())
		return
	}
	shared.OK(w, r, out)
}

func (s *Service) reviewPortfolio(w http.ResponseWriter, r *http.Request) {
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
	// 转发前先核验状态：已审核案例直接 409，避免把内部 409 包成 502 返回给管理端。
	var pend struct {
		Items []shared.Portfolio `json:"items"`
	}
	if err := shared.Get(r.Context(), "provider", "/internal/portfolios/pending", &pend); err != nil {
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
		shared.Fail(w, r, http.StatusConflict, "案例不存在或已审核，不可重复处理")
		return
	}
	var out any
	if err := shared.Post(r.Context(), "provider", "/internal/portfolios/"+id+"/review", in, &out); err != nil {
		shared.Fail(w, r, http.StatusBadGateway, err.Error())
		return
	}
	actor, _, _ := shared.Identity(r)
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": actor, "action": "admin.portfolio.review", "target": id,
		"payload": in.Decision + ":" + in.Reason,
	}, nil)
	shared.OK(w, r, out)
}
