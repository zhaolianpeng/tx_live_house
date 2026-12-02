package admin

import (
	"net/http"
	"sync"

	"liveplatform/internal/shared"
)

// 开播 / 邀请巡查视图：把 session-svc 的实时状态与 provider-svc 的待审评价聚合到管理端。
func (s *Service) live(w http.ResponseWriter, r *http.Request) {
	agg := &aggregate{data: map[string]any{}}
	var wg sync.WaitGroup
	fetch := func(key, service, path string) {
		defer wg.Done()
		var out any
		if err := shared.Get(r.Context(), service, path, &out); err != nil {
			agg.set(key, map[string]any{"error": err.Error()})
			return
		}
		agg.set(key, out)
	}
	wg.Add(3)
	go fetch("live", "session", "/internal/live")
	go fetch("pending_reviews", "provider", "/api/v1/reviews/pending")
	go fetch("safety", "safety", "/internal/dashboard")
	wg.Wait()
	shared.OK(w, r, agg.data)
}

// forceClose 管理员强制关播：正在连线时会同步断流、退款并留证。
func (s *Service) forceClose(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Reason string `json:"reason"`
	}
	_ = shared.Decode(r, &in)
	if in.Reason == "" {
		in.Reason = "管理端巡查强制关播"
	}
	id := r.PathValue("id")
	var out any
	if err := shared.Post(r.Context(), "session", "/internal/broadcasts/"+id+"/force-close",
		map[string]any{"reason": in.Reason}, &out); err != nil {
		shared.Fail(w, r, http.StatusBadGateway, err.Error())
		return
	}
	actor, _, _ := shared.Identity(r)
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": actor, "action": "admin.broadcast.force_close", "target": id, "payload": in.Reason,
	}, nil)
	shared.OK(w, r, out)
}
