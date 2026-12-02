package admin

import (
	"net/http"
	"net/url"
	"strconv"

	"liveplatform/internal/shared"
)

// fulfillment 转发 session-svc 的履约质量汇总（v3.22）。
//
// 为什么放在 BFF 而不是让前端直连：/api/v1/admin/* 在网关就有 admin 角色闸门，
// 转发的是带内部令牌的 /internal/*，两道校验叠加；管理端也不需要知道
// 「履约数据在 session-svc」这种内部拓扑。
//
// 只读、不写审计：它不改变任何状态，读一次看板不该在审计链里留一条记录
// （与 v3.16 的 password-sealing 视图同一立场 —— 审计留给真正改数据的动作）。
func (s *Service) fulfillment(w http.ResponseWriter, r *http.Request) {
	days := 30
	if v := r.URL.Query().Get("days"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			days = n
		}
	}
	// 夹紧放在 BFF 这一层：session-svc 也会夹一次，但前端传 9999 时
	// 不该指望下游来兜底（这层退回 400 更诚实，夹紧则更省事——这里选夹紧，
	// 因为看板是只读展示，不必为非法参数打断运营的操作）。
	if days < 7 {
		days = 7
	}
	if days > 90 {
		days = 90
	}
	var out map[string]any
	path := "/internal/fulfillment/summary?days=" + url.QueryEscape(strconv.Itoa(days))
	if err := shared.Get(r.Context(), "session", path, &out); err != nil {
		shared.Fail(w, r, http.StatusBadGateway, err.Error())
		return
	}
	shared.OK(w, r, out)
}
