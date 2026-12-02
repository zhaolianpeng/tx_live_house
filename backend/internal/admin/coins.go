package admin

import (
	"net/http"
	"net/url"
	"strconv"

	"liveplatform/internal/shared"
)

// coins 是金币与连线榜的管理端视图（v3.23）。
//
// 与 v3.22 的履约看板同一立场：只读聚合、不改状态、不写审计。
// 转发的是 billing-svc 的内部端点，管理端不必知道资金数据在哪个服务里。
//
// 口径之所以放在 billing 而不是 admin：充值、消费、退款三组数字必须和
// 资金流水同源，否则「看板说充了 1000、账单只有 800」这类问题会天天出现。
func (s *Service) coins(w http.ResponseWriter, r *http.Request) {
	days := 30
	if v := r.URL.Query().Get("days"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			days = n
		}
	}
	if days < 7 {
		days = 7
	}
	if days > 90 {
		days = 90
	}
	var out map[string]any
	path := "/internal/coins/overview?days=" + url.QueryEscape(strconv.Itoa(days))
	if err := shared.Get(r.Context(), "billing", path, &out); err != nil {
		shared.Fail(w, r, http.StatusBadGateway, err.Error())
		return
	}
	shared.OK(w, r, out)
}
