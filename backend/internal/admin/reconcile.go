package admin

import (
	"net/http"

	"liveplatform/internal/shared"
)

// reconcile 是资金对账自检的管理端入口（v3.25）。
//
// 与 v3.22 履约看板、v3.23 金币口径同一立场：只读聚合、不改状态、不写审计。
// 口径与差异判定全部在 billing-svc 内实现——对账必须与记账同源，
// 在 BFF 里另算一遍只会得到「两套规则、两个结论」。
func (s *Service) reconcile(w http.ResponseWriter, r *http.Request) {
	var out map[string]any
	if err := shared.Get(r.Context(), "billing", "/internal/reconcile", &out); err != nil {
		shared.Fail(w, r, http.StatusBadGateway, err.Error())
		return
	}
	shared.OK(w, r, out)
}
