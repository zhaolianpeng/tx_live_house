package admin

import (
	"net/http"

	"liveplatform/internal/shared"
)

// 差异处置台账（v3.28）的管理端入口。
//
// 三个动作：看台账（默认只回 open 的值班视角，?state=all 看全量含复发历史）、
// 同步对账报告到台账、人工处置（署名 + 依据，写审计链在 billing 侧完成）。
// 口径与判定全部在 billing-svc：台账条目由对账报告生成，BFF 只转发。
// 角色约束由网关统一强制（/api/v1/admin → role=admin）。

func (s *Service) reconcileFindings(w http.ResponseWriter, r *http.Request) {
	path := "/internal/findings"
	if st := r.URL.Query().Get("state"); st != "" {
		path += "?state=" + st
	}
	var out map[string]any
	if err := shared.Get(r.Context(), "billing", path, &out); err != nil {
		failUpstream(w, r, err)
		return
	}
	shared.OK(w, r, out)
}

// reconcileSync 重算对账报告并把差异同步进台账。
// 管理端「同步到台账」按钮与 scripts/reconcile.py --sync 都走这里；
// 与 GET /api/v1/admin/reconcile 分开成两个动词，保持「查看永远是纯读」。
func (s *Service) reconcileSync(w http.ResponseWriter, r *http.Request) {
	var out map[string]any
	if err := shared.Post(r.Context(), "billing", "/internal/reconcile", map[string]any{}, &out); err != nil {
		failUpstream(w, r, err)
		return
	}
	shared.OK(w, r, out)
}

// resolveFinding 人工处置：空依据 / 空署名在 billing 侧一律 400——
// 「核过账了」不是处置结论，结论要能回答「依据什么」。
func (s *Service) resolveFinding(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		shared.Fail(w, r, http.StatusBadRequest, "缺少台账条目号")
		return
	}
	var in map[string]any
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	var out map[string]any
	if err := shared.Post(r.Context(), "billing", "/internal/findings/"+id+"/resolve", in, &out); err != nil {
		failUpstream(w, r, err)
		return
	}
	shared.OK(w, r, out)
}

// alertsList 告警台账（v3.29）：资金域告警的事件流与 webhook 外推结果。
// 「告警没送出去」（failed）和「没配置出口」（disabled）在这里看得见，
// 否则值班永远不知道自己错过了什么。
func (s *Service) alertsList(w http.ResponseWriter, r *http.Request) {
	path := "/internal/alerts"
	if src := r.URL.Query().Get("source"); src != "" {
		path += "?source=" + src
	}
	var out map[string]any
	if err := shared.Get(r.Context(), "notify", path, &out); err != nil {
		failUpstream(w, r, err)
		return
	}
	shared.OK(w, r, out)
}
