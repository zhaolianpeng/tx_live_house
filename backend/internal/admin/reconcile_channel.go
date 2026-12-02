package admin

import (
	"errors"
	"net/http"

	"liveplatform/internal/shared"
)

// reconcileChannel 是渠道对账（T+1 核销）的管理端入口（v3.26）。
//
// 三个动作：看历史批次、看某一批的差异明细、导入一份新对账单。
// 与 v3.25 一样，全部口径放在 billing-svc：BFF 只做转发与入参整形，
// 不在管理端重算一遍「谁对谁错」，否则又是两套规则。
//
// 注意：导入动作会**写入一份对账结论**（不写订单、不写流水），
// 属于「记录结论」而不是「修改账目」，所以放在 admin 只读屏旁边是安全的。
// 角色约束由网关统一强制（/api/v1/admin → role=admin），这里不重复判断。

// reconcileChannelList 转发最近的渠道对账批次摘要。
func (s *Service) reconcileChannelList(w http.ResponseWriter, r *http.Request) {
	var out map[string]any
	if err := shared.Get(r.Context(), "billing", "/internal/reconcile/channel", &out); err != nil {
		failUpstream(w, r, err)
		return
	}
	shared.OK(w, r, out)
}

// reconcileChannelDetail 转发单个批次的完整差异。
func (s *Service) reconcileChannelDetail(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		shared.Fail(w, r, http.StatusBadRequest, "缺少批次号")
		return
	}
	var out map[string]any
	if err := shared.Get(r.Context(), "billing", "/internal/reconcile/channel/"+id, &out); err != nil {
		failUpstream(w, r, err)
		return
	}
	shared.OK(w, r, out)
}

// reconcileChannelImport 导入一份渠道对账单并返回核销结论。
//
// 入参：{channel, date, entries:[{trade_no, amount_fen, status, paid_at}]}
// 空文件、缺 trade_no、文件内重复 trade_no、负金额一律 400——
// 对账文件本身不干净时得出的结论没有意义，宁可拒绝也不要给一个「看起来正常」的绿灯。
func (s *Service) reconcileChannelImport(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Channel string           `json:"channel"`
		Date    string           `json:"date"`
		Entries []map[string]any `json:"entries"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if len(in.Entries) == 0 {
		shared.Fail(w, r, http.StatusBadRequest, "对账单为空，不能作为一次对账")
		return
	}
	// 原样透传（billing 侧会做字段级校验与类型转换），BFF 不做二次解释。
	var out map[string]any
	body := map[string]any{"channel": in.Channel, "date": in.Date, "entries": in.Entries}
	if err := shared.Post(r.Context(), "billing", "/internal/reconcile/channel", body, &out); err != nil {
		failUpstream(w, r, err)
		return
	}
	// 状态码要如实反映「新建」还是「命中既有批次」：调用方（脚本 / cron）靠 201 与 200
	// 区分「这次真的对了一笔账」和「同一份文件又导了一遍」，BFF 若一律回 201，
	// 这个信息就丢了 —— 幂等就变成了「看起来幂等」。
	if created, _ := out["created"].(bool); created {
		shared.Created(w, r, out)
		return
	}
	shared.OK(w, r, out)
}

// failUpstream 把上游的状态码与消息如实透传。
//
// 对账导入的 400 是「你的对账单有问题」，不是「后端挂了」：
// 统一包成 502 会让调用方以为是网关故障而重试，重试的还是同一份脏文件。
func failUpstream(w http.ResponseWriter, r *http.Request, err error) {
	var se *shared.ServiceError
	if errors.As(err, &se) && se.Status >= 400 && se.Status < 500 {
		msg := se.Message
		if msg == "" {
			msg = "上游拒绝了该请求"
		}
		shared.Fail(w, r, se.Status, msg)
		return
	}
	shared.Fail(w, r, http.StatusBadGateway, err.Error())
}
