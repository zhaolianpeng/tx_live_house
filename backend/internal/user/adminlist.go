package user

import (
	"net/http"
	"sort"

	"liveplatform/internal/shared"
)

// internalAdmins 返回可以接收运营告警的管理员账号列表（v3.20）。
//
// 为什么放在 user-svc：账号与角色是它的权威数据。session 的「服务者频繁取消」、
// billing 的结算异常等都要按角色广播，若让每个服务各自维护一份管理员名单，
// 迟早会漂移出「新加的管理员收不到告警」这种没人发现的问题。
//
// 只回 id，不回手机号与姓名：调用方只需要知道「往谁的信箱里投」，
// 多回一个字段就多一条把管理员身份泄露给内部服务的路径。
// 被封禁的管理员不回（他自己都进不了管理端，发给他等于丢进黑洞）。
func (s *Service) internalAdmins(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "仅内部服务可调用")
		return
	}
	items := make([]map[string]string, 0, 4)
	for _, u := range s.users.List() {
		if u.Role != "admin" || u.Status == "banned" {
			continue
		}
		items = append(items, map[string]string{"id": u.ID})
	}
	// 排序只为让响应稳定（便于测试与日志对照），业务上不关心顺序。
	sort.Slice(items, func(i, j int) bool { return items[i]["id"] < items[j]["id"] })
	shared.OK(w, r, map[string]any{"items": items})
}
