package user

import (
	"net/http"

	"liveplatform/internal/shared"
)

// internalContact 是 v3.30 用户触达的联系方式解析端点。
// 只对内网开放：notify 需要手机号才能发短信，但不能让浏览器读到任何人的手机号。
// 只回必要字段，且不做任何日志记录，避免把手机号写进访问日志。
func (s *Service) internalContact(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "联系方式仅对内网服务开放")
		return
	}
	u, ok := s.users.Get(r.PathValue("id"))
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "用户不存在")
		return
	}
	shared.OK(w, r, map[string]any{"phone": u.Phone, "email": ""})
}
