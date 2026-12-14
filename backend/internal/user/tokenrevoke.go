package user

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"time"

	"liveplatform/internal/shared"
)

// v3.10 token 版本号：让「改密 / 重置 / 退出所有设备 / 封禁」真正生效。
//
// v3.3 换了 argon2id、v3.4 锁住了撞库、v3.7 给了改密、v3.8 给了忘记密码重置——
// 但这四层修复都建立在「凭证被换掉之后，旧凭证立刻不能用」这个前提上，而 JWT
// 是无状态的：**改密之后旧 token 仍然能用满 24 小时**。真实攻击场景因此变成：
// 攻击者偷到 token → 用户发现异常 → 重置口令 → 攻击者照样在线 24 小时。
// 恢复通道做完了却没有吊销，等于只关了一半的门。
//
// 做法（代价最小、语义最直接）：给用户加一个单调递增的 token 版本号，
// 签发 token 时写进 claims.ver；网关在放行前比对「token 的 ver」与「用户当前 ver」，
// 落后即 401。版本号只在以下四个安全事件里 +1：
//   - 修改密码（v3.7）
//   - 忘记密码重置（v3.8）
//   - 退出所有设备（v3.10 新增端点）
//   - 管理员封禁（顺带把封禁从「下一个请求照样能用」变成即时生效）
//
// 三条边界是刻意为之：
//   - **只增不减**：把版本回退等于把已吊销的 token 重新激活，任何路径都不允许减。
//   - **老 token 不受影响**：没有 ver 字段的 token 解析为 0，与存量用户的初始版本 0
//     一致，升级这一版不会把全体用户踢下线。
//   - **不追求「零依赖的即时性」**：网关要拿到当前版本就必须问 user-svc，因此带一层
//     极短缓存（默认 5 秒）+ 变更推送（user-svc 主动把新版本推给网关）。推送到达即
//     即时生效；推送丢失时最坏延迟一个缓存 TTL——相对于「24 小时」已经是数量级差异。

// tokenTTL 是访问令牌的有效期。没有刷新令牌，靠版本号吊销而不是缩短 TTL。
const tokenTTL = 24 * time.Hour

// issueToken（统一签发入口）自 v3.14 起移到 loginsessions.go 并改为 Service
// 方法：签发即登记会话（sid），所有路径共用一个入口，漏一处就少登记一台设备。
// 版本号与 MFA 标记的语义不变：ver 必须跟着用户走，MFA 表示「已通过第二因子」。
//
// pushTokenVersion 把新版本推给网关，让吊销即时生效（推送失败只是延迟，不是失效）。
//
// 之所以需要推送：网关为了不在每个请求上都打一次 user-svc，缓存了 uid → ver；
// 只靠 TTL 过期的话，改密后旧 token 还能再用最多一个 TTL。推送把这条窗口压到 0。
func pushTokenVersion(ctx context.Context, uid string, ver int64) {
	if err := shared.Post(ctx, "gateway", "/internal/auth/token-version", map[string]any{
		"user_id": uid, "ver": ver,
	}, nil); err != nil {
		log.Printf("[user] token version push failed for %s (ver=%d): %v", uid, ver, err)
	}
}

// logoutAll 让本账号在**所有设备**上的旧 token 立即失效，同时给当前设备换一枚新 token。
//
// 这是「我的号可能在别处登着」时用户能自己做的唯一一件事：不用改口令，
// 也不用等 24 小时自然过期。
func (s *Service) logoutAll(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	u, ok, err := s.users.Mutate(uid, func(v *shared.User) error {
		v.TokenVer++
		return nil
	})
	if err != nil || !ok {
		log.Printf("[user] logout-all failed for %s: ok=%v err=%v", uid, ok, err)
		shared.Fail(w, r, http.StatusInternalServerError, "退出登录失败，请稍后重试")
		return
	}
	pushTokenVersion(r.Context(), u.ID, u.TokenVer)
	// v3.14：全部会话标记为已退出（新 token 随后签发，自成一行）。
	// 列表若不跟随，就会显示一堆实际已失效的旧会话，用户会以为「踢了没生效」。
	s.revokeAllSessions(r.Context(), uid, "logout_all")
	// v3.67：「退出所有设备」的语义就是怀疑其它设备——设备信任一并撤销，
	// 所有设备下次登录重新冷却（本机也重新登记首见，与冷却只看首见一致）。
	dtWiped := s.wipeDeviceTrust(uid)
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": uid, "action": "auth.token.revoke", "target": uid,
		"payload": fmt.Sprintf("all-devices wiped_devices=%d", dtWiped),
	}, nil)
	shared.OK(w, r, map[string]any{
		"revoked": true, "version": u.TokenVer, "token": s.issueToken(u, r),
	})
}

// tokenVersion 是网关用的内部端点：返回某个用户当前的 token 版本与账号状态。
//
// 只暴露版本号与状态，不返回任何身份信息——网关需要的最小信息就是「这枚 token
// 还算不算数」，多给一个字段就多一个泄露面。
func (s *Service) tokenVersion(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "仅内部服务可调用")
		return
	}
	u, ok := s.users.Get(r.PathValue("id"))
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "用户不存在")
		return
	}
	shared.OK(w, r, map[string]any{"user_id": u.ID, "ver": u.TokenVer, "status": u.Status})
}
