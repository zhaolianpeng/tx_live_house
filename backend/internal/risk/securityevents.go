package risk

import (
	"net/http"
	"sort"
	"strconv"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.51 账号安全活动时间线（数据主体透明权）。
//
// 前五十个版本把「平台管住自己」做成了闭环：一切安全动作全量入审计链、
// 哈希防篡改、内部人异常有人盯。但数据主体本人的知情通道始终是散的——
// 改密、MFA 启停、注销申请、设备吊销这些「发生在我的账号上的事」，
// 本人只能从零散的站内信里拼凑，甚至完全看不到（比如管理员停用了他的
// 两步验证，站内信之外审计链里躺着完整记录，他却无权自查）。
//
// 个保法第 44 条的知情权不止「告知处理规则」，还包括「本人可查阅与其
// 相关的处理情况」。本端点把审计流按主体过滤后暴露给本人：
//
//  1. **白名单动作**——只有下表中的安全相关动作可见，业务事件（下单、
//     评价、申诉）不在其列：这是「安全活动」时间线，不是个人日志导出
//     （数据可携带走 v2.7 的导出通道）；
//  2. **主体过滤**——actor 或 target 必须是本人：看得见「我做的」与
//     「做在我身上的」（后者包括 admin.mfa.disable / auth.mfa.admin_disable
//     这类管理员动作——本人应该知道谁动过自己的第二因子）；
//  3. **脱敏暴露**——payload 本身就是审计链原文的一部分，已按既有约定
//     入链（手机号掩码、网段而非完整 IP），这里只做字段级收窄：
//     不返回 prev_hash / hash / seq——哈希是完整性凭证，校验它是管理端
//     的职责；给用户看哈希会制造「你可以自己验链」的错误预期；
//  4. **只读**——不提供任何删除 / 隐藏入口：审计防抵赖，
//     「看到了不喜欢就删掉」等于摧毁它的全部价值。
//
// 诚实边界：auth.login.locked 的 target 是守卫记录 ID 而非用户 ID，
// 无法可靠关联到本人，不入白名单（锁定本身有 429 响应与站内信告知）；
// 未入审计链的动作（如登录成功本身）天然缺席——时间线是「审计链的
// 本人视图」，不是全量操作日志。
// ---------------------------------------------------------------------------

// securityEventActions 是「与本人账号安全相关」的审计动作白名单。
// key = action，value 决定匹配口径：true = actor 或 target 是本人即可，
// false = 仅 target 是本人（管理员动作：做在我身上的，不是我做出去的）。
var securityEventActions = map[string]bool{
	// 登录与网段。
	"auth.login.new_net":     true,
	"auth.login.unlock_self": true, // v3.52 三因子自助提前解锁（本人动作）
	// 口令生命周期。
	"auth.password.change": true,
	"auth.password.reset":  true,
	// 两步验证（本人操作）。
	"auth.mfa.enable":         true,
	"auth.mfa.disable":        true,
	"auth.mfa.recovery_used":  true,
	"auth.mfa.recovery_reset": true,
	"auth.mfa.step_up":        true,
	// 两步验证（管理员动作，target 口径）。
	"auth.mfa.admin_disable": false,
	"admin.mfa.disable":      false,
	// v3.59 通行密钥：绑定与移除发生在本人账号上，登录是本人动作。
	"auth.webauthn.register": true,
	"auth.webauthn.login":    true,
	"auth.webauthn.delete":   true,
	// v3.60 应急冻结与解冻：都是发生在本人账号上的关键安全事件。
	"auth.emergency.freeze":   true,
	"auth.emergency.unfreeze": true,
	// 会话与凭证。
	"auth.session.revoke": true,
	"auth.token.revoke":   true,
	// 账号生命周期（v3.50）。
	"account.close":        true,
	"account.close_cancel": true,
	"account.purged":       true,
	// 个人数据与身份。
	"account.export.issue":     true,
	"account.export.download":  true,
	"kyc.submit":               true,
	"user.role.grant_provider": false,
}

// securityEventMaxLimit 是单次返回条数上限：时间线是「看得见」不是
// 「导得动」，全量走 v2.7 的导出通道（那里有频次限制与审计）。
const securityEventMaxLimit = 200

func (s *Service) listMySecurityEvents(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > securityEventMaxLimit {
		limit = securityEventMaxLimit
	}

	mine := make([]shared.AuditLog, 0, limit)
	for _, l := range s.audits.List() {
		actorOnly, known := securityEventActions[l.Action]
		if !known {
			continue
		}
		if l.Target == uid || (actorOnly && l.Actor == uid) {
			mine = append(mine, l)
		}
	}
	// Seq 严格递增：倒序即最新在前。List 按 ID 排序（时间戳前缀），这里
	// 以链序号为准，避免对 ID 格式的隐式依赖。
	sort.Slice(mine, func(i, j int) bool { return mine[i].Seq > mine[j].Seq })
	if len(mine) > limit {
		mine = mine[:limit]
	}

	items := make([]map[string]any, 0, len(mine))
	for _, l := range mine {
		items = append(items, map[string]any{
			"id": l.ID, "action": l.Action, "payload": l.Payload, "created_at": l.CreatedAt,
		})
	}
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}
