package safety

import (
	"encoding/json"
	"net/http"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.2 内容安全策略中心的运维入口
//
// 词表外置之后，「线上到底在按哪版规则拦」必须能查、能换、能留痕：
//   GET  /api/v1/safety/moderation/lexicon          → 版本、条数、shadow 命中、最近误杀样本
//   POST /api/v1/safety/moderation/lexicon/reload   → 重载（不重启），写审计
//
// 只读状态不写审计（否则每刷新一次就污染哈希链），重载与失败写审计——
// 「谁在什么时候换了规则、换成哪一版」是可追责的关键动作。
// ---------------------------------------------------------------------------

func (s *Service) moderationLexicon(w http.ResponseWriter, r *http.Request) {
	if _, role, _ := shared.Identity(r); role != "admin" && !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "需要管理员权限")
		return
	}
	st := shared.ModerationState()

	// shadow 命中要做跨服务聚合才有意义：审核点分散在 session / provider /
	// safety 三个服务，只报本进程的计数会让运营误判「这个新词几乎不命中」。
	// 聚合中心是 risk 服务（见 risk/moderation.go），拿不到时降级为本地视图，
	// 并在响应里标明，避免把「拿不到」显示成「0 命中」。
	central, centralErr := fetchShadowAggregate(r)
	body := map[string]any{
		"lexicon": st,
		"paths":   shared.LexiconPath(),
		"shadow":  central,
		"note":    "shadow 只观察不拦截；lexicon.*_hits 是 safety 进程本地计数，shadow.total 是跨服务聚合",
	}
	if centralErr != "" {
		body["shadow_error"] = centralErr
	}
	// 失败状态用 200 返回但把 error 带上：管理端要能区分「规则正常运行」
	// 和「规则加载失败、正在用上一版兜底」，而不是一个笼统的 5xx。
	shared.OK(w, r, body)
}

// fetchShadowAggregate 取 risk 服务的跨服务 shadow 聚合（拿不到时返回错误字符串）。
func fetchShadowAggregate(r *http.Request) (map[string]any, string) {
	var out map[string]any
	if err := shared.Get(r.Context(), "risk", "/api/v1/risk/moderation/shadow", &out); err != nil {
		return map[string]any{"total": 0, "unavailable": true}, err.Error()
	}
	return out, ""
}

func (s *Service) moderationLexiconReload(w http.ResponseWriter, r *http.Request) {
	if _, role, _ := shared.Identity(r); role != "admin" && !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "需要管理员权限")
		return
	}
	actor, _, _ := shared.Identity(r)
	if actor == "" {
		actor = "system"
	}
	before := shared.CurrentLexicon()
	after, err := shared.ReloadLexicon()
	payload := map[string]any{
		"from": before.Version,
		"to":   after.Version,
		"path": shared.LexiconPath(),
	}
	if err != nil {
		payload["error"] = err.Error()
	}
	// 重载是配置变更，必须入链；失败也入链——「有人改了词表但没生效」同样要能查。
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": actor, "action": "admin.moderation.lexicon.reload",
		"target": after.Version, "payload": mustJSON(payload),
	}, nil)
	if err != nil {
		// 错误返回 200 + 明确状态：加载失败时线上仍在用旧规则，服务是「可用但未生效」，
		// 用 5xx 会让调用方以为审核挂了。
		shared.OK(w, r, map[string]any{
			"reloaded": false,
			"lexicon":  shared.ModerationState(),
			"error":    err.Error(),
			"hint":     "词表未生效，线上仍在使用 " + after.Version + "；请修正配置后重试",
		})
		return
	}
	shared.OK(w, r, map[string]any{"reloaded": true, "lexicon": shared.ModerationState()})
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}
