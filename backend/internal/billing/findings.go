package billing

import (
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// 差异处置台账（v3.28）
//
// v3.25~v3.27 把「发现问题」做完了：账本不变量、渠道核销、覆盖闭环。
// 但「发现之后」没有留痕：差异靠口头核账，解决与否全凭记忆，
// 复发也无从知晓——上个月修过的死信这个月又出现，没人知道它复发过。
//
// 本文件把「发现 → 处置 → 复发」做成一条可追溯的链：
//   · POST /internal/reconcile —— 重算对账报告并把差异**同步**进台账
//     （幂等：同一条差异重复出现只累加 seen_count，不产生第二条）；
//   · GET  /internal/findings  —— 台账列表（open / resolved，含复发计数）；
//   · POST /internal/findings/{id}/resolve —— 人工处置，**必须写明依据**。
//
// 立场不变：台账只记录「人对差异做了什么决定」，不修账。
// 自动处置等于把核账责任交给代码——代码可以记录差异，但不能替人签字。
// ---------------------------------------------------------------------------

// errFindingResolved 表示该差异已被处置过：重复关闭必须被拒绝，
// 变更结论的正确做法是「复发后重开」，而不是覆盖历史。
var errFindingResolved = errors.New("finding already resolved")

// reconcileFindingFindingID 由 (kind|code|ref) 确定性生成：
// 同一条差异永远命中同一条台账——这是「复发可被看见」的结构基础。
func reconcileFindingID(kind, code, ref string) string {
	return "fd_" + shared.ShortHash(kind+"|"+code+"|"+ref)
}

type syncStats struct {
	Created  int `json:"created"`
	Updated  int `json:"updated"`
	Reopened int `json:"reopened"`
	Resolved int `json:"resolved"` // 台账里有、本次报告里没有 → 自动标记 resolved_stale
}

// reconcileSync 重算对账报告并同步台账。
//
// 为什么是 POST /internal/reconcile 而不是 GET 加参数：
// GET 在本文件里是纯读（文档写明的立场），任何写动作都必须是显式的 POST。
// cron / 管理端「同步到台账」按钮都走这里。
func (s *Service) reconcileSync(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "对账同步只对内网服务开放")
		return
	}
	report := s.reconcileReport(r)
	stats := s.syncFindings(report)
	// 告警只在新发现 / 复发 / 有账本差异时发：每次同步都叫人是噪声，
	// 噪声会把告警通道淹掉——「有更新」本身不是紧急事件，台账里看得见。
	issueCount, _ := report["issue_count"].(int)
	advisoryCount, _ := report["advisory_count"].(int)
	if issueCount > 0 || stats.Created > 0 || stats.Reopened > 0 {
		sev := "warn"
		if issueCount > 0 {
			sev = "critical"
		}
		shared.FireAlert(r.Context(), sev, "billing", "reconcile",
			"资金对账"+map[bool]string{true: "发现差异", false: "有新差异落账"}[issueCount > 0]+
				"：issues "+itoa(issueCount)+"、advisories "+itoa(advisoryCount),
			"sync created="+itoa(stats.Created)+" updated="+itoa(stats.Updated)+
				" reopened="+itoa(stats.Reopened)+" resolved_stale="+itoa(stats.Resolved)+
				"；差异明细见处置台账（GET /api/v1/admin/reconcile/findings）",
			"reconcile")
	}
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": "billing-svc", "action": "reconcile.findings.sync", "target": "reconcile",
		"payload": "created=" + itoa(stats.Created) + " updated=" + itoa(stats.Updated) +
			" reopened=" + itoa(stats.Reopened) + " resolved_stale=" + itoa(stats.Resolved),
	}, nil)
	out := map[string]any{}
	for k, v := range report {
		out[k] = v
	}
	out["sync"] = stats
	shared.OK(w, r, out)
}

// syncFindings 把报告里的 issues 与 advisories 逐条落到台账。
//
// 同步规则：
//
//	· 不存在 → 新建（open）；
//	· 已存在且 open → seen_count++ / last_seen / detail 刷新；
//	· 已存在且 resolved → **重开**（reopen_count++，清空处置留痕但保留在历史字段外——
//	  上一次的处置结论挪进新的 Detail 前缀，避免「上次怎么修的」丢失）；
//	· 台账里 open 但本次报告没有 → resolved_stale（自动收口）：
//	  差异不再出现，通常意味着问题已被修复或数据被人工处理过。
func (s *Service) syncFindings(report map[string]any) syncStats {
	now := shared.Now()
	var stats syncStats

	seen := map[string]bool{}
	syncOne := func(kind string, items any) {
		list, _ := items.([]reconcileIssue)
		for _, it := range list {
			id := reconcileFindingID(kind, it.Code, it.Ref)
			seen[id] = true
			got, created := s.findings.Create(shared.ReconcileFinding{
				ID: id, Kind: kind, Code: it.Code, Ref: it.Ref,
				Detail: it.Detail, State: "open",
				SeenCount: 1, FirstSeen: now, LastSeen: now,
			})
			if created {
				stats.Created++
				continue
			}
			_, _, _ = s.findings.Mutate(id, func(v *shared.ReconcileFinding) error {
				v.SeenCount++
				v.LastSeen = now
				if got.Detail != it.Detail {
					v.Detail = it.Detail
				}
				if v.State == "resolved" {
					// 复发：上一次的处置结论不能丢，挪进描述让下一个核账的人看到。
					v.ReopenCount++
					v.State = "open"
					v.ResolvedBy, v.ResolvedAt = "", ""
					if v.ResolveNote != "" {
						v.Detail = "【第 " + itoa(v.ReopenCount) + " 次复发；上次处置：" +
							v.ResolveNote + "】" + it.Detail
					}
					v.ResolveNote = ""
					stats.Reopened++
				} else {
					stats.Updated++
				}
				return nil
			})
		}
	}
	if raw, ok := report["issues"].([]reconcileIssue); ok {
		syncOne("issue", raw)
	}
	if raw, ok := report["advisories"].([]reconcileIssue); ok {
		syncOne("advisory", raw)
	}

	// 台账里还开着、但本次对账没再报的：自动收口为 resolved_stale。
	// 差异消失最常见的原因是问题已被修复——但**消失不等于有人签字**，
	// 所以状态写 resolved_stale（区别于人工 resolved），审计上可区分。
	for _, f := range s.findings.List() {
		if !seen[f.ID] && f.State == "open" {
			_, _, _ = s.findings.Mutate(f.ID, func(v *shared.ReconcileFinding) error {
				v.State = "resolved_stale"
				v.ResolvedAt = now
				v.ResolveNote = "自动收口：后续对账未再报告该差异（消失 ≠ 有人签字，仅供追溯）"
				return nil
			})
			stats.Resolved++
		}
	}
	return stats
}

// reconcileFindingsList 返回处置台账。
// 默认只回 open（值班视角）；?state=all 看全量（含 resolved 与复发历史）。
func (s *Service) reconcileFindingsList(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "处置台账只对内网服务开放")
		return
	}
	state := strings.TrimSpace(r.URL.Query().Get("state"))
	items := s.findings.List()
	// open 优先、按最近发现排序：值班第一眼看到的是「现在还开着什么」。
	sort.SliceStable(items, func(i, j int) bool {
		if (items[i].State == "open") != (items[j].State == "open") {
			return items[i].State == "open"
		}
		return items[i].LastSeen > items[j].LastSeen
	})
	out := make([]shared.ReconcileFinding, 0, len(items))
	open := 0
	for _, f := range items {
		if f.State == "open" {
			open++
		}
		if state == "all" || f.State == "open" {
			out = append(out, f)
		}
	}
	shared.OK(w, r, map[string]any{"items": out, "total": len(out), "open": open})
}

// resolveFinding 人工处置：必须写明依据，写审计链。
// 台账不修账——处置记录的是「人看过、判断过、依据是什么」，
// 真正的账务动作（补单 / 冲正 / 重放任务）仍要走各自的业务入口。
func (s *Service) resolveFinding(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "处置台账只对内网服务开放")
		return
	}
	id := r.PathValue("id")
	var in struct {
		Note string `json:"note"`
		By   string `json:"by"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	note := strings.TrimSpace(in.Note)
	by := strings.TrimSpace(in.By)
	if note == "" {
		shared.Fail(w, r, http.StatusBadRequest,
			"处置必须写明依据（核账结论 / 冲正单号 / 重放记录）——空结论等于没处置")
		return
	}
	if by == "" {
		shared.Fail(w, r, http.StatusBadRequest, "处置必须署名（resolved_by）——签字才能追责")
		return
	}
	got, ok, err := s.findings.Mutate(id, func(v *shared.ReconcileFinding) error {
		if v.State != "open" {
			return errFindingResolved
		}
		v.State = "resolved"
		v.ResolvedBy = by
		v.ResolvedAt = shared.Now()
		v.ResolveNote = note
		return nil
	})
	if err != nil {
		if errors.Is(err, errFindingResolved) {
			shared.Fail(w, r, http.StatusConflict, "该差异已被处置（state="+got.State+"），如需变更请等复发后重开，而不是覆盖历史")
			return
		}
		shared.Fail(w, r, http.StatusInternalServerError, "台账写入失败："+err.Error())
		return
	}
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "台账条目不存在")
		return
	}
	uid, role, _ := shared.Identity(r)
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": uid, "action": "reconcile.finding.resolve", "target": id,
		"payload": "code=" + got.Code + " ref=" + got.Ref + " by=" + by +
			" role=" + role + " note=" + note,
	}, nil)
	shared.OK(w, r, map[string]any{"finding": got})
}

// findingAge 供冒烟与脚本判断台账新鲜度（不参与业务判定）。
func findingAge(f shared.ReconcileFinding) time.Duration {
	t, err := time.Parse(time.RFC3339, f.FirstSeen)
	if err != nil {
		return 0
	}
	return time.Since(t)
}
