package risk

import (
	"fmt"
	"net/http"
	"sort"
	"sync"
	"time"

	"liveplatform/internal/shared"
)

type BlacklistEntry struct {
	ID        string `json:"id"`
	UserID    string `json:"user_id"`
	Reason    string `json:"reason"`
	CreatedAt string `json:"created_at"`
}

func (b BlacklistEntry) GetID() string { return b.ID }

type Service struct {
	events   shared.Storer[shared.RiskEvent]
	audits   shared.Storer[shared.AuditLog]
	rules    shared.Storer[shared.RiskRule]
	blocked  shared.Storer[BlacklistEntry]
	mu       sync.Mutex
	lastHash string
	shadow   *shadowAgg
	// shadowStore 是 v3.18 的 shadow 聚合快照（单行），让灰度统计跨重启连续。
	shadowStore shared.Storer[shadowSnapshot]
	// v3.49 内部人操作异常检测：审计流上的滑窗聚合。
	insider *insiderCounter
}

func New() *Service {
	s := &Service{
		events:  shared.NewTable[shared.RiskEvent]("risk_events"),
		audits:  shared.NewTable[shared.AuditLog]("audit_log"),
		rules:   shared.NewTable[shared.RiskRule]("risk_rules"),
		blocked: shared.NewTable[BlacklistEntry]("blacklist"),
		// v3.18：shadow 聚合落库（单行快照），启动时回填，避免重启把灰度窗口清零。
		shadowStore: shared.NewTable[shadowSnapshot]("moderation_shadow"),
		shadow:      newShadowAgg(),
		insider:     newInsiderCounter(),
	}
	s.seedRules()
	s.loadShadow()
	// v3.61：定时把链尾锚定到 notify 独立存储（防整链重写；间隔可配，<=0 关闭）。
	s.startAnchorLoop()
	return s
}

func (s *Service) seedRules() {
	if s.rules.Count() > 0 {
		return
	}
	defaults := []shared.RiskRule{
		{ID: "rule_kyc", Name: "实名与成年人准入", Scene: "session.create", Threshold: 0, Action: "deny", Enabled: true},
		{ID: "rule_blacklist", Name: "黑名单拦截", Scene: "session.create", Threshold: 0, Action: "deny", Enabled: true},
		{ID: "rule_frequency", Name: "10 分钟内发起次数", Scene: "session.create", Threshold: shared.DefaultFrequencyLimit, Action: "deny", Enabled: true},
		{ID: "rule_single_amount", Name: "单笔订单上限（分）", Scene: "order.create", Threshold: shared.MaxSingleSpendFen, Action: "deny", Enabled: true},
		{ID: "rule_daily_amount", Name: "单日累计消费上限（分）", Scene: "order.create", Threshold: 200000, Action: "deny", Enabled: true},
		{ID: "rule_safety", Name: "内容违规联动升级", Scene: "safety.violation", Threshold: 1, Action: "ban", Enabled: true},
	}
	for _, r := range defaults {
		s.rules.Put(r)
	}
}

func (s *Service) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /internal/audit", s.appendAudit)
	mux.HandleFunc("GET /api/v1/risk/audit-log", s.listAudit)
	// v3.51 账号安全活动时间线：审计链的本人视图（白名单动作 + 主体过滤 + 字段级脱敏）。
	mux.HandleFunc("GET /api/v1/risk/audit/mine", s.listMySecurityEvents)
	mux.HandleFunc("GET /api/v1/risk/audit-verify", s.verifyAudit)
	mux.HandleFunc("POST /api/v1/risk/evaluate", s.evaluate)
	mux.HandleFunc("GET /api/v1/risk/rules", s.listRules)
	mux.HandleFunc("GET /api/v1/risk/events", s.listEvents)
	mux.HandleFunc("GET /api/v1/risk/blacklist", s.listBlacklist)
	mux.HandleFunc("POST /api/v1/risk/blacklist", s.addBlacklist)
	mux.HandleFunc("POST /internal/risk/violation", s.violation)
	// v3.2 shadow 命中聚合：各业务服务上报，管理端读取跨服务视图。
	mux.HandleFunc("POST /internal/moderation/shadow-hit", s.appendShadowHit)
	mux.HandleFunc("GET /api/v1/risk/moderation/shadow", s.moderationShadow)
	// v3.49：内部人操作聚合视图（当前滑窗内谁在密集执行什么）。
	mux.HandleFunc("GET /api/v1/risk/insider", s.listInsider)
	// v3.61 审计链锚定：手动锚定（管理员）与跨服务对账（管理员）。
	mux.HandleFunc("POST /api/v1/risk/audit-anchor", s.anchorHandler)
	mux.HandleFunc("GET /api/v1/risk/audit-anchor/verify", s.anchorVerify)
}

// appendAudit 写入 append-only 哈希链，任何管理动作都必须经此留痕。
func (s *Service) appendAudit(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Actor   string `json:"actor"`
		Action  string `json:"action"`
		Target  string `json:"target"`
		Payload string `json:"payload"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	shared.Created(w, r, s.writeAudit(in.Actor, in.Action, in.Target, in.Payload))
	// v3.49：审计入链后检查内部人异常（在 handler 层做，writeAudit 持锁不可重入）。
	s.checkInsider(r, in.Actor, in.Action, in.Target)
}

func (s *Service) writeAudit(actor, action, target, payload string) shared.AuditLog {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.lastHash
	seq := int64(s.audits.Count()) + 1
	if prev == "" && seq > 1 {
		// 服务重启后从持久化数据恢复链头。
		var head shared.AuditLog
		for _, l := range s.audits.List() {
			if l.Seq >= head.Seq {
				head = l
			}
		}
		prev = head.Hash
	}
	created := shared.Now()
	raw := fmt.Sprintf("%s|%s|%s|%s|%s", actor, action, target, payload, created)
	entry := shared.AuditLog{
		ID: shared.NewID("aud"), Seq: seq, Actor: actor, Action: action, Target: target,
		Payload: payload, PrevHash: prev, Hash: shared.HashChain(prev, raw), CreatedAt: created,
	}
	s.audits.Put(entry)
	s.lastHash = entry.Hash
	return entry
}

// requireAdminView 是 risk 包全部管理端读写口的统一闸门：管理员 token，或
// 带内部令牌的服务间调用（admin-svc 聚合看板走后者）。
//
// v3.70 的缺口：审计日志、风险事件、黑名单三个读口此前没有任何身份判断，
// 而网关对 /api/v1/risk/* 的读请求不设角色规则——任意登录用户都能拉到全量
// 审计链。同包的内部人视图与 shadow 聚合早就做了校验，这里补齐并收成一个函数。
// v3.71 起判断本身收口到 shared.RequireAdmin，这里只保留包内的历史名字。
func requireAdminView(w http.ResponseWriter, r *http.Request) bool {
	return shared.RequireAdmin(w, r)
}

func (s *Service) listAudit(w http.ResponseWriter, r *http.Request) {
	if !requireAdminView(w, r) {
		return
	}
	items := s.audits.List()
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}

// verifyAudit 重算整条哈希链，用于证明审计日志未被篡改或删除。
// 链的完整性结论只对管理端有意义，对普通用户暴露则等于告知「审计是否被改过」。
func (s *Service) verifyAudit(w http.ResponseWriter, r *http.Request) {
	if !shared.RequireAdmin(w, r) {
		return
	}
	logs := s.audits.List()
	sort.Slice(logs, func(i, j int) bool { return logs[i].Seq < logs[j].Seq })
	checked := 0
	for i, l := range logs {
		expectPrev := ""
		if i > 0 {
			expectPrev = logs[i-1].Hash
		}
		raw := fmt.Sprintf("%s|%s|%s|%s|%s", l.Actor, l.Action, l.Target, l.Payload, l.CreatedAt)
		if l.Seq != int64(i+1) || l.PrevHash != expectPrev || l.Hash != shared.HashChain(expectPrev, raw) {
			shared.OK(w, r, map[string]any{
				"valid": false, "checked": checked, "broken_at": l.ID, "broken_seq": l.Seq,
				"message": "审计链校验失败：存在断点或被篡改记录",
			})
			return
		}
		checked++
	}
	head := ""
	if len(logs) > 0 {
		head = logs[len(logs)-1].Hash
	}
	shared.OK(w, r, map[string]any{
		"valid": true, "checked": checked, "head_hash": head, "message": "审计链完整",
	})
}

func (s *Service) listRules(w http.ResponseWriter, r *http.Request) {
	if !requireAdminView(w, r) {
		return
	}
	items := s.rules.List()
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}

func (s *Service) listEvents(w http.ResponseWriter, r *http.Request) {
	if !requireAdminView(w, r) {
		return
	}
	items := s.events.List()
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}

func (s *Service) listBlacklist(w http.ResponseWriter, r *http.Request) {
	if !requireAdminView(w, r) {
		return
	}
	items := s.blocked.List()
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}

func (s *Service) addBlacklist(w http.ResponseWriter, r *http.Request) {
	if !requireAdminView(w, r) {
		return
	}
	var in struct {
		UserID string `json:"user_id"`
		Reason string `json:"reason"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	e := BlacklistEntry{ID: shared.NewID("blk"), UserID: in.UserID, Reason: in.Reason, CreatedAt: shared.Now()}
	s.blocked.Put(e)
	// 审计要回答「谁拉黑的」：有登录身份记本人，服务间调用记调用方服务，
	// 不再一律写死 "system"（那样审计链里查不到操作者）。
	actor, _, _ := shared.Identity(r)
	if actor == "" {
		actor = "admin-svc"
	}
	s.writeAudit(actor, "risk.blacklist.add", in.UserID, in.Reason)
	shared.Created(w, r, e)
}

// violation 由 safety-svc 在确认违规后调用，联动账号风险升级。
func (s *Service) violation(w http.ResponseWriter, r *http.Request) {
	var in struct {
		UserID    string `json:"user_id"`
		CaseID    string `json:"case_id"`
		Category  string `json:"category"`
		SessionID string `json:"session_id"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	e := shared.RiskEvent{
		ID: shared.NewID("rev"), UserID: in.UserID, Scene: "safety.violation", Score: 95,
		Decision: "deny", Reason: fmt.Sprintf("内容违规 %s / case=%s", in.Category, in.CaseID), CreatedAt: shared.Now(),
	}
	s.events.Put(e)
	shared.OK(w, r, map[string]any{"event": e, "action": "risk_upgraded"})
}

// evaluate 是建会话/下单前的前置风控闸门。
//
// v3.71：只接受服务间调用（session-svc 在建会话 / 下单时带内部令牌调用）。
// 此前任何登录用户都能对任意 user_id 触发评估并写入风控事件——既能替别人
// 占满 10 分钟频次额度（相当于把他人锁在下单外），也能把伪造的风险事件
// 写进别人的档案。
func (s *Service) evaluate(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "风控评估仅限服务间调用")
		return
	}
	var in struct {
		UserID    string `json:"user_id"`
		Scene     string `json:"scene"`
		AmountFen int    `json:"amount_fen"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if in.Scene == "" {
		in.Scene = "session.create"
	}
	reasons := []string{}
	score := 0
	decision := "allow"

	deny := func(reason string, points int) {
		reasons = append(reasons, reason)
		score += points
		decision = "deny"
	}

	// v3.70：阈值取自规则表而不是写死——此前 s.rules 只用于展示，管理端改了
	// 阈值或停用规则都不会影响判定；「单日累计消费上限」更是只在表里存在。
	freqLimit, _ := s.ruleThreshold("rule_frequency", defFrequencyLimit)
	singleLimit, singleOn := s.ruleThreshold("rule_single_amount", defSingleAmountFen)
	dailyLimit, dailyOn := s.ruleThreshold("rule_daily_amount", defDailyAmountFen)

	for _, b := range s.blocked.List() {
		if b.UserID == in.UserID {
			deny("账号处于黑名单："+b.Reason, 100)
		}
	}

	var u map[string]any
	if err := shared.Get(r.Context(), "user", "/api/v1/users/"+in.UserID, &u); err != nil {
		deny("无法核验账号实名状态", 60)
	} else {
		if u["status"] != "active" {
			deny("账号状态异常或已封禁", 100)
		}
		if u["adult"] != true {
			deny("未完成实名认证或非成年人", 100)
		}
		if u["kyc_status"] != "verified" {
			deny("实名认证未通过", 100)
		}
	}

	cutoff := time.Now().Add(-defFrequencyWindow)
	recent := 0
	for _, e := range s.events.List() {
		if e.UserID == in.UserID && e.Scene == in.Scene {
			if t, err := time.Parse(time.RFC3339, e.CreatedAt); err == nil && t.After(cutoff) {
				recent++
			}
		}
	}
	if recent >= freqLimit {
		deny("短时间内发起次数过多", 50)
	}
	if singleOn && in.AmountFen > singleLimit {
		deny("单笔金额超过消费保护上限", 40)
	}
	if dailyOn && in.AmountFen > 0 {
		// 单日累计 = 过去 24 小时内放行的金额 + 本次。按放行金额计（而非实际
		// 支付）是偏保守的上界：预检通过但最终未支付的金额也会占用额度。
		if spent := s.amountAllowedSince(in.UserID, time.Now().Add(-24*time.Hour)); spent+in.AmountFen > dailyLimit {
			deny("单日累计消费超过消费保护上限", 40)
		}
	}

	e := shared.RiskEvent{
		ID: shared.NewID("rev"), UserID: in.UserID, Scene: in.Scene, Score: score,
		Decision: decision, Reason: joinReasons(reasons), CreatedAt: shared.Now(),
		AmountFen: in.AmountFen,
	}
	s.events.Put(e)
	if decision == "deny" {
		shared.Fail(w, r, http.StatusForbidden, joinReasons(reasons))
		return
	}
	shared.OK(w, r, map[string]any{"decision": decision, "score": score, "reasons": reasons, "event_id": e.ID})
}

// 判定内置默认值；规则表里对应规则被停用或缺失时回退到这里。
// 单笔上限与频次上限取 shared 的唯一来源：下单 / 付费邀请入口用的是同一组数字，
// 两边不一致就会出现「入口放行、风控拒绝」的矛盾闸门。
const (
	defFrequencyLimit  = shared.DefaultFrequencyLimit
	defSingleAmountFen = shared.MaxSingleSpendFen
	defDailyAmountFen  = 200000 // 单日累计上限（分）
	defFrequencyWindow = 10 * time.Minute
)

// ruleThreshold 读取规则表里某条规则的阈值；规则不存在或已停用时返回内置
// 默认值，规则停用时第二个返回值为 false（对应判定不执行）。
func (s *Service) ruleThreshold(id string, def int) (int, bool) {
	for _, r := range s.rules.List() {
		if r.ID == id {
			if !r.Enabled {
				return def, false
			}
			if r.Threshold > 0 {
				return r.Threshold, true
			}
			return def, true
		}
	}
	return def, true
}

// amountAllowedSince 汇总某用户自 since 起被放行的金额（分）。
func (s *Service) amountAllowedSince(userID string, since time.Time) int {
	total := 0
	for _, e := range s.events.List() {
		if e.UserID != userID || e.Decision != "allow" || e.AmountFen <= 0 {
			continue
		}
		if t, err := time.Parse(time.RFC3339, e.CreatedAt); err == nil && t.After(since) {
			total += e.AmountFen
		}
	}
	return total
}

func joinReasons(rs []string) string {
	if len(rs) == 0 {
		return "规则校验通过"
	}
	out := ""
	for i, v := range rs {
		if i > 0 {
			out += "; "
		}
		out += v
	}
	return out
}
