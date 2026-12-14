package safety

import (
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"liveplatform/internal/shared"
)

// 设计原则与参考文档相反：默认全量抽检，命中即强制断流并留证，
// 不允许出现「有检测功能但不完全封禁」的放任策略。
var ViolationCategories = []string{
	"涉黄低俗", "赌博引流", "暴恐内容", "违法涉政", "辱骂攻击", "隐私泄露", "未成年人出镜", "诈骗诱导", "其他违规",
}

type InspectionTask struct {
	ID         string `json:"id"`
	SessionID  string `json:"session_id"`
	UserID     string `json:"user_id"`
	ProviderID string `json:"provider_id"`
	Mode       string `json:"mode"`
	CreatedAt  string `json:"created_at"`
}

func (t InspectionTask) GetID() string { return t.ID }

type Service struct {
	cases    shared.Storer[shared.SafetyCase]
	evidence shared.Storer[shared.Evidence]
	tasks    shared.Storer[InspectionTask]
	appeals  shared.Storer[shared.Appeal]
}

func New() *Service {
	return &Service{
		cases:    shared.NewTable[shared.SafetyCase]("safety_cases"),
		evidence: shared.NewTable[shared.Evidence]("evidence"),
		tasks:    shared.NewTable[InspectionTask]("inspection_tasks"),
		appeals:  shared.NewTable[shared.Appeal]("appeals"),
	}
}

func (s *Service) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /internal/safety/register", s.register)
	mux.HandleFunc("GET /internal/dashboard", s.dashboard)
	mux.HandleFunc("POST /internal/safety/scan-callback", s.scanCallback)
	mux.HandleFunc("POST /internal/safety/crisis", s.crisisIntake)
	// v3.70：删除了同一处理函数的公网别名 POST /api/v1/safety/scan-callback。
	// 扫描回调会断流、退款、记违规并通知用户，却没有任何身份校验——公网
	// 别名等于把「强制终止任意会话」开放给任意登录用户。真实调用方
	// （session-svc 的聊天扫描、冒烟脚本）一直走上面的 /internal 路径。
	mux.HandleFunc("POST /api/v1/safety/cases", s.report)
	mux.HandleFunc("GET /api/v1/safety/cases", s.listCases)
	mux.HandleFunc("POST /api/v1/safety/cases/{id}/decision", s.decide)
	mux.HandleFunc("GET /api/v1/safety/evidence", s.listEvidence)
	// v3.2 内容安全词表运维：查看当前生效规则与 shadow 命中、热加载。
	mux.HandleFunc("GET /api/v1/safety/moderation/lexicon", s.moderationLexicon)
	mux.HandleFunc("POST /api/v1/safety/moderation/lexicon/reload", s.moderationLexiconReload)
	mux.HandleFunc("GET /api/v1/safety/tasks", s.listTasks)
	mux.HandleFunc("POST /api/v1/appeals", s.createAppeal)
	mux.HandleFunc("GET /api/v1/appeals", s.listAppeals)
	mux.HandleFunc("POST /api/v1/appeals/{id}/decision", s.decideAppeal)
	mux.HandleFunc("GET /internal/appeals", s.internalAppeals)
}

// register 每个会话建立时强制登记抽检任务，mode=full_scan。
func (s *Service) register(w http.ResponseWriter, r *http.Request) {
	var in struct {
		SessionID  string `json:"session_id"`
		UserID     string `json:"user_id"`
		ProviderID string `json:"provider_id"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	task := InspectionTask{
		ID: shared.NewID("tsk"), SessionID: in.SessionID, UserID: in.UserID,
		ProviderID: in.ProviderID, Mode: "full_scan", CreatedAt: shared.Now(),
	}
	s.tasks.Put(task)
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": "safety-svc", "action": "safety.inspection.register", "target": in.SessionID, "payload": "full_scan",
	}, nil)
	shared.Created(w, r, task)
}

func validCategory(c string) bool {
	for _, v := range ViolationCategories {
		if v == c {
			return true
		}
	}
	return false
}

func (s *Service) addEvidence(caseID, sessionID, digest, note string) shared.Evidence {
	prev := ""
	if list := s.evidence.List(); len(list) > 0 {
		prev = list[0].Hash
	}
	created := shared.Now()
	e := shared.Evidence{
		ID: shared.NewID("evd"), CaseID: caseID, SessionID: sessionID, SHA256: digest,
		PrevHash: prev, Hash: shared.HashChain(prev, caseID+sessionID+digest+created),
		ObjectKey: "worm://evidence/" + caseID, RetentionUntil: time.Now().AddDate(0, 6, 0).Format(time.RFC3339),
		CreatedAt: created,
	}
	s.evidence.Put(e)
	log.Printf("[safety] evidence stored case=%s note=%s hash=%s", caseID, note, e.Hash[:12])
	return e
}

// scanCallback 接收扫描结果。只登记在 /internal/safety/scan-callback 下，由
// 中间件校验内部令牌：它触发的 enforce 会断流、退款、记违规并通知用户，
// 不能由外部请求驱动。
func (s *Service) scanCallback(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "扫描回调仅限服务间调用")
		return
	}
	var in struct {
		SessionID    string `json:"session_id"`
		Category     string `json:"category"`
		Severity     string `json:"severity"`
		Detail       string `json:"detail"`
		EvidenceHash string `json:"evidence_sha256"`
		UserID       string `json:"user_id"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if !validCategory(in.Category) {
		shared.Fail(w, r, http.StatusBadRequest, "违规类别不在受控清单内")
		return
	}
	if in.Severity == "" {
		in.Severity = "medium"
	}
	if in.EvidenceHash == "" {
		in.EvidenceHash = shared.HashChain("", in.SessionID+in.Category+shared.Now())
	}
	immediate := in.Severity == "high" || in.Severity == "critical" || in.Category == "涉黄低俗" || in.Category == "赌博引流"
	decision := "pending"
	if immediate {
		decision = "auto_terminated"
	}
	c := shared.SafetyCase{
		ID: shared.NewID("cas"), SessionID: in.SessionID, Source: "machine", Category: in.Category,
		Severity: in.Severity, Detail: in.Detail, Decision: decision,
		EvidenceHash: in.EvidenceHash, CreatedAt: shared.Now(),
	}
	if immediate {
		c.DecidedAt = shared.Now()
		c.Reviewer = "auto-policy"
	}
	s.cases.Put(c)
	s.addEvidence(c.ID, in.SessionID, in.EvidenceHash, "machine-callback")
	if immediate {
		s.enforce(r, c, in.UserID)
	}
	shared.Created(w, r, map[string]any{"case": c, "immediate_termination": immediate})
}

// enforce 是不可绕过的处置动作：断流 → 风控升级 → 通知 → 审计。
func (s *Service) enforce(r *http.Request, c shared.SafetyCase, userID string) {
	if err := shared.Post(r.Context(), "session", "/internal/sessions/"+c.SessionID+"/terminate", map[string]any{
		"reason": "内容安全策略命中：" + c.Category, "case_id": c.ID,
	}, nil); err != nil {
		log.Printf("[safety] terminate session %s failed: %v", c.SessionID, err)
	}
	_ = shared.Post(r.Context(), "risk", "/internal/risk/violation", map[string]any{
		"user_id": userID, "case_id": c.ID, "category": c.Category, "session_id": c.SessionID,
	}, nil)
	_ = shared.Post(r.Context(), "notify", "/internal/notifications", map[string]any{
		"user_id": userID, "title": "连线已被安全策略终止",
		"body": "检测到「" + c.Category + "」，连线已强制结束并进入人工复核。如有异议可发起申诉。",
	}, nil)
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": "safety-svc", "action": "safety.terminate", "target": c.SessionID, "payload": c.Category + "/" + c.ID,
	}, nil)
}

func (s *Service) report(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	var in struct {
		SessionID string `json:"session_id"`
		Category  string `json:"category"`
		Detail    string `json:"detail"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if !validCategory(in.Category) {
		shared.Fail(w, r, http.StatusBadRequest, "违规类别不在受控清单内")
		return
	}
	c := shared.SafetyCase{
		ID: shared.NewID("cas"), SessionID: in.SessionID, Source: "report", Category: in.Category,
		Severity: "medium", Detail: in.Detail, Decision: "pending", ReporterID: uid, CreatedAt: shared.Now(),
	}
	s.cases.Put(c)
	s.addEvidence(c.ID, in.SessionID, shared.HashChain("", uid+in.SessionID+in.Detail), "user-report")
	shared.Created(w, r, c)
}

func (s *Service) listCases(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	items := s.cases.List()
	// v3.48：工单默认按本人视角收口——非管理员只能看自己发起的举报，
	// 「默认全量、scope=mine 才收窄」的旧写法在管理端鉴权疏漏时等于全量泄露。
	if !shared.IsAdmin(r) {
		mine := make([]shared.SafetyCase, 0)
		for _, c := range items {
			if c.ReporterID == uid {
				mine = append(mine, c)
			}
		}
		items = mine
	}
	shared.OK(w, r, map[string]any{"items": items, "total": len(items), "categories": ViolationCategories})
}

func (s *Service) decide(w http.ResponseWriter, r *http.Request) {
	if !shared.RequireAdmin(w, r) {
		return
	}
	var in struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
		UserID   string `json:"user_id"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	decision := "dismissed"
	if in.Decision == "confirm" {
		decision = "confirmed"
	}
	c, ok, _ := s.cases.Mutate(r.PathValue("id"), func(v *shared.SafetyCase) error {
		v.Decision, v.DecidedAt, v.Reviewer = decision, shared.Now(), "admin"
		return nil
	})
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "工单不存在")
		return
	}
	actor, _, _ := shared.Identity(r)
	if actor == "" {
		actor = "system"
	}
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": actor, "action": "safety.review", "target": c.ID, "payload": decision + ":" + in.Reason,
	}, nil)
	if decision == "confirmed" {
		s.enforce(r, c, in.UserID)
	}
	shared.OK(w, r, c)
}

// ---------------------------------------------------------------------------
// v3.48 证据调阅的权限隔离与调阅审计。
//
// 证据是举报与机审留存的凭据（哈希链、WORM 对象键、保留期），是工单里
// 最敏感的内容——v1.4 建链时防的是「证据被改」（哈希链 + 不可变存储），
// 却把「证据被看」留成了敞口：listEvidence 不验身份、不留痕、一次倒出
// 全量。三道闸门（缺一不可，按最小化原则设计）：
//   1. **身份**：只有管理员与内网服务可调阅，匿名 / 普通用户一律 403；
//   2. **范围**：必须指定 case_id——禁止全量倒出，一次调阅只看一案；
//   3. **理由**：必须带调阅理由（≥8 字符）——「谁都可以看」与「看得有据」
//      的区别就在这一条，理由随审计入链，事后可追责。
// 每次成功调阅写审计 evidence.access（谁、哪案、几条、为何、request_id）：
// 证据防篡改只保了证据本身，调阅行为本身也是需要防抵赖的记录。
// ---------------------------------------------------------------------------

func (s *Service) listEvidence(w http.ResponseWriter, r *http.Request) {
	if !shared.RequireAdmin(w, r) {
		return
	}
	uid, _, _ := shared.Identity(r)
	caseID := strings.TrimSpace(r.URL.Query().Get("case_id"))
	if caseID == "" {
		shared.Fail(w, r, http.StatusBadRequest, "证据调阅必须指定工单（case_id）——不支持全量倒出")
		return
	}
	reason := strings.TrimSpace(r.URL.Query().Get("reason"))
	if len(reason) < 8 {
		shared.Fail(w, r, http.StatusBadRequest, "调阅必须说明理由（≥8 字符），理由将随审计入链")
		return
	}
	if _, ok := s.cases.Get(caseID); !ok {
		shared.Fail(w, r, http.StatusNotFound, "工单不存在")
		return
	}
	items := s.evidence.Find(func(e shared.Evidence) bool { return e.CaseID == caseID })
	if uid == "" {
		uid = "internal"
	}
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": uid, "action": "evidence.access", "target": caseID,
		"payload": "count=" + strconv.Itoa(len(items)) + " reason=" + reason,
	}, nil)
	shared.OK(w, r, map[string]any{"items": items, "total": len(items), "reason": reason})
}

// listTasks 列出抽检任务（会话 id、用户 id、服务者 id）。这是运营数据而非
// 用户数据：v3.71 前它没有任何身份判断，而网关对 /api/v1/safety/tasks 的读
// 请求不设角色规则——任意登录用户都能拉到全量会话与用户的对应关系。
// 真实读方只有管理端看板（admin-svc 带内部令牌聚合）。
func (s *Service) listTasks(w http.ResponseWriter, r *http.Request) {
	if !shared.RequireAdmin(w, r) {
		return
	}
	items := s.tasks.List()
	shared.OK(w, r, map[string]any{"items": items, "total": len(items), "default_mode": "full_scan"})
}

func (s *Service) dashboard(w http.ResponseWriter, r *http.Request) {
	// v3.47：巡查看板是管理员的高频触点，惰性检查申诉 SLA 超时。
	s.checkSLABreaches(r)
	pending, terminated := 0, 0
	for _, c := range s.cases.List() {
		if c.Decision == "pending" {
			pending++
		}
		if c.Decision == "auto_terminated" || c.Decision == "confirmed" {
			terminated++
		}
	}
	appealPending := 0
	for _, a := range s.appeals.List() {
		if a.State == "pending" {
			appealPending++
		}
	}
	shared.OK(w, r, map[string]any{
		"case_total": s.cases.Count(), "case_pending": pending, "case_terminated": terminated,
		"inspection_task_total": s.tasks.Count(), "inspection_mode": "full_scan", "evidence_total": s.evidence.Count(),
		"appeal_pending": appealPending, "appeal_total": s.appeals.Count(),
	})
}
