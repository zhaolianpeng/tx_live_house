package risk

import (
	"net/http"
	"sync"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.2 shadow 命中的中心化聚合
//
// shadow 规则（新词灰度）本身不拦截，价值全在「能不能看到它命中了什么」。
// 但审核点分散在 session（消息/资料/小结/衣橱/自评）、provider（评价/作品集）、
// safety（申诉）三个服务里，如果计数只留进程内，management 端只能看到自己
// 那一小块——误杀率根本估不出来。
//
// 所以由 risk 服务（本来就是风控与审计中心）做聚合点：
//   各服务命中 shadow → POST /internal/moderation/shadow-hit（同步、短超时、失败静默）
//   管理端 → GET /api/v1/risk/moderation/shadow
//
// 刻意不写审计链：shadow 是观察期数据，量大且不处置，写链会把真正的处置动作
// 淹掉；这里只保留聚合计数与最近若干条指纹，需要复核时按指纹回会话消息。
//
// v3.18：聚合结果**必须落库**，不能只在内存。误杀率是按时间窗统计出来的结论，
// 进程重启就把窗口清零，等于每次发布都让灰度评估从头开始——而灰度恰恰需要
// 「这批新词上线两周命中多少」这种跨重启的连续数据。所以计数与最近命中都
// 写进 moderation_shadow 表（单行快照），启动时回填。粒度是「整体快照」而不是
// 每次命中一行：命中量大，逐条落库会把库撑成日志表；快照只有一行，代价可控。
// ---------------------------------------------------------------------------

type shadowAgg struct {
	mu        sync.Mutex
	total     uint64
	byKeyword map[string]uint64
	byScene   map[string]uint64
	bySource  map[string]uint64
	recent    []shared.ShadowHit
	since     time.Time
}

const shadowRecentMax = 50

func newShadowAgg() *shadowAgg {
	return &shadowAgg{
		byKeyword: map[string]uint64{},
		byScene:   map[string]uint64{},
		bySource:  map[string]uint64{},
		since:     time.Now(),
	}
}

// shadowSnapshot 是聚合结果的持久化形态：整表只有一行（id 固定为 global）。
// 存整份快照而不是逐条命中，是为了让「量」与「存储」解耦：
// 命中可以是十万级，库里始终只有一行。
type shadowSnapshot struct {
	ID        string             `json:"id"`
	Total     uint64             `json:"total"`
	ByKeyword map[string]uint64  `json:"by_keyword"`
	ByScene   map[string]uint64  `json:"by_scene"`
	BySource  map[string]uint64  `json:"by_source"`
	Recent    []shared.ShadowHit `json:"recent"`
	Since     time.Time          `json:"since"`
}

func (shadowSnapshot) GetID() string { return "global" }

// loadShadow 在服务启动时把上次的聚合结果回填到内存。
// 没有快照时保持 newShadowAgg 的初始状态（since=启动时刻，计数为 0）。
func (s *Service) loadShadow() {
	snap, ok := s.shadowStore.Get("global")
	if !ok {
		return
	}
	agg := s.shadow
	agg.mu.Lock()
	defer agg.mu.Unlock()
	agg.total = snap.Total
	if snap.ByKeyword != nil {
		agg.byKeyword = snap.ByKeyword
	}
	if snap.ByScene != nil {
		agg.byScene = snap.ByScene
	}
	if snap.BySource != nil {
		agg.bySource = snap.BySource
	}
	if snap.Recent != nil {
		agg.recent = snap.Recent
	}
	if !snap.Since.IsZero() {
		agg.since = snap.Since
	}
}

// saveShadowLocked 落一份快照；调用方必须已持有 agg.mu，
// 否则「内存计数」与「库里的快照」可能不是同一个时刻的状态。
func (s *Service) saveShadowLocked() {
	agg := s.shadow
	s.shadowStore.Put(shadowSnapshot{
		ID:        "global",
		Total:     agg.total,
		ByKeyword: agg.byKeyword,
		ByScene:   agg.byScene,
		BySource:  agg.bySource,
		Recent:    agg.recent,
		Since:     agg.since,
	})
}

// appendShadowHit 记录一次 shadow 命中（内部端点，供各业务服务上报）。
func (s *Service) appendShadowHit(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "仅限内网调用")
		return
	}
	var in struct {
		Keyword     string `json:"keyword"`
		Category    string `json:"category"`
		Scene       string `json:"scene"`
		Source      string `json:"source"`
		Fingerprint string `json:"fingerprint"`
		Length      int    `json:"length"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if in.Keyword == "" {
		shared.Fail(w, r, http.StatusBadRequest, "keyword 不能为空")
		return
	}
	agg := s.shadow
	agg.mu.Lock()
	agg.total++
	agg.byKeyword[in.Keyword]++
	if in.Scene != "" {
		agg.byScene[in.Scene]++
	}
	if in.Source != "" {
		agg.bySource[in.Source]++
	}
	agg.recent = append(agg.recent, shared.ShadowHit{
		Keyword:     in.Keyword,
		Category:    in.Category,
		Scene:       in.Scene,
		At:          shared.Now(),
		Fingerprint: in.Fingerprint,
		Length:      in.Length,
	})
	if len(agg.recent) > shadowRecentMax {
		agg.recent = agg.recent[len(agg.recent)-shadowRecentMax:]
	}
	s.saveShadowLocked()
	agg.mu.Unlock()
	shared.OK(w, r, map[string]any{"recorded": true})
}

// moderationShadow 是管理端看到的跨服务 shadow 命中聚合。
func (s *Service) moderationShadow(w http.ResponseWriter, r *http.Request) {
	if _, role, _ := shared.Identity(r); role != "admin" && !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "需要管理员权限")
		return
	}
	agg := s.shadow
	agg.mu.Lock()
	out := map[string]any{
		"total":      agg.total,
		"by_keyword": agg.byKeyword,
		"by_scene":   agg.byScene,
		"by_source":  agg.bySource,
		"recent":     append([]shared.ShadowHit{}, agg.recent...),
		"since":      agg.since.Format(time.RFC3339),
	}
	agg.mu.Unlock()
	out["note"] = "跨服务聚合的 shadow 命中（只观察不拦截）；计数与最近命中已落库（moderation_shadow），重启后继续累计"
	shared.OK(w, r, out)
}
