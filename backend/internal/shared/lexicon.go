package shared

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ---------------------------------------------------------------------------
// v3.2 审核词表外置 + shadow 灰度
//
// 上一版词表是编译进二进制的 Go 变量：
//   · 加一个词就要重新发版，风控运营改不动；
//   · 新词只能「直接上线拦截」，误杀率没有任何观测手段，运营不敢加词；
//   · 上线后才知道打空了（该拦的没拦住），没有回流。
//
// 现在词表可以由 MODERATION_LEXICON 指向一个 JSON 文件，并支持：
//   · mode=shadow —— 命中只计数、不拦截，用来给新词做灰度观察（先看误杀再转 block）；
//   · scene       —— 按场景生效（消息 / 评价 / 资料 / 小结…），避免全场景互相污染；
//   · variants    —— 同一规则的其它写法（拼音、缩写、谐音），不用为每种写法单开一条；
//   · deny_follow —— 命中后紧跟这些字符时不算命中，用来就近修误伤，
//                    而不是把整条规则放宽（放宽会漏掉更多真违规）；
//   · 热加载       —— 管理端触发 reload，不需要重启进程。
//
// 失败策略是这里最关键的一条：**词表加载失败绝不清空规则**。
// 配置写坏、文件被误删时，如果退化成「没有任何词表」，等于把审核关掉，
// 而且不会有任何报错——这是最危险的默认值。因此失败时保留上一份可用词表，
// 只把错误挂在状态里，由管理端暴露出来。
// ---------------------------------------------------------------------------

// 审核场景常量。调用方声明场景后，带 scene 的词条只在该场景生效；
// 调用方不声明（传空）时所有词条一律生效——宁可更严，也不能因为
// 某个调用点忘了传 scene 就漏拦。
const (
	SceneMessage   = "message"
	SceneReview    = "review"
	SceneMaterial  = "material"
	SceneSummary   = "summary"
	SceneAppeal    = "appeal"
	SceneBooking   = "booking"
	SceneWardrobe  = "wardrobe"
	SceneMood      = "mood"
	ScenePortfolio = "portfolio"
	SceneCall      = "call"
	SceneRecommend = "recommend"
)

// LexiconEntry 是一条审核规则。
type LexiconEntry struct {
	Keyword    string   `json:"keyword"`
	Category   string   `json:"category"`
	Mode       string   `json:"mode,omitempty"`        // 空 = block
	Scene      string   `json:"scene,omitempty"`       // 空 = 全场景
	DenyFollow string   `json:"deny_follow,omitempty"` // 命中后紧跟这些字符则不算命中
	Variants   []string `json:"variants,omitempty"`    // 额外写法，与 keyword 等价
	Source     string   `json:"source,omitempty"`      // builtin / file
}

// Lexicon 是一份完整词表。Version 由词表文件声明，用于审计「这次拦截用的是哪版规则」。
type Lexicon struct {
	Version   string         `json:"version"`
	UpdatedAt string         `json:"updated_at,omitempty"`
	Source    string         `json:"source"` // builtin / file:<path>
	LoadedAt  string         `json:"loaded_at"`
	Error     string         `json:"error,omitempty"`
	Entries   []LexiconEntry `json:"entries"`
	Crisis    []LexiconEntry `json:"crisis"`

	compiled       []compiledEntry `json:"-"`
	crisisCompiled []compiledEntry `json:"-"`
}

// compiledEntry 是「归一化后」的规则，避免每次匹配都对词表做一遍归一化。
type compiledEntry struct {
	entry  LexiconEntry
	probes []string
	deny   map[rune]bool
}

func (c compiledEntry) isShadow() bool { return strings.EqualFold(c.entry.Mode, "shadow") }

// ShadowHit 是一条 shadow 命中记录。**不含原文**：只留指纹与长度，
// 原文在会话/评价里本来就有，审计要复核时按 message_id 关联即可。
type ShadowHit struct {
	Keyword     string `json:"keyword"`
	Category    string `json:"category"`
	Scene       string `json:"scene"`
	Source      string `json:"source,omitempty"`
	At          string `json:"at"`
	Fingerprint string `json:"fingerprint"`
	Length      int    `json:"length"`
}

type modStats struct {
	block  atomic.Uint64
	shadow atomic.Uint64
}

var (
	lexOnce sync.Once
	lexPtr  atomic.Pointer[Lexicon]

	stats modStats

	shadowMu   sync.Mutex
	shadowRing []ShadowHit
)

const shadowRingSize = 20

// builtinTunes 给内置词表补上「防误伤」与「常见变体」的收窄/补全信息。
// 这些字段以前写不进代码（结构体只有 Keyword/Reason），现在有了词表结构就能表达。
var builtinTunes = map[string]LexiconEntry{
	// 「加V」最典型的误伤是穿搭场景的「V 领」/「V 字领」——归一化之后
	// 「参加V领衬衫」会包含「加v」，必须靠 deny_follow 收窄，而不是删掉规则。
	"加V":  {DenyFollow: "领面字形", Variants: []string{"加vx", "加wx", "加weixin"}},
	"加微信": {Variants: []string{"加薇信", "加威信", "加v信"}}, // 归一化后薇/威→微，这里保留原文便于运营理解
	// 「请注意」/「下注意安全」会包含「下注」，这是同形不同义的真实误伤，
	// 用 deny_follow 收窄；不能因为这类误伤就把「下注」整条删掉。
	"下注": {DenyFollow: "意"},
}

// BuiltinLexicon 由编译进二进制的词表构建，作为「没有外置词表」时的兜底。
// 保留 HighRiskPatterns / CrisisPatterns 两个变量，是为了让文档、测试和
// 后续迁移脚本仍能引用到「内置规则长什么样」。
func BuiltinLexicon() *Lexicon {
	l := &Lexicon{
		Version:  "builtin-" + BuiltinLexiconRevision,
		Source:   "builtin",
		LoadedAt: Now(),
	}
	for _, p := range HighRiskPatterns {
		e := LexiconEntry{Keyword: p.Keyword, Category: p.Reason, Source: "builtin"}
		if tune, ok := builtinTunes[p.Keyword]; ok {
			if tune.DenyFollow != "" {
				e.DenyFollow = tune.DenyFollow
			}
			if len(tune.Variants) > 0 {
				e.Variants = tune.Variants
			}
		}
		l.Entries = append(l.Entries, e)
	}
	for _, p := range CrisisPatterns {
		l.Crisis = append(l.Crisis, LexiconEntry{Keyword: p.Keyword, Category: p.Reason, Source: "builtin"})
	}
	l.compile()
	return l
}

// BuiltinLexiconRevision 随内置词表变更递增，让审计能区分「哪一版内置规则」。
const BuiltinLexiconRevision = "4"

// LexiconPath 取外置词表路径；为空（或显式 builtin）表示使用内置词表。
func LexiconPath() string {
	p := strings.TrimSpace(os.Getenv("MODERATION_LEXICON"))
	if strings.EqualFold(p, "builtin") {
		// 显式要求内置词表：用于排障（怀疑外置词表配错时快速对照）。
		return ""
	}
	return p
}

// InitLexicon 在进程启动时调用（幂等）。加载失败不回错，只在状态里留痕：
// 审核链路不能因为配置文件坏掉而起不来。
func InitLexicon() *Lexicon {
	lexOnce.Do(func() {
		next, err := loadLexicon(BuiltinLexicon())
		lexPtr.Store(next)
		if err != nil {
			// 配置坏了但服务必须起得来：审核仍在用上一份（此处为内置）词表。
			// 这行日志是排障入口——没有它，「词表没生效」会静默很久。
			log.Printf("[moderation] 词表加载失败，已回退：%s", next.Error)
		} else if next.Source != "builtin" {
			log.Printf("[moderation] 词表已加载 version=%s entries=%d crisis=%d source=%s",
				next.Version, len(next.Entries), len(next.Crisis), next.Source)
		}
	})
	return lexPtr.Load()
}

// init 让服务启动即加载词表（而不是等第一条消息进来才发现配置坏了）。
func init() { InitLexicon() }

// ReloadLexicon 重新读取外置词表并原子替换；返回新的词表状态与错误。
// 失败时返回的是「上一份可用词表 + Error」，调用方应把 Error 展示出来，
// 但不能因此认为规则失效。
func ReloadLexicon() (*Lexicon, error) {
	cur := InitLexicon()
	next, err := loadLexicon(cur)
	lexPtr.Store(next)
	return next, err
}

// CurrentLexicon 返回当前生效的词表。
func CurrentLexicon() *Lexicon { return InitLexicon() }

func loadLexicon(prev *Lexicon) (*Lexicon, error) {
	path := LexiconPath()
	if path == "" {
		// 没配外置词表：使用内置词表（这是默认形态，不是错误）。
		b := BuiltinLexicon()
		return b, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return withLexiconError(prev, path, "读取词表文件失败："+err.Error()), err
	}
	var l Lexicon
	if err := json.Unmarshal(raw, &l); err != nil {
		return withLexiconError(prev, path, "词表 JSON 解析失败："+err.Error()), err
	}
	if err := validateLexicon(&l); err != nil {
		return withLexiconError(prev, path, "词表校验失败："+err.Error()), err
	}
	for i := range l.Entries {
		if l.Entries[i].Mode == "" {
			l.Entries[i].Mode = "block"
		}
		l.Entries[i].Source = "file"
	}
	for i := range l.Crisis {
		l.Crisis[i].Mode = "block"
		l.Crisis[i].Source = "file"
	}
	l.Source = "file:" + path
	l.LoadedAt = Now()
	l.Error = ""
	l.compile()
	return &l, nil
}

// withLexiconError 在加载失败时克隆上一份可用词表，并挂上错误信息。
func withLexiconError(prev *Lexicon, path, msg string) *Lexicon {
	clone := &Lexicon{}
	if prev != nil {
		*clone = *prev
		clone.Entries = append([]LexiconEntry(nil), prev.Entries...)
		clone.Crisis = append([]LexiconEntry(nil), prev.Crisis...)
	}
	if clone.Version == "" {
		clone = BuiltinLexicon()
	}
	clone.Error = msg + "（仍在使用上一份可用词表 " + clone.Version + "，审核未被关闭）"
	clone.LoadedAt = Now()
	return clone
}

// validateLexicon 挡住「看起来加载成功、实际把审核关掉」的几种配置。
func validateLexicon(l *Lexicon) error {
	if strings.TrimSpace(l.Version) == "" {
		return fmt.Errorf("缺少 version（审计需要知道这次拦截用的是哪版规则）")
	}
	if len(l.Entries) == 0 {
		// 空词表等于关掉审核，且没有任何报错——必须当错误处理。
		return fmt.Errorf("entries 为空（空词表等于关闭审核）")
	}
	seen := map[string]bool{}
	check := func(e LexiconEntry, isCrisis bool) error {
		if strings.TrimSpace(e.Keyword) == "" {
			return fmt.Errorf("存在空的 keyword")
		}
		if NormalizeForMatch(e.Keyword) == "" {
			return fmt.Errorf("keyword %q 归一化后为空（全是标点/符号，永远匹配不上）", e.Keyword)
		}
		mode := strings.ToLower(strings.TrimSpace(e.Mode))
		if mode != "" && mode != "block" && mode != "shadow" {
			return fmt.Errorf("keyword %q 的 mode=%q 非法（只允许 block / shadow）", e.Keyword, e.Mode)
		}
		if isCrisis && mode == "shadow" {
			return fmt.Errorf("keyword %q 在 crisis 里不允许 shadow（危机词只用于识别，本就不拦截）", e.Keyword)
		}
		key := mode + "|" + e.Scene + "|" + e.Keyword
		if seen[key] {
			return fmt.Errorf("keyword %q 在 scene=%q/mode=%q 下重复", e.Keyword, e.Scene, mode)
		}
		seen[key] = true
		return nil
	}
	for _, e := range l.Entries {
		if err := check(e, false); err != nil {
			return err
		}
	}
	for _, e := range l.Crisis {
		if err := check(e, true); err != nil {
			return err
		}
	}
	return nil
}

// compile 预归一化所有探针，把「每条规则每次匹配都归一化」的成本挪到加载期。
func (l *Lexicon) compile() {
	l.compiled = compileEntries(l.Entries)
	l.crisisCompiled = compileEntries(l.Crisis)
}

func compileEntries(in []LexiconEntry) []compiledEntry {
	out := make([]compiledEntry, 0, len(in))
	for _, e := range in {
		probes := make([]string, 0, len(e.Variants)+1)
		if p := NormalizeForMatch(e.Keyword); p != "" {
			probes = append(probes, p)
		}
		for _, v := range e.Variants {
			if p := NormalizeForMatch(v); p != "" && !contains(probes, p) {
				probes = append(probes, p)
			}
		}
		if len(probes) == 0 {
			continue
		}
		deny := map[rune]bool{}
		for _, r := range NormalizeForMatch(e.DenyFollow) {
			deny[r] = true
		}
		out = append(out, compiledEntry{entry: e, probes: probes, deny: deny})
	}
	return out
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// matchBlock 在归一化文本里找 block 规则，返回第一条命中。
func (l *Lexicon) matchBlock(scene, norm string) (*compiledEntry, bool) {
	for i := range l.compiled {
		e := &l.compiled[i]
		if e.isShadow() || !sceneApplies(e.entry.Scene, scene) {
			continue
		}
		if ok, _ := matchEntry(e, norm); ok {
			return e, true
		}
	}
	return nil, false
}

// matchShadow 只找 shadow 规则，用于灰度计数（不影响是否放行）。
func (l *Lexicon) matchShadow(scene, norm string) (*compiledEntry, bool) {
	for i := range l.compiled {
		e := &l.compiled[i]
		if !e.isShadow() || !sceneApplies(e.entry.Scene, scene) {
			continue
		}
		if ok, _ := matchEntry(e, norm); ok {
			return e, true
		}
	}
	return nil, false
}

// matchCrisis 识别危机表达。危机词不走 block/shadow，只用于「放行 + 触发关怀」。
func (l *Lexicon) matchCrisis(norm string) (*compiledEntry, bool) {
	for i := range l.crisisCompiled {
		e := &l.crisisCompiled[i]
		if ok, _ := matchEntry(e, norm); ok {
			return e, true
		}
	}
	return nil, false
}

// matchEntry 判断单条规则是否命中，并处理 deny_follow 收窄。
func matchEntry(e *compiledEntry, norm string) (bool, string) {
	for _, probe := range e.probes {
		idx := 0
		for {
			pos := strings.Index(norm[idx:], probe)
			if pos < 0 {
				break
			}
			at := idx + pos
			if !deniedFollow(e.deny, norm, at+len(probe)) {
				return true, probe
			}
			idx = at + 1
			if idx >= len(norm) {
				break
			}
		}
	}
	return false, ""
}

// deniedFollow 检查命中位置后一个字是否落在 deny_follow 里。
// 只多取一个字符：deny_follow 的语义是「后面接这个字就不是这个意思」，
// 取一个字符足够表达中文里的构词差异（V领 / V字领），取多了会变成
// 「后面出现某字就放行」的漏洞。
func deniedFollow(deny map[rune]bool, norm string, at int) bool {
	if len(deny) == 0 || at >= len(norm) {
		return false
	}
	for _, r := range norm[at:] {
		return deny[r]
	}
	return false
}

func sceneApplies(entryScene, callScene string) bool {
	if entryScene == "" || callScene == "" {
		// 调用方没有声明场景时一律生效：漏传 scene 只会更严，不会漏拦。
		return true
	}
	return entryScene == callScene
}

// recordShadow 记一次 shadow 命中：计数 + 最近若干条指纹。
// 刻意不写审计链——shadow 是「观察期规则」，量大且不处置，写链会把
// 真正的处置动作淹掉；需要复核时按指纹回到会话消息即可。
func recordShadow(e *compiledEntry, scene, text string) {
	stats.shadow.Add(1)
	sum := sha256.Sum256([]byte(text))
	hit := ShadowHit{
		Keyword:     e.entry.Keyword,
		Category:    e.entry.Category,
		Scene:       scene,
		Source:      e.entry.Source,
		At:          Now(),
		Fingerprint: hex.EncodeToString(sum[:])[:12],
		Length:      len([]rune(text)),
	}
	shadowMu.Lock()
	shadowRing = append(shadowRing, hit)
	if len(shadowRing) > shadowRingSize {
		shadowRing = shadowRing[len(shadowRing)-shadowRingSize:]
	}
	shadowMu.Unlock()
	reportShadowHit(hit)
}

// reportShadowHit 把命中上报到 risk 服务做跨服务聚合。
//
// 为什么必须上报：审核点分散在 session / provider / safety 三个服务，
// 只留进程内计数的话，管理端看到的永远是「自己这个进程命中了多少」，
// 误杀率估不出来——shadow 也就失去意义了。
//
// 为什么同步且短超时：命中 shadow 本来就是少数情况，多一次内网 RTT 可以接受；
// 但绝不能因为上报失败而影响放行——审核是旁路，不是依赖。
func reportShadowHit(hit ShadowHit) {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("MODERATION_SHADOW_REPORT")), "off") {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
	defer cancel()
	_ = Post(ctx, "risk", "/internal/moderation/shadow-hit", map[string]any{
		"keyword":     hit.Keyword,
		"category":    hit.Category,
		"scene":       hit.Scene,
		"source":      hit.Source,
		"fingerprint": hit.Fingerprint,
		"length":      hit.Length,
	}, nil)
}

func recordBlock() { stats.block.Add(1) }

// ModerationStats 是管理端看到的内容安全运行态。
// 计数是进程内的，重启归零——这不影响结论，真正的处置都有审计链。
type ModerationStats struct {
	Version      string      `json:"version"`
	Source       string      `json:"source"`
	LoadedAt     string      `json:"loaded_at"`
	Error        string      `json:"error,omitempty"`
	UpdatedAt    string      `json:"updated_at,omitempty"`
	Entries      int         `json:"entries"`
	ShadowRules  int         `json:"shadow_rules"`
	CrisisRules  int         `json:"crisis_rules"`
	BlockHits    uint64      `json:"block_hits"`
	ShadowHits   uint64      `json:"shadow_hits"`
	RecentShadow []ShadowHit `json:"recent_shadow"`
	Scenes       []string    `json:"scenes"`
}

// ModerationState 汇总当前词表与命中计数，供管理端 / 看板使用。
func ModerationState() ModerationStats {
	l := InitLexicon()
	st := ModerationStats{
		Version:     l.Version,
		Source:      l.Source,
		LoadedAt:    l.LoadedAt,
		Error:       l.Error,
		UpdatedAt:   l.UpdatedAt,
		Entries:     len(l.Entries),
		ShadowRules: 0,
		CrisisRules: len(l.Crisis),
		BlockHits:   stats.block.Load(),
		ShadowHits:  stats.shadow.Load(),
	}
	scenes := map[string]bool{}
	for _, e := range l.Entries {
		if strings.EqualFold(e.Mode, "shadow") {
			st.ShadowRules++
		}
		if e.Scene != "" {
			scenes[e.Scene] = true
		}
	}
	for s := range scenes {
		st.Scenes = append(st.Scenes, s)
	}
	sortStrings(st.Scenes)
	// 空数组而不是 null：管理端与脚本不必为「没有命中」写额外分支。
	st.RecentShadow = []ShadowHit{}
	shadowMu.Lock()
	if len(shadowRing) > 0 {
		st.RecentShadow = append(st.RecentShadow, shadowRing...)
	}
	shadowMu.Unlock()
	return st
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// ResetModerationForTest 清空计数与环形缓冲（仅测试使用）。
func ResetModerationForTest() {
	stats.block.Store(0)
	stats.shadow.Store(0)
	shadowMu.Lock()
	shadowRing = nil
	shadowMu.Unlock()
	lexOnce = sync.Once{}
	lexPtr.Store(nil)
}

// ParseLexicon 解析并校验一份词表 JSON，供管理端「上传前预检」使用。
func ParseLexicon(raw []byte) (*Lexicon, error) {
	var l Lexicon
	if err := json.Unmarshal(raw, &l); err != nil {
		return nil, err
	}
	if err := validateLexicon(&l); err != nil {
		return nil, err
	}
	l.compile()
	return &l, nil
}

// LexiconStamp 返回「当前词表版本@加载时间」，写进拦截原因与审计，
// 让事后能回答「这条内容是按哪版规则被拦的」。
func LexiconStamp() string {
	l := InitLexicon()
	return l.Version + "@" + l.LoadedAt
}
