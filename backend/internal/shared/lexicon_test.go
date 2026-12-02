package shared

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v3.2：词表外置 + shadow 灰度。
// 这里最要紧的一条是「加载失败绝不清空规则」——配置写坏时如果退化成空词表，
// 等于把审核整个关掉，而且没有任何报错。测试必须钉住这个默认值。

func writeLexicon(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "lexicon.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("写词表失败：%v", err)
	}
	return path
}

func TestBuiltinLexiconIsCompiled(t *testing.T) {
	resetLex(t)
	l := BuiltinLexicon()
	if l.Version == "" || !strings.HasPrefix(l.Version, "builtin-") {
		t.Fatalf("内置词表版本异常：%q", l.Version)
	}
	if len(l.Entries) == 0 || len(l.Crisis) == 0 {
		t.Fatalf("内置词表不能为空：entries=%d crisis=%d", len(l.Entries), len(l.Crisis))
	}
	if len(l.compiled) != len(l.Entries) {
		t.Fatalf("compiled 条数与 entries 不一致：%d vs %d", len(l.compiled), len(l.Entries))
	}
	for _, e := range l.compiled {
		if len(e.probes) == 0 {
			t.Fatalf("规则 %q 没有任何可用探针", e.entry.Keyword)
		}
	}
}

func TestLoadLexiconFromFile(t *testing.T) {
	resetLex(t)
	path := writeLexicon(t, `{
	  "version": "2026-11-12.1",
	  "updated_at": "2026-11-12T10:00:00+08:00",
	  "entries": [
	    {"keyword": "裸聊", "category": "涉黄低俗"},
	    {"keyword": "测试暗语", "category": "自定义", "variants": ["test-code"]}
	  ],
	  "crisis": [{"keyword": "自杀", "category": "自伤自杀风险"}]
	}`)
	t.Setenv("MODERATION_LEXICON", path)
	t.Setenv("MODERATION_PROVIDER", "local")

	l, err := ReloadLexicon()
	if err != nil {
		t.Fatalf("加载失败：%v", err)
	}
	if l.Version != "2026-11-12.1" || l.Source != "file:"+path || l.Error != "" {
		t.Fatalf("词表元信息异常：%+v", l)
	}
	if ok, _ := ModerateText("测试 暗语", SceneMessage); ok {
		t.Fatal("外置词条应生效（含分隔符注入）")
	}
	if ok, _ := ModerateText("test code", SceneMessage); ok {
		t.Fatal("variants 应生效（含分隔符注入）")
	}
	if hit, _ := CrisisText("自 杀"); !hit {
		t.Fatal("外置危机词应生效")
	}
}

func TestLexiconIsReplacedNotMerged(t *testing.T) {
	resetLex(t)
	// 外置词表是「整体替换」而不是「与内置合并」：否则运营删词永远删不掉，
	// 也无法从词表内容反推线上到底在拦什么。
	path := writeLexicon(t, `{"version":"only-one","entries":[{"keyword":"裸聊","category":"涉黄低俗"}]}`)
	t.Setenv("MODERATION_LEXICON", path)
	if _, err := ReloadLexicon(); err != nil {
		t.Fatalf("加载失败：%v", err)
	}
	if ok, _ := ModerateText("赌博网站", SceneMessage); !ok {
		t.Fatal("外置词表未包含「赌博」时不应再命中内置词条（整体替换语义）")
	}
	if ok, _ := ModerateText("裸聊", SceneMessage); ok {
		t.Fatal("外置词表里的词条应生效")
	}
}

func TestLexiconLoadFailureKeepsPreviousRules(t *testing.T) {
	resetLex(t)
	good := writeLexicon(t, `{"version":"good","entries":[{"keyword":"裸聊","category":"涉黄低俗"}]}`)
	t.Setenv("MODERATION_LEXICON", good)
	if _, err := ReloadLexicon(); err != nil {
		t.Fatalf("首次加载应成功：%v", err)
	}

	// 把文件写坏：加载失败必须保留上一份可用词表，审核不能被关掉。
	t.Setenv("MODERATION_LEXICON", filepath.Join(t.TempDir(), "missing.json"))
	l, err := ReloadLexicon()
	if err == nil {
		t.Fatal("文件缺失时应返回错误")
	}
	if l.Error == "" || !strings.Contains(l.Error, "仍在使用上一份可用词表") {
		t.Fatalf("失败状态应明确说明仍在使用上一份词表，实际 %q", l.Error)
	}
	if l.Version != "good" {
		t.Fatalf("应沿用上一份词表版本 good，实际 %q", l.Version)
	}
	if ok, _ := ModerateText("裸聊", SceneMessage); ok {
		t.Fatal("加载失败后旧规则必须仍然生效（否则等于静默关闭审核）")
	}

	// JSON 语法错误同样是「保留旧词表」而不是「清空」。
	bad := writeLexicon(t, `{"version":"broken","entries":[`)
	t.Setenv("MODERATION_LEXICON", bad)
	if _, err := ReloadLexicon(); err == nil {
		t.Fatal("JSON 非法时应返回错误")
	}
	if ok, _ := ModerateText("裸聊", SceneMessage); ok {
		t.Fatal("JSON 解析失败后旧规则必须仍然生效")
	}
}

func TestLexiconValidationRejectsDangerousConfigs(t *testing.T) {
	resetLex(t)
	cases := []struct{ name, body, want string }{
		{"缺版本", `{"entries":[{"keyword":"a","category":"c"}]}`, "version"},
		{"空词表", `{"version":"v1","entries":[]}`, "等于关闭审核"},
		{"空关键词", `{"version":"v1","entries":[{"keyword":"  ","category":"c"}]}`, "空的 keyword"},
		{"纯标点关键词", `{"version":"v1","entries":[{"keyword":"!!!","category":"c"}]}`, "归一化后为空"},
		{"非法 mode", `{"version":"v1","entries":[{"keyword":"a","mode":"warn"}]}`, "非法"},
		{"危机词不允许 shadow", `{"version":"v1","entries":[{"keyword":"a"}],"crisis":[{"keyword":"自杀","mode":"shadow"}]}`, "不允许 shadow"},
		{"重复词条", `{"version":"v1","entries":[{"keyword":"a"},{"keyword":"a"}]}`, "重复"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			path := writeLexicon(t, c.body)
			t.Setenv("MODERATION_LEXICON", path)
			_, err := ReloadLexicon()
			if err == nil {
				t.Fatalf("%s 应被拒绝", c.name)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("错误信息应包含 %q，实际 %q", c.want, err.Error())
			}
			// 被拒绝的配置同样不能关掉审核。
			if ok, _ := ModerateText("裸聊", SceneMessage); ok {
				t.Fatalf("%s 被拒绝后旧规则必须仍然生效", c.name)
			}
		})
	}
}

func TestShadowRuleRecordsButDoesNotBlock(t *testing.T) {
	resetLex(t)
	path := writeLexicon(t, `{
	  "version": "shadow-test",
	  "entries": [
	    {"keyword": "裸聊", "category": "涉黄低俗", "mode": "block"},
	    {"keyword": "试穿黑话", "category": "观察中", "mode": "shadow"}
	  ]
	}`)
	t.Setenv("MODERATION_LEXICON", path)
	t.Setenv("MODERATION_PROVIDER", "local")
	if _, err := ReloadLexicon(); err != nil {
		t.Fatalf("加载失败：%v", err)
	}

	// shadow 命中：放行（不拦截），但计数与指纹要留下，供运营评估误杀。
	if ok, reason := ModerateText("这里 试穿 黑话 出现了", SceneMessage); !ok {
		t.Fatalf("shadow 规则不得拦截，实际被拦：%s", reason)
	}
	st := ModerationState()
	if st.ShadowHits != 1 || st.BlockHits != 0 {
		t.Fatalf("计数异常：shadow=%d block=%d", st.ShadowHits, st.BlockHits)
	}
	if st.ShadowRules != 1 {
		t.Fatalf("shadow 规则数应为 1，实际 %d", st.ShadowRules)
	}
	if len(st.RecentShadow) != 1 {
		t.Fatalf("应记录一条 shadow 命中，实际 %d", len(st.RecentShadow))
	}
	hit := st.RecentShadow[0]
	if hit.Keyword != "试穿黑话" || hit.Category != "观察中" || hit.Scene != SceneMessage {
		t.Fatalf("shadow 命中详情异常：%+v", hit)
	}
	if hit.Fingerprint == "" || len(hit.Fingerprint) != 12 {
		t.Fatalf("应保存 12 位原文指纹，实际 %q", hit.Fingerprint)
	}
	// 关键：shadow 记录不能留下原文（最小必要留存）。
	raw, _ := json.Marshal(hit)
	if strings.Contains(string(raw), "出现了") {
		t.Fatalf("shadow 记录泄露原文：%s", raw)
	}

	// block 规则仍然照常拦截，且计数分开统计。
	if ok, _ := ModerateText("裸聊", SceneMessage); ok {
		t.Fatal("block 规则应拦截")
	}
	st = ModerationState()
	if st.BlockHits != 1 || st.ShadowHits != 1 {
		t.Fatalf("block 计数异常：block=%d shadow=%d", st.BlockHits, st.ShadowHits)
	}
}

func TestShadowRingIsBounded(t *testing.T) {
	resetLex(t)
	path := writeLexicon(t, `{"version":"ring","entries":[{"keyword":"观察词","category":"观察中","mode":"shadow"}]}`)
	t.Setenv("MODERATION_LEXICON", path)
	t.Setenv("MODERATION_PROVIDER", "local")
	if _, err := ReloadLexicon(); err != nil {
		t.Fatalf("加载失败：%v", err)
	}
	for i := 0; i < shadowRingSize+15; i++ {
		ModerateText("观察词"+strings.Repeat("啊", i%3), SceneMessage)
	}
	st := ModerationState()
	if st.ShadowHits != uint64(shadowRingSize+15) {
		t.Fatalf("计数应完整累加，实际 %d", st.ShadowHits)
	}
	if len(st.RecentShadow) != shadowRingSize {
		t.Fatalf("环形缓冲应有界（%d），实际 %d", shadowRingSize, len(st.RecentShadow))
	}
}

func TestSceneScopedRules(t *testing.T) {
	resetLex(t)
	path := writeLexicon(t, `{
	  "version": "scene-test",
	  "entries": [
	    {"keyword": "只在消息拦", "category": "C1", "scene": "message"},
	    {"keyword": "全场景拦", "category": "C2"}
	  ]
	}`)
	t.Setenv("MODERATION_LEXICON", path)
	t.Setenv("MODERATION_PROVIDER", "local")
	if _, err := ReloadLexicon(); err != nil {
		t.Fatalf("加载失败：%v", err)
	}

	if ok, _ := ModerateText("只在消息拦", SceneMessage); ok {
		t.Fatal("scene=message 的词应在消息场景生效")
	}
	if ok, _ := ModerateText("只在消息拦", SceneReview); !ok {
		t.Fatal("scene=message 的词不应在评价场景生效")
	}
	if ok, _ := ModerateText("全场景拦", SceneReview); ok {
		t.Fatal("未声明 scene 的词应对所有场景生效")
	}
	// 调用方没声明场景时，带 scene 的词条也必须生效——漏传 scene 只能更严，不能漏拦。
	if ok, _ := ModerateText("只在消息拦"); ok {
		t.Fatal("调用方未声明场景时，带 scene 的词条仍应生效（宁可更严）")
	}
}

func TestReloadPicksUpNewRules(t *testing.T) {
	resetLex(t)
	path := writeLexicon(t, `{"version":"v1","entries":[{"keyword":"裸聊","category":"涉黄低俗"}]}`)
	t.Setenv("MODERATION_LEXICON", path)
	t.Setenv("MODERATION_PROVIDER", "local")
	if _, err := ReloadLexicon(); err != nil {
		t.Fatalf("加载失败：%v", err)
	}
	if ok, _ := ModerateText("新增黑话", SceneMessage); !ok {
		t.Fatal("v1 词表不应拦「新增黑话」")
	}

	// 运营改完文件、管理端触发 reload：不重启也要生效。
	body := `{"version":"v2","entries":[{"keyword":"裸聊","category":"涉黄低俗"},{"keyword":"新增黑话","category":"观察后转正"}]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("改写词表失败：%v", err)
	}
	l, err := ReloadLexicon()
	if err != nil {
		t.Fatalf("重载失败：%v", err)
	}
	if l.Version != "v2" {
		t.Fatalf("版本应更新为 v2，实际 %q", l.Version)
	}
	if ok, _ := ModerateText("新增 黑话", SceneMessage); ok {
		t.Fatal("重载后新词条应立即生效")
	}
	if stamp := LexiconStamp(); !strings.HasPrefix(stamp, "v2@") {
		t.Fatalf("版本戳应反映新词表，实际 %q", stamp)
	}
}

func TestParseLexiconPrecheck(t *testing.T) {
	if _, err := ParseLexicon([]byte(`{"version":"ok","entries":[{"keyword":"a"}]}`)); err != nil {
		t.Fatalf("合法词表预检应通过：%v", err)
	}
	if _, err := ParseLexicon([]byte(`{"version":"bad","entries":[]}`)); err == nil {
		t.Fatal("空词表预检应失败")
	}
	if _, err := ParseLexicon([]byte(`not-json`)); err == nil {
		t.Fatal("非法 JSON 预检应失败")
	}
}

func TestDenyFollowNarrowsFalsePositive(t *testing.T) {
	resetLex(t)
	path := writeLexicon(t, `{
	  "version": "deny",
	  "entries": [{"keyword": "加V", "category": "站外引流", "deny_follow": "领"}]
	}`)
	t.Setenv("MODERATION_LEXICON", path)
	t.Setenv("MODERATION_PROVIDER", "local")
	if _, err := ReloadLexicon(); err != nil {
		t.Fatalf("加载失败：%v", err)
	}
	if ok, _ := ModerateText("参加V领衬衫", SceneMessage); !ok {
		t.Fatal("deny_follow=领 时「参加V领」不应命中")
	}
	if ok, _ := ModerateText("加V聊", SceneMessage); ok {
		t.Fatal("deny_follow 不应影响真正的「加V」")
	}
}
