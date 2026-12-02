package shared

import (
	"strings"
	"testing"
)

// v3.2：文本归一化必须让「多打一个空格」这种绕过失效，同时不能把正常
// 业务文本一起拦掉——两道防线都要用测试钉住，否则很容易「召回上去了、
// 误杀也上去了」，运营不敢开。

// resetLex 在测试开始前重置词表与计数，并在测试结束时再重置一次。
// 第二次重置很关键：词表是包级单例，若某个测试把 MODERATION_LEXICON 指向
// 临时文件、测试结束后 env 被恢复但词表仍停在临时那份上，后续测试会读到
// 一份它们完全不知情的规则集（表现为「明明有词条却拦不住」的诡异失败）。
func resetLex(t *testing.T) {
	t.Helper()
	ResetModerationForTest()
	t.Cleanup(ResetModerationForTest)
}

func TestNormalizeForMatchStripsSeparatorsAndWideChars(t *testing.T) {
	cases := []struct{ in, want string }{
		{"裸聊", "裸聊"},
		{"裸 聊", "裸聊"},
		{"裸　聊", "裸聊"},      // 全角空格
		{"裸\u200b聊", "裸聊"}, // 零宽空格
		{"裸\u200d聊", "裸聊"}, // 零宽连接符
		{"裸\ufeff聊", "裸聊"}, // BOM
		{"裸-聊", "裸聊"},
		{"裸.聊", "裸聊"},
		{"裸*聊", "裸聊"},
		{"裸😀聊", "裸聊"}, // emoji 注入
		{"裸\n聊", "裸聊"},
		{"ＢＯ彩", "bo彩"}, // 全角 ASCII 转半角
		{"ＶＸ", "vx"},
		{"加 V 信", "加v信"},
		{"iPhone 15 Pro", "iphone15pro"},
		{"", ""},
	}
	for _, c := range cases {
		if got := NormalizeForMatch(c.in); got != c.want {
			t.Fatalf("NormalizeForMatch(%q) = %q，期望 %q", c.in, got, c.want)
		}
	}
}

func TestNormalizeForMatchFoldsTraditionalAndHomophone(t *testing.T) {
	cases := []struct{ in, want string }{
		{"賭博", "赌博"},
		{"賭 博", "赌博"},
		{"澀情", "涩情"}, // 繁体在 fold 后仍是「涩」，再由谐音表转「色」
		{"涩情", "色情"},
		{"黃片", "黄片"},
		{"簧片", "黄片"},
		{"搏彩", "博彩"},
		{"加薇信", "加微信"},
		{"加威信", "加微信"},
		{"視訊", "视频"}, // 词组级折叠：视讯 → 视频
		{"視 訊", "视频"},
	}
	for _, c := range cases {
		if got := NormalizeForMatch(c.in); got != c.want {
			t.Fatalf("NormalizeForMatch(%q) = %q，期望 %q", c.in, got, c.want)
		}
	}
}

func TestNormalizeForMatchIsIdempotent(t *testing.T) {
	for _, s := range []string{"裸 聊", "賭\u200b博", "加 薇 信", "視訊", "iPhone 15"} {
		once := NormalizeForMatch(s)
		if twice := NormalizeForMatch(once); twice != once {
			t.Fatalf("归一化不幂等：%q → %q → %q", s, once, twice)
		}
	}
}

func TestModerateBlocksSeparatorInjection(t *testing.T) {
	resetLex(t)
	t.Setenv("MODERATION_PROVIDER", "local")

	// 这些在 v3.1 之前全部漏过——多打一个字符就能绕过全量抽检。
	blocked := []string{
		"裸 聊",
		"裸\u200b聊",
		"裸　聊",
		"裸-聊",
		"裸😀聊",
		"賭 博",
		"涩情内容",
		"加 薇 信 聊",
		"加VX",
		"我想博彩",
		"簧片资源",
	}
	for _, text := range blocked {
		allowed, _ := ModerateText(text, SceneMessage)
		if allowed {
			t.Fatalf("%q 应被拦截（变体绕过）", text)
		}
	}
}

func TestModerateStillAllowsNormalBusinessText(t *testing.T) {
	resetLex(t)
	t.Setenv("MODERATION_PROVIDER", "local")

	// 归一化会提升召回，必须同时钉住这些「看起来像但实际正常」的文本：
	// 这条测试的意义不比上面那条小——误杀会让运营不敢加词。
	allowed := []string{
		"这件衬衫的V领很显瘦，参加V领衬衫搭配活动", // 「加V」的 deny_follow=领
		"请注意查收，下注意安全",           // 「下注」的 deny_follow=意
		"这件外套体现了我想要的风格",         // 与「提现」无关
		"帮我看看这套搭配的颜色",
		"明天面试，想穿得正式一点",
		"最近感情里有点困扰，想聊聊",
		"我想了解一下你们的服务类目和价格",
	}
	for _, text := range allowed {
		if ok, reason := ModerateText(text, SceneMessage); !ok {
			t.Fatalf("%q 被误拦：%s", text, reason)
		}
	}
}

func TestCrisisTextSurvivesObfuscation(t *testing.T) {
	resetLex(t)
	// 危机词漏识别的代价比误杀更高：求助被当普通消息，关怀链路整条不触发。
	// 因此危机识别与 block 判定同样走归一化。
	for _, text := range []string{"自 杀", "自\u200b杀", "我不想活了", "轻 生", "割腕"} {
		hit, _ := CrisisText(text)
		if !hit {
			t.Fatalf("%q 应识别为危机表达", text)
		}
	}
	// 危机表达仍必须放行（不能被审核拦掉）。
	for _, text := range []string{"我最近总想自杀", "真的活不下去"} {
		if ok, reason := ModerateText(text, SceneMessage); !ok {
			t.Fatalf("危机表达必须放行，%q 被拦：%s", text, reason)
		}
	}
}

func TestModerateReasonCarriesKeywordAndLexiconVersion(t *testing.T) {
	resetLex(t)
	t.Setenv("MODERATION_PROVIDER", "local")
	_, reason := ModerateText("裸 聊", SceneMessage)
	if !strings.Contains(reason, "涉黄低俗") || !strings.Contains(reason, "裸聊") {
		t.Fatalf("拦截原因应含类目与命中词，实际 %q", reason)
	}
	if LexiconStamp() == "" {
		t.Fatal("词表版本戳不能为空（审计要能回答按哪版规则拦的）")
	}
}
