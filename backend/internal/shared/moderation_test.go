package shared

import (
	"strings"
	"testing"
)

// 文字消息与评价文本的前置规则：正常咨询内容必须放行，高风险模式必须命中并给出原因。
func TestModerateTextAllowsNormalConsultation(t *testing.T) {
	allowed := []string{
		"老师好，这道题的第二步能再讲一下吗？",
		"Please explain the difference between these two tenses.",
		"我想预约下周一的口语陪练，30 分钟",
		"训练动作已经按你说的调整了，谢谢",
	}
	for _, text := range allowed {
		ok, reason := ModerateText(text)
		if !ok || reason != "" {
			t.Fatalf("normal text should be allowed: %q -> allowed=%v reason=%q", text, ok, reason)
		}
	}
}

func TestModerateTextBlocksHighRiskPatterns(t *testing.T) {
	for _, p := range HighRiskPatterns {
		text := "我们换个地方聊吧，" + p.Keyword
		ok, reason := ModerateText(text)
		if ok {
			t.Fatalf("keyword %q must be blocked", p.Keyword)
		}
		if !strings.Contains(reason, p.Reason) || !strings.Contains(reason, p.Keyword) {
			t.Fatalf("reason should carry category and keyword, got %q", reason)
		}
	}
}

func TestModerateTextIsCaseInsensitiveForLatinPatterns(t *testing.T) {
	ok, reason := ModerateText("add me on 加v please")
	if ok || !strings.Contains(reason, "站外引流") {
		t.Fatalf("case-insensitive match failed: allowed=%v reason=%q", ok, reason)
	}
}

func TestModerateTextEmptyOrWhitespaceIsAllowed(t *testing.T) {
	for _, text := range []string{"", "   ", "\n\t"} {
		if ok, _ := ModerateText(text); !ok {
			t.Fatalf("empty text should not trip a rule: %q", text)
		}
	}
}

// v2 垂类：穿搭场景的正常试穿 / 换搭对话必须放行，敏感画面引导必须拦截。
func TestModerateTextStylingVertical(t *testing.T) {
	allowed := []string{
		"这件外套换上给我看看效果，腰带系高一点",
		"把外套脱了换这件试试，颜色更衬你",
		"我想预约周末的试穿反馈，帮我看两套通勤搭配",
	}
	for _, text := range allowed {
		if ok, reason := ModerateText(text); !ok {
			t.Fatalf("normal styling text must pass: %q -> %q", text, reason)
		}
	}
	for _, kw := range []string{"内衣试穿", "贴身试穿", "泳装试穿", "只穿内衣", "情趣内衣", "脱衣服", "脱光"} {
		if ok, _ := ModerateText("要不要" + kw + "给你看"); ok {
			t.Fatalf("styling boundary keyword must be blocked: %q", kw)
		}
	}
}

// v2 垂类：情感场景的虚假承诺话术必须拦截（保证挽回 / 代聊代操作类）。
func TestModerateTextEmotionFalsePromise(t *testing.T) {
	for _, text := range []string{
		"我们能保证挽回，先升级服务", "百分百挽回，不成功退你",
		"挽回大师一对一指导", "你把账号给我，我们代聊代操作",
	} {
		if ok, _ := ModerateText(text); ok {
			t.Fatalf("false-promise text must be blocked: %q", text)
		}
	}
}

// 危机词识别：命中不代表违规，必须交给危机干预链路而不是拦截。
func TestCrisisTextDetection(t *testing.T) {
	for _, text := range []string{
		"我最近总想自杀", "感觉活不下去了", "昨晚差点割腕",
		"我不想活了", "她提到了轻生", "吃了一整瓶安眠药",
	} {
		hit, reason := CrisisText(text)
		if !hit || reason == "" {
			t.Fatalf("crisis text must be detected: %q", text)
		}
		// 危机表达本身不能被高风险规则拦截，否则求助信息发不出去。
		if ok, _ := ModerateText(text); !ok {
			t.Fatalf("crisis text must not be blocked as high-risk: %q", text)
		}
	}
	for _, text := range []string{
		"今天心情不错", "这周末去爬山", "约了朋友吃饭",
	} {
		if hit, _ := CrisisText(text); hit {
			t.Fatalf("normal text must not be flagged as crisis: %q", text)
		}
	}
}
