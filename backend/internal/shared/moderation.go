package shared

// ModerateText 是会话文字消息与评价文本的本地前置规则。
// 只做高风险模式匹配，不替代内容安全厂商识别；命中后一律不投递并交人工复核。
// 生产环境应替换为厂商 SDK + 自研策略中心，并对命中文本做最短必要留存。
//
// v3.2 起规则来源改为「词表」（内置或 MODERATION_LEXICON 外置，见 lexicon.go），
// 匹配前统一做文本归一化（见 textnorm.go），因此 "裸 聊"、"裸\u200b聊"、
// "賭博"、"加 薇 信" 这类变体不再能靠一个空格绕过。
var HighRiskPatterns = []struct {
	Keyword string
	Reason  string
}{
	{"裸聊", "涉黄低俗"}, {"色情", "涉黄低俗"}, {"成人视频", "涉黄低俗"},
	{"黄片", "涉黄低俗"},
	{"性暗示", "涉黄低俗"}, {"私密视频", "涉黄低俗"},
	{"赌博", "赌博引流"}, {"博彩", "赌博引流"}, {"下注", "赌博引流"}, {"私彩", "赌博引流"},
	{"充值返利", "资金违规引流"}, {"提现", "资金违规引流"}, {"刷单", "诈骗诱导"},
	{"加微信", "站外引流"}, {"加V", "站外引流"}, {"私下转账", "站外交易"},
	{"代充", "资金违规引流"}, {"返佣", "多级返佣"},
	// 穿搭垂类：试穿只限外穿服饰，贴身 / 内衣 / 泳装类画面引导一律拦截。
	// 关键词取「画面引导」短语而非单词（如不拦「换这件看看」），避免误伤正常搭配对话。
	{"内衣试穿", "敏感画面引导"}, {"贴身试穿", "敏感画面引导"},
	{"泳装试穿", "敏感画面引导"}, {"只穿内衣", "敏感画面引导"},
	{"情趣内衣", "敏感画面引导"}, {"脱衣服", "敏感画面引导"},
	{"脱光", "敏感画面引导"},
	// 情感垂类：禁止「保证挽回 / 大师代操作」类虚假承诺与诱导性话术。
	{"保证挽回", "情感服务虚假承诺"}, {"百分百挽回", "情感服务虚假承诺"},
	{"挽回大师", "情感服务虚假承诺"}, {"代聊代操作", "情感服务虚假承诺"},
}

// CrisisPatterns 是危机干预关键词：命中说明用户可能存在自伤 / 自杀风险。
// 与高风险词相反，危机词不拦截消息（求助表达必须送达），而是触发
// 危机工单 + 援助热线推送 + 人工介入，绝不能因「命中规则」一刀切断流。
var CrisisPatterns = []struct {
	Keyword string
	Reason  string
}{
	{"自杀", "自伤自杀风险"}, {"轻生", "自伤自杀风险"}, {"自残", "自伤自杀风险"},
	{"割腕", "自伤自杀风险"}, {"不想活", "自伤自杀风险"}, {"活不下去", "自伤自杀风险"},
	{"结束生命", "自伤自杀风险"}, {"安眠药", "药物滥用风险"},
}

// ModerateText 是内容审核的统一入口（v2.6 起可插拔，v3.2 起抗变体绕过）：
//  1. 危机表达短路放行 —— 求助必须送达，任何审核通道故障都不得拦截；
//  2. 本地高风险规则命中即拒绝（离线可用、零依赖）；
//  3. MODERATION_PROVIDER=http 时再调厂商 API 二次判定，失败按
//     MODERATION_FAIL_MODE 决定拒绝（closed，默认）还是放行（open，仅内部演示）。
//
// 生产环境应保持 closed 并配合厂商 SDK / 策略中心，对命中文本做最短必要留存。
func ModerateText(text string, scene ...string) (allowed bool, reason string) {
	s := ""
	if len(scene) > 0 {
		s = scene[0]
	}
	return ModerateTextIn(s, text)
}

// ModerateTextIn 是带场景的审核入口。scene 让同一份词表可以按场景生效
// （消息 / 评价 / 资料 / 小结…），避免「为消息拦的词误伤评价」这类问题；
// scene 传空表示不区分场景，此时所有词条一律生效。
func ModerateTextIn(scene, text string) (allowed bool, reason string) {
	norm := NormalizeForMatch(text)
	lex := CurrentLexicon()

	// 危机识别优先于一切内容策略：宁可放过一条违规，也不能拦掉求助。
	// 归一化让「自 杀」「自\u200b杀」同样能被识别——漏掉求助的代价远高于误判。
	if e, hit := lex.matchCrisis(norm); hit {
		_ = e
		return true, ""
	}

	if e, hit := lex.matchBlock(scene, norm); hit {
		recordBlock()
		return false, "命中高风险内容规则：" + e.entry.Category + "（" + e.entry.Keyword + "）"
	}

	// shadow 规则只计数不拦截：新词先灰度观察误杀，再转 block。
	if e, hit := lex.matchShadow(scene, norm); hit {
		recordShadow(e, scene, text)
	}

	if ModerationProvider() == "local" {
		return true, ""
	}
	return moderateRemote(text)
}

// moderateLocal 保留为「只跑本地规则」的入口（测试与内部工具使用）。
func moderateLocal(text string) (allowed bool, reason string) {
	return moderateLocalIn("", text)
}

// moderateLocalIn 只做本地规则匹配，不触发厂商通道。
func moderateLocalIn(scene, text string) (allowed bool, reason string) {
	norm := NormalizeForMatch(text)
	lex := CurrentLexicon()
	if e, hit := lex.matchBlock(scene, norm); hit {
		return false, "命中高风险内容规则：" + e.entry.Category + "（" + e.entry.Keyword + "）"
	}
	return true, ""
}

// CrisisText 识别自伤 / 自杀风险表达。命中时消息仍正常投递，由会话层
// 触发危机干预链路（工单 + 热线 + 人工介入），不做拦截或断流。
func CrisisText(text string) (hit bool, reason string) {
	if e, ok := CurrentLexicon().matchCrisis(NormalizeForMatch(text)); ok {
		return true, e.entry.Category + "（" + e.entry.Keyword + "）"
	}
	return false, ""
}
