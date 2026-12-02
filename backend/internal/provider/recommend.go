package provider

import (
	"net/http"
	"sort"
	"strings"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.32 按需求推荐顾问
//
// 竞品的常见入口是「描述你的困扰 → 推荐 1~3 位咨询师」。本项目已有搜索/筛选/
// 排序，但没有需求侧匹配。这里补的是结构化、可解释的推荐，不使用消费金额、
// 收藏数、外貌或性别，也不做心理诊断。
//
// 分数刻意让「需求匹配」压过「人气」：一个主题命中 30 分，而评分与累计次数
// 合计最多 15 分，避免榜单化把用户推向同一批热门服务者。
// ---------------------------------------------------------------------------

type recommendIn struct {
	Category           string   `json:"category"`
	NeedText           string   `json:"need_text"`
	Topics             []string `json:"topics"`
	Mood               int      `json:"mood"`
	WardrobeCategories []string `json:"wardrobe_categories"`
	Limit              int      `json:"limit"`
}

// topicKeywords 是受控需求主题 → 关键词表。关键词只用于匹配服务者自述与已审案例，
// 不落库、不回显原文；词表之外的内容不参与打分。
var topicKeywords = map[string][]string{
	"sleep":    {"睡眠", "睡不着", "失眠", "入睡"},
	"stress":   {"压力", "焦虑", "紧张", "情绪", "低落"},
	"loss":     {"分手", "失恋", "告别", "丧亲"},
	"family":   {"父母", "家人", "家庭", "亲子"},
	"commute":  {"通勤", "上班", "职场", "商务"},
	"date":     {"约会", "见面", "相亲"},
	"shape":    {"体型", "显瘦", "修饰", "身材"},
	"basic":    {"基础款", "白衬衫", "牛仔", "百搭"},
	"occasion": {"场合", "正式", "面试", "婚礼"},
	"conflict": {"吵架", "冲突", "沟通", "争执"},
	"marriage": {"婚姻", "夫妻", "结婚", "离婚"},
	"dating":   {"恋爱", "男友", "女友", "伴侣"},
}

var topicNames = map[string]string{
	"sleep": "睡眠困扰", "stress": "情绪压力", "loss": "告别与失恋", "family": "家庭关系",
	"commute": "通勤着装", "date": "约会着装", "shape": "体型修饰", "basic": "基础款搭配",
	"occasion": "场合着装", "conflict": "沟通冲突", "marriage": "婚姻关系", "dating": "恋爱关系",
}

var categoryTopics = map[string][]string{
	"emotion":  {"sleep", "stress", "loss", "family"},
	"relation": {"conflict", "marriage", "dating", "family"},
	"styling":  {"commute", "date", "shape", "basic", "occasion"},
}

// 衣橱类目先折叠成受控主题，避免把用户上传的具体衣物文本带进推荐。
var wardrobeTopics = map[string]string{
	"top": "basic", "bottom": "basic", "dress": "occasion",
	"outerwear": "commute", "shoes": "commute", "accessory": "occasion",
}

type recommendResult struct {
	Provider shared.Provider `json:"provider"`
	Score    int             `json:"score"`
	Reasons  []string        `json:"reasons"`
}

func normalizeNeed(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), ""))
}

func textMatches(text string, topic string) bool {
	t := normalizeNeed(text)
	for _, kw := range topicKeywords[topic] {
		if t != "" && strings.Contains(t, normalizeNeed(kw)) {
			return true
		}
	}
	return false
}

// rankProviders 纯函数，便于直接喂数据做单测，不需要起 HTTP 也不需要时钟。
func rankProviders(all []shared.Provider, portfolios []shared.Portfolio, in recommendIn) []recommendResult {
	out := make([]recommendResult, 0, len(all))
	for _, p := range all {
		if p.ReviewStatus != "approved" || p.Category != in.Category {
			continue
		}
		profileText := p.DisplayName + " " + p.Bio + " " + p.Category
		score, reasons := 0, []string{}
		for _, topic := range in.Topics {
			if textMatches(profileText, topic) {
				score += 30
				reasons = append(reasons, "专长匹配："+topicNames[topic])
			}
		}
		// 已审案例本身就是可解释的专长证据：即使简介没写，也应参与匹配。
		portfolioText := ""
		for _, pf := range portfolios {
			if pf.ProviderID == p.ID && pf.State == "approved" {
				portfolioText += " " + pf.Title + " " + pf.Summary + " " + strings.Join(pf.Tags, " ")
			}
		}
		for _, topic := range in.Topics {
			if textMatches(portfolioText, topic) {
				score += 10
				reasons = append(reasons, "已审案例匹配："+topicNames[topic])
				break
			}
		}
		if p.Rating >= 4.8 {
			score += 10
			reasons = append(reasons, "评分 4.8 以上")
		} else if p.Rating > 0 {
			score += int(p.Rating)
		}
		if p.TotalSessions >= 100 {
			score += 5
		} else {
			score += p.TotalSessions / 20
		}
		if p.Online {
			score += 3
			reasons = append(reasons, "档案在线")
		}
		reasons = append(reasons, "资质已审核")
		out = append(out, recommendResult{Provider: p, Score: score, Reasons: reasons})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		if out[i].Provider.Rating != out[j].Provider.Rating {
			return out[i].Provider.Rating > out[j].Provider.Rating
		}
		return out[i].Provider.ID < out[j].Provider.ID
	})
	return out
}

func (s *Service) recommend(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	var in recommendIn
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	allowed, ok := categoryTopics[in.Category]
	if !ok {
		shared.Fail(w, r, http.StatusBadRequest, "类目需为 styling / emotion / relation")
		return
	}
	if len([]rune(in.NeedText)) > 200 {
		shared.Fail(w, r, http.StatusBadRequest, "需求描述不得超过 200 字")
		return
	}
	if allowedText, reason := shared.ModerateText(in.NeedText, shared.SceneRecommend); !allowedText {
		shared.Fail(w, r, http.StatusBadRequest, "需求描述未通过内容安全："+reason)
		return
	}
	validTopic := map[string]bool{}
	for _, t := range allowed {
		validTopic[t] = true
	}
	topics := make([]string, 0, len(allowed))
	seen := map[string]bool{}
	for _, t := range append([]string{}, in.Topics...) {
		if !validTopic[t] {
			shared.Fail(w, r, http.StatusBadRequest, "主题不在该类目允许范围内："+t)
			return
		}
		if !seen[t] {
			seen[t] = true
			topics = append(topics, t)
		}
	}
	// 用户在描述里自己写出的关键词也纳入受控主题匹配；词表之外一律忽略。
	for _, t := range allowed {
		if seen[t] || !textMatches(in.NeedText, t) {
			continue
		}
		seen[t] = true
		topics = append(topics, t)
	}
	if in.Category == "styling" {
		for _, c := range in.WardrobeCategories {
			t, ok := wardrobeTopics[c]
			if !ok {
				shared.Fail(w, r, http.StatusBadRequest, "衣橱类目不在受控清单内："+c)
				return
			}
			if !seen[t] {
				seen[t] = true
				topics = append(topics, t)
			}
		}
	} else if len(in.WardrobeCategories) > 0 {
		shared.Fail(w, r, http.StatusBadRequest, "仅穿搭顾问支持衣橱类目")
		return
	}
	if in.Mood < 0 || in.Mood > 5 {
		shared.Fail(w, r, http.StatusBadRequest, "情绪自评需为 1~5，0 表示不填写")
		return
	}
	limit := in.Limit
	if limit <= 0 || limit > 3 {
		limit = 3
	}
	results := rankProviders(s.providers.List(), s.portfolios.List(), recommendIn{
		Category: in.Category, Topics: topics,
	})
	if len(results) > limit {
		results = results[:limit]
	}
	compliance := map[string]any{
		"ranking_basis":           "类目 + 受控需求主题 + 评分 + 已审核案例 + 档案在线",
		"no_consumption_ranking":  true,
		"no_favorites_in_ranking": true,
		"no_appearance_or_gender": true,
		"non_medical":             true,
	}
	resp := map[string]any{
		"items": results, "total": len(results), "topics": topics,
		"compliance": compliance,
	}
	if in.Mood > 0 && in.Mood <= 2 {
		resp["care"] = map[string]any{
			"hotline": "12356",
			"message": "如果此刻感到难以承受，可以拨打 12356 心理援助热线；推荐结果不构成诊断。",
		}
	}
	shared.OK(w, r, resp)
}
