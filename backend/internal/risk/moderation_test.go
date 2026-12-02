package risk

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"liveplatform/internal/shared"
)

// v3.2：shadow 命中聚合端点。
// 这些端点是「跨服务可见性」的唯一来源，因此既要能累加，也要守住鉴权边界——
// 开放给外部等于把内容安全的观察数据（含指纹）暴露出去。

func postShadow(t *testing.T, s *Service, internal bool, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/internal/moderation/shadow-hit", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if internal {
		req.Header.Set("X-Internal-Token", shared.InternalToken())
	}
	rec := httptest.NewRecorder()
	s.appendShadowHit(rec, req)
	return rec
}

func TestShadowHitAggregatesAcrossServices(t *testing.T) {
	s := New()
	for _, b := range []string{
		`{"keyword":"留个联系方式","category":"站外引流","scene":"booking","source":"file","fingerprint":"aaaaaaaaaaaa","length":12}`,
		`{"keyword":"留个联系方式","category":"站外引流","scene":"message","source":"file","fingerprint":"bbbbbbbbbbbb","length":8}`,
		`{"keyword":"线下见面","category":"线下接触风险","scene":"message","source":"file","fingerprint":"cccccccccccc","length":6}`,
	} {
		rec := postShadow(t, s, true, b)
		if rec.Code != http.StatusOK {
			t.Fatalf("上报应成功，实际 %d：%s", rec.Code, rec.Body.String())
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/risk/moderation/shadow", nil)
	req.Header.Set("X-Gateway", "1")
	req.Header.Set("X-User-ID", "usr_admin")
	req.Header.Set("X-User-Role", "admin")
	rec := httptest.NewRecorder()
	s.moderationShadow(rec, req)
	data := decodeEnvelope(t, rec)

	if data["total"].(float64) != 3 {
		t.Fatalf("总数应为 3，实际 %v", data["total"])
	}
	byKeyword := data["by_keyword"].(map[string]any)
	if byKeyword["留个联系方式"].(float64) != 2 || byKeyword["线下见面"].(float64) != 1 {
		t.Fatalf("按关键词聚合异常：%+v", byKeyword)
	}
	byScene := data["by_scene"].(map[string]any)
	if byScene["message"].(float64) != 2 || byScene["booking"].(float64) != 1 {
		t.Fatalf("按场景聚合异常：%+v", byScene)
	}
	recent := data["recent"].([]any)
	if len(recent) != 3 {
		t.Fatalf("最近命中应有 3 条，实际 %d", len(recent))
	}
	// 聚合视图不能带用户原文：关键词是规则词，可以留；原文只能有指纹。
	// 这里逐条校验字段集合，防止以后有人图省事把 content 塞进 ShadowHit。
	for _, item := range recent {
		m := item.(map[string]any)
		for k := range m {
			switch k {
			case "keyword", "category", "scene", "source", "at", "fingerprint", "length":
			default:
				t.Fatalf("shadow 记录出现了不该有的字段 %q：%s", k, mustJSONForTest(m))
			}
		}
		if m["fingerprint"] == "" || m["fingerprint"] == nil {
			t.Fatalf("缺少指纹：%s", mustJSONForTest(m))
		}
	}
}

func TestShadowHitRejectsExternalCallers(t *testing.T) {
	s := New()
	rec := postShadow(t, s, false, `{"keyword":"x"}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("无内部令牌应 403，实际 %d", rec.Code)
	}
}

func TestShadowAggregateRequiresAdmin(t *testing.T) {
	s := New()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/risk/moderation/shadow", nil)
	req.Header.Set("X-Gateway", "1")
	req.Header.Set("X-User-ID", "usr_1")
	req.Header.Set("X-User-Role", "user")
	rec := httptest.NewRecorder()
	s.moderationShadow(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("非管理员应 403，实际 %d", rec.Code)
	}
}

func TestShadowAggregateEmptyIsArrayNotNull(t *testing.T) {
	s := New()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/risk/moderation/shadow", nil)
	req.Header.Set("X-Internal-Token", shared.InternalToken())
	rec := httptest.NewRecorder()
	s.moderationShadow(rec, req)
	data := decodeEnvelope(t, rec)
	if data["total"].(float64) != 0 {
		t.Fatalf("初始计数应为 0，实际 %v", data["total"])
	}
	if _, ok := data["recent"].([]any); !ok {
		// null 会让前端/脚本多一个分支，这里要求恒为数组。
		t.Fatalf("recent 必须是数组，实际 %T", data["recent"])
	}
}

func TestShadowRecentIsBounded(t *testing.T) {
	s := New()
	for i := 0; i < shadowRecentMax+10; i++ {
		postShadow(t, s, true, `{"keyword":"观察词","category":"观察中","scene":"message","source":"file","fingerprint":"dddddddddddd","length":5}`)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/risk/moderation/shadow", nil)
	req.Header.Set("X-Internal-Token", shared.InternalToken())
	rec := httptest.NewRecorder()
	s.moderationShadow(rec, req)
	data := decodeEnvelope(t, rec)
	if data["total"].(float64) != float64(shadowRecentMax+10) {
		t.Fatalf("总数应完整累加，实际 %v", data["total"])
	}
	if n := len(data["recent"].([]any)); n != shadowRecentMax {
		t.Fatalf("最近命中应有界（%d），实际 %d", shadowRecentMax, n)
	}
}

func TestShadowHitRejectsEmptyKeyword(t *testing.T) {
	s := New()
	rec := postShadow(t, s, true, `{"fingerprint":"x"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("缺 keyword 应 400，实际 %d", rec.Code)
	}
}

func mustJSONForTest(v any) string {
	b, _ := json.Marshal(v)
	return fmt.Sprintf("%s", b)
}

// v3.18：shadow 聚合必须跨重启连续。
//
// 灰度评估的结论是「这批新词上线两周命中多少」——进程重启就把窗口清零的话，
// 每次发布都让评估从头开始，误杀率永远算不出来。所以计数与最近命中都要落库。
func TestShadowAggregateSurvivesRestart(t *testing.T) {
	s := New()
	for i := 0; i < 3; i++ {
		if rec := postShadow(t, s, true,
			`{"keyword":"留个联系方式","category":"站外引流","scene":"message","source":"file","fingerprint":"aaaaaaaaaaaa","length":12}`,
		); rec.Code != http.StatusOK {
			t.Fatalf("上报应成功，实际 %d", rec.Code)
		}
	}
	before := shadowView(t, s)
	if before["total"].(float64) != 3 {
		t.Fatalf("重启前计数应为 3，实际 %v", before["total"])
	}

	// 模拟进程重启：只保留持久化数据，内存里的聚合结构全丢。
	restored := New()
	restored.shadowStore = s.shadowStore
	restored.shadow = newShadowAgg()
	restored.loadShadow()

	after := shadowView(t, restored)
	if after["total"].(float64) != 3 {
		t.Fatalf("重启后计数应保持 3，实际 %v", after["total"])
	}
	if got := after["by_keyword"].(map[string]any)["留个联系方式"].(float64); got != 3 {
		t.Fatalf("按关键词的计数应保持 3，实际 %v", got)
	}
	if n := len(after["recent"].([]any)); n != 3 {
		t.Fatalf("最近命中应保持 3 条，实际 %d", n)
	}
	if after["since"].(string) != before["since"].(string) {
		t.Fatalf("统计起点必须跟数据一起保留（否则时间窗会漂）：%v -> %v", before["since"], after["since"])
	}

	// 继续累加：重启不应该让计数从 0 重新开始。
	if rec := postShadow(t, restored, true,
		`{"keyword":"留个联系方式","scene":"message","source":"file"}`,
	); rec.Code != http.StatusOK {
		t.Fatalf("重启后上报应成功，实际 %d", rec.Code)
	}
	if v := shadowView(t, restored)["total"].(float64); v != 4 {
		t.Fatalf("重启后应继续累加到 4，实际 %v", v)
	}
}

func shadowView(t *testing.T, s *Service) map[string]any {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/risk/moderation/shadow", nil)
	req.Header.Set("X-Gateway", "1")
	req.Header.Set("X-User-ID", "usr_admin")
	req.Header.Set("X-User-Role", "admin")
	rec := httptest.NewRecorder()
	s.moderationShadow(rec, req)
	return decodeEnvelope(t, rec)
}
