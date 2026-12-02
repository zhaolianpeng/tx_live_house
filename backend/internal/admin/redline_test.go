package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 红线对照表的价值在于「每条被删掉的东西都有替代」。
// 所以测试不查文案，查完整性：14 条一行不少、每条都有实现位置、
// 且最容易「删了就算」的功能必须指向真实替代模块。
func TestRedlineTableCoversEveryRemovedFeature(t *testing.T) {
	s := New()
	mux := http.NewServeMux()
	s.Register(mux)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/redline", nil)
	req.Header.Set("X-Gateway", "1")
	req.Header.Set("X-User-ID", "usr_admin")
	req.Header.Set("X-User-Role", "admin")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("want 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var env struct {
		Data struct {
			Rows  []redlineRow `json:"rows"`
			Total int          `json:"total"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("invalid envelope: %v", err)
	}
	if env.Data.Total != 14 || len(env.Data.Rows) != 14 {
		t.Fatalf("红线表应为 14 行，got total=%d rows=%d", env.Data.Total, len(env.Data.Rows))
	}
	byItem := map[string]redlineRow{}
	for _, r := range env.Data.Rows {
		if r.Replacement == "" {
			t.Fatalf("每一条都必须给出替代实现: %+v", r)
		}
		if len(r.Endpoints) == 0 && len(r.Controls) == 0 {
			t.Fatalf("替代实现必须可验证（接口或控制点）: %+v", r)
		}
		byItem[r.Item] = r
	}
	// 三条「删掉就完事」的功能必须有实质替代，否则等于用户什么都没得到。
	if r, ok := byItem["赌博类游戏、抽奖"]; !ok || len(r.Endpoints) == 0 {
		t.Fatalf("抽奖必须有替代实现（确定性权益券）: %+v", r)
	}
	if r, ok := byItem["邀请返现 / 多级佣金"]; !ok || len(r.Endpoints) == 0 {
		t.Fatalf("邀请返现必须有替代实现（单层邀请 + 券）: %+v", r)
	}
	if r, ok := byItem["用户/主播双向提现、资金池"]; !ok || len(r.Endpoints) == 0 {
		t.Fatalf("提现必须有替代实现（余额原路退 + 对公结算单）: %+v", r)
	}
	if r, ok := byItem["可回放的私密录屏"]; !ok || len(r.Endpoints) == 0 {
		t.Fatalf("录屏必须有替代实现（元数据服务回顾）: %+v", r)
	}
	if r, ok := byItem["未审核图片进入公开域"]; !ok || len(r.Endpoints) == 0 {
		t.Fatalf("图片红线必须有私有域 + 人工审核的替代实现: %+v", r)
	}
	if r, ok := byItem["热度榜单、收藏数驱动的推荐"]; !ok ||
		!strings.Contains(r.Replacement, "不按消费额/收藏数/外貌/性别") {
		t.Fatalf("需求推荐必须声明不使用消费/收藏/外貌/性别: %+v", r)
	}
}
