package user

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"liveplatform/internal/shared"
)

// v3.20：管理员 id 清单只给内部服务用 —— 它是「往谁的信箱投告警」的依据，
// 泄露出去等于告诉外部「哪个账号值得定向钓鱼」。
func TestInternalAdminsListsOnlyActiveAdmins(t *testing.T) {
	svc, mux := testService(t)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/internal/users/admins", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("无内部令牌应 403，实际 %d", rec.Code)
	}

	fetch := func() (code int, raw string, ids []string) {
		req := httptest.NewRequest(http.MethodGet, "/internal/users/admins", nil)
		req.Header.Set("X-Internal-Token", shared.InternalToken())
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var env struct {
			Data struct {
				Items []struct {
					ID string `json:"id"`
				} `json:"items"`
			} `json:"data"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &env)
		for _, it := range env.Data.Items {
			ids = append(ids, it.ID)
		}
		return rec.Code, rec.Body.String(), ids
	}

	code, raw, ids := fetch()
	if code != http.StatusOK {
		t.Fatalf("内部调用应成功，实际 %d：%s", code, raw)
	}
	// v3.47 起种子含两名管理员（usr_admin、usr_admin2）——双人复核的物理前提。
	if len(ids) != 2 || ids[0] != "usr_admin" || ids[1] != "usr_admin2" {
		t.Fatalf("应包含两名管理员账号，实际 %v", ids)
	}
	// 演示用户与服务者不是管理员，不能被广播打扰；手机号/姓名也不该出现在响应里。
	if strings.Contains(raw, "usr_demo") || strings.Contains(raw, "usr_provider_demo") {
		t.Fatalf("非管理员不应出现在清单里：%s", raw)
	}
	if strings.Contains(raw, "13800000000") || strings.Contains(raw, "平台管理员") {
		t.Fatalf("清单不应带手机号或姓名：%s", raw)
	}

	// 封禁的管理员不发：他自己都进不了管理端，投进去等于丢进黑洞。
	if _, _, err := svc.users.Mutate("usr_admin", func(u *shared.User) error {
		u.Status = "banned"
		return nil
	}); err != nil {
		t.Fatalf("封禁管理员失败：%v", err)
	}
	if _, _, err := svc.users.Mutate("usr_admin2", func(u *shared.User) error {
		u.Status = "banned"
		return nil
	}); err != nil {
		t.Fatalf("封禁第二管理员失败：%v", err)
	}
	code, raw, ids = fetch()
	if code != http.StatusOK || len(ids) != 0 {
		t.Fatalf("封禁后清单应为空，实际 code=%d ids=%v raw=%s", code, ids, raw)
	}
}
