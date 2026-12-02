package provider

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestProviderListSearchAndSort(t *testing.T) {
	s := New()
	read := func(url string) []struct {
		ID            string  `json:"id"`
		Rating        float64 `json:"rating"`
		RatePerMinFen int     `json:"rate_per_min_fen"`
	} {
		rec := httptest.NewRecorder()
		s.list(rec, httptest.NewRequest(http.MethodGet, url, nil))
		var env struct {
			Data struct {
				Items []struct {
					ID            string  `json:"id"`
					Rating        float64 `json:"rating"`
					RatePerMinFen int     `json:"rate_per_min_fen"`
				} `json:"items"`
				Total int `json:"total"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatalf("bad response: %v", err)
		}
		return env.Data.Items
	}

	all := read("/api/v1/providers")
	if len(all) != 3 {
		t.Fatalf("only approved providers should be listed, got %d", len(all))
	}
	// 默认按评分降序：4.9 > 4.8 > 4.7。
	if !(all[0].Rating >= all[1].Rating && all[1].Rating >= all[2].Rating) {
		t.Fatalf("default sort should be rating desc: %+v", all)
	}
	cheap := read("/api/v1/providers?sort=price_asc")
	if !(cheap[0].RatePerMinFen <= cheap[1].RatePerMinFen && cheap[1].RatePerMinFen <= cheap[2].RatePerMinFen) {
		t.Fatalf("price_asc sort failed: %+v", cheap)
	}
	styling := read("/api/v1/providers?q=穿搭")
	if len(styling) != 2 {
		t.Fatalf("keyword search should match both styling providers: %+v", styling)
	}
	lin := read("/api/v1/providers?q=林蕙")
	if len(lin) != 1 || lin[0].ID != "prv_001" {
		t.Fatalf("keyword search should match display name: %+v", lin)
	}
	high := read("/api/v1/providers?min_rating=4.85")
	if len(high) != 1 || high[0].ID != "prv_001" {
		t.Fatalf("min_rating filter failed: %+v", high)
	}
	relation := read("/api/v1/providers?category=relation")
	if len(relation) != 1 || relation[0].ID != "prv_004" {
		t.Fatalf("category filter failed: %+v", relation)
	}
}

func TestFavoritesArePrivateAndIdempotent(t *testing.T) {
	s := New()
	first := httptest.NewRecorder()
	s.addFavorite(first, asRole(http.MethodPost, "/api/v1/favorites", "usr_u", "user",
		`{"provider_id":"prv_001"}`))
	if first.Code != http.StatusCreated {
		t.Fatalf("add favorite failed: %s", first.Body.String())
	}
	dup := httptest.NewRecorder()
	s.addFavorite(dup, asRole(http.MethodPost, "/api/v1/favorites", "usr_u", "user",
		`{"provider_id":"prv_001"}`))
	if dup.Code != http.StatusOK || s.favorites.Count() != 1 {
		t.Fatalf("duplicate favorite must be idempotent, got %d count=%d", dup.Code, s.favorites.Count())
	}
	bad := httptest.NewRecorder()
	s.addFavorite(bad, asRole(http.MethodPost, "/api/v1/favorites", "usr_u", "user",
		`{"provider_id":"prv_003"}`))
	if bad.Code != http.StatusNotFound {
		t.Fatalf("pending provider must not be favoritable, got %d", bad.Code)
	}

	mine := httptest.NewRecorder()
	s.listFavorites(mine, asRole(http.MethodGet, "/api/v1/favorites", "usr_u", "user", ""))
	var env struct {
		Data struct {
			Total int `json:"total"`
		} `json:"data"`
	}
	_ = json.Unmarshal(mine.Body.Bytes(), &env)
	if env.Data.Total != 1 {
		t.Fatalf("list should only return own favorites, got %d", env.Data.Total)
	}
	other := httptest.NewRecorder()
	s.listFavorites(other, asRole(http.MethodGet, "/api/v1/favorites", "usr_other", "user", ""))
	var env2 struct {
		Data struct {
			Total int `json:"total"`
		} `json:"data"`
	}
	_ = json.Unmarshal(other.Body.Bytes(), &env2)
	if env2.Data.Total != 0 {
		t.Fatalf("favorites must be private, other user saw %d", env2.Data.Total)
	}

	// 移除需带 PathValue；且只能移除自己的收藏。
	var fav sharedFavoriteID
	_ = json.Unmarshal(first.Body.Bytes(), &fav)
	if fav.Data.ID == "" {
		t.Fatalf("add favorite response missing id: %s", first.Body.String())
	}
	deny := httptest.NewRecorder()
	s.removeFavorite(deny, withID(asRole(http.MethodPost, "/api/v1/favorites/"+fav.Data.ID+"/remove",
		"usr_other", "user", `{}`), fav.Data.ID))
	if deny.Code != http.StatusForbidden {
		t.Fatalf("other user must not remove favorite, got %d", deny.Code)
	}
	ok := httptest.NewRecorder()
	s.removeFavorite(ok, withID(asRole(http.MethodPost, "/api/v1/favorites/"+fav.Data.ID+"/remove",
		"usr_u", "user", `{}`), fav.Data.ID))
	if ok.Code != http.StatusOK || s.favorites.Count() != 0 {
		t.Fatalf("remove failed: %d count=%d", ok.Code, s.favorites.Count())
	}
}

type sharedFavoriteID struct {
	Data struct {
		ID string `json:"id"`
	} `json:"data"`
}
