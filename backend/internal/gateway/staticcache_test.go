package gateway

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// cacheSetup 构造一个最小静态目录：
//
//	dist/index.html          —— 引用 assets/index-abc.js
//	dist/assets/index-abc.js —— 内容固定
func cacheSetup(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("index.html", "<!doctype html><html><body><script src=\"/assets/index-abc.js\"></script></body></html>")
	write(filepath.Join("assets", "index-abc.js"), "console.log('ok')")
	return dir
}

func TestStaticCacheHeaders(t *testing.T) {
	s := &Service{staticDir: cacheSetup(t)}
	h := s.static()

	// 首页必须 no-cache：发版后浏览器必须重新验证 index.html，绝不用旧壳。
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if got := rec.Header().Get("Cache-Control"); got != "no-cache" {
		t.Fatalf("/ Cache-Control = %q, want no-cache", got)
	}

	// SPA 深链回退同样 no-cache（故障期间回退响应无缓存头，是白屏复发的根源之一）。
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin", nil))
	if got := rec.Header().Get("Cache-Control"); got != "no-cache" {
		t.Fatalf("/admin (SPA fallback) Cache-Control = %q, want no-cache", got)
	}
	if rec.Code != 200 || rec.Body.Len() == 0 {
		t.Fatalf("/admin fallback status=%d body=%d", rec.Code, rec.Body.Len())
	}

	// 哈希命名的 assets 长缓存 immutable。
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/assets/index-abc.js", nil))
	if got := rec.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Fatalf("/assets Cache-Control = %q, want immutable", got)
	}
	if rec.Code != 200 || rec.Body.String() != "console.log('ok')" {
		t.Fatalf("/assets/index-abc.js status=%d body=%q", rec.Code, rec.Body.String())
	}

	// 非 assets 的真实文件（如 favicon）不加 immutable，保持默认行为。
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/index.html", nil))
	if got := rec.Header().Get("Cache-Control"); got != "" {
		t.Fatalf("/index.html Cache-Control = %q, want empty (default)", got)
	}
}
