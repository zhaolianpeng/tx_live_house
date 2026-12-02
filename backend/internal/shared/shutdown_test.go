package shared

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// v3.19 优雅停机。
//
// 这一层最容易「看起来做了」：代码里有 signal.Notify 就算完成？不行——
// 真正的判据是「正在处理的请求有没有跑完」。所以这里用真实监听端口 +
// 慢处理器来验，而不是 mock 掉 Serve 的返回值。

func resetDraining() { draining.Store(false) }

func TestHealthzTurns503WhileDraining(t *testing.T) {
	t.Cleanup(resetDraining)
	resetDraining()

	h := Middleware("test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		OK(w, r, map[string]any{"ok": true})
	}))

	// 正常态：200
	if code, _ := doGet(h, "/healthz"); code != http.StatusOK {
		t.Fatalf("正常态健康检查应为 200，实际 %d", code)
	}

	draining.Store(true)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("drain 期间健康检查应转 503，实际 %d", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("503 应带 Retry-After，告诉上游多久后再试")
	}

	// 关键：drain 只影响健康检查，不能把别的路径一起拦掉——
	// 已接受的业务请求必须继续跑完，否则「优雅」二字没有意义。
	if code, _ := doGet(h, "/api/v1/ping"); code != http.StatusOK {
		t.Fatalf("drain 期间业务请求不应被拦，实际 %d", code)
	}
}

func TestServeDrainsInFlightRequest(t *testing.T) {
	t.Cleanup(resetDraining)
	resetDraining()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()

	started := make(chan struct{})
	release := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release // 卡住，模拟「正在写库 / 正在等下游」
		_, _ = io.WriteString(w, `{"code":0,"message":"done"}`)
	})
	srv := &http.Server{Handler: Middleware("test", mux), ReadHeaderTimeout: 5 * time.Second}

	wait := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- serveWithDrain("test", srv, wait, 5*time.Second) }()
	go func() { _ = srv.Serve(ln) }()

	// 先把请求发进去，确保它已进入处理器
	respCh := make(chan int, 1)
	go func() {
		resp, err := http.Get(fmt.Sprintf("http://%s/slow", addr))
		if err != nil {
			respCh <- -1
			return
		}
		defer resp.Body.Close()
		_, _ = io.ReadAll(resp.Body)
		respCh <- resp.StatusCode
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("请求没有进入处理器")
	}

	// 请求还在处理中时触发停机
	close(wait)

	// 新连接必须立刻被拒：Shutdown 先关监听，不再接受新请求
	time.Sleep(100 * time.Millisecond)
	if _, err := net.DialTimeout("tcp", addr, 300*time.Millisecond); err == nil {
		t.Fatal("drain 开始后监听应已关闭，不该还能建立新连接")
	}

	// 放行在途请求，它必须拿到完整响应
	close(release)
	select {
	case code := <-respCh:
		if code != http.StatusOK {
			t.Fatalf("在途请求应拿到 200，实际 %d（说明被硬切了）", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("在途请求没有返回")
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("drain 应正常结束，实际 %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("serveWithDrain 没有在超时前返回")
	}
	if !Draining() {
		t.Fatal("drain 后 Draining() 应为 true")
	}
}

// 卡死的请求不能把停机无限期拖住：超时必须如实报错，交给人看日志。
func TestServeDrainTimeoutIsReported(t *testing.T) {
	t.Cleanup(resetDraining)
	resetDraining()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	started := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/hang", func(w http.ResponseWriter, r *http.Request) {
		close(started)
		time.Sleep(2 * time.Second) // 比 drain 超时更长
	})
	srv := &http.Server{Handler: Middleware("test", mux), ReadHeaderTimeout: 5 * time.Second}

	wait := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- serveWithDrain("test", srv, wait, 300*time.Millisecond) }()
	go func() { _ = srv.Serve(ln) }()

	go func() {
		resp, err := http.Get(fmt.Sprintf("http://%s/hang", addr))
		if err == nil {
			resp.Body.Close()
		}
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("请求没有进入处理器")
	}
	close(wait)

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("在途请求超过 drain 窗口时应报错，而不是静默成功")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("serveWithDrain 没有在超时后返回")
	}
}

// doGet 跑一次 GET 并返回状态码与响应体。
func doGet(h http.Handler, path string) (int, string) {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec.Code, rec.Body.String()
}
