package shared

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// v3.19 优雅停机。
//
// 为什么必须有：容器与 systemd 停服务时发的都是 SIGTERM，而 Go 的默认行为是
// **立刻终止进程**——正在处理的请求被从中间切断。对本工程这套链路这不是理论风险：
//   - 支付回调：验签通过、流水与订单状态已经写了，响应却没发出去 → 机构侧重试，
//     靠 nonce/trade_no 幂等兜底；兜不住的话这一单就永远停在中间态；
//   - 会话结算 / 退款任务：钱已经动过，客户端只看到连接被重置；
//   - 导出工单：工单已置为已换取、数据没返回，用户只能重新申领一次。
// 优雅停机的语义是：先停止接受新连接，再等已接受的请求跑完，最后才退出。
//
// 与 v3.1 幂等键的分工：幂等保证「重试不会重复扣款」，优雅停机保证「不需要重试」。
// 两者都不是对方的替代品——把不该重试的东西做成可重试，代价是把一致性责任推给客户端。

// 停机窗口。必须小于 systemd 的 TimeoutStopSec（本工程部署单元里是 20s），
// 否则 systemd 会先发 SIGKILL，drain 到一半照样被硬杀。
const drainTimeout = 10 * time.Second

var draining atomic.Bool

// Draining 报告当前是否正在停机。健康检查据此返回 503，
// 让上游（未来接负载均衡或 K8s readiness）把流量摘掉再真正退出。
func Draining() bool { return draining.Load() }

var (
	hooksMu sync.Mutex
	hooks   []func()
)

// OnShutdown 注册停机钩子，在「开始 drain」之后、等待在途请求之前执行。
//
// 典型用途是关长连：WebSocket 是 hijack 出去的连接，http.Server.Shutdown 根本
// 不跟踪它们，不主动关就会挂到进程被杀为止，客户端只能等超时才发现。
//
// 只在装配阶段（main）调用，不要并发注册。
func OnShutdown(fn func()) {
	hooksMu.Lock()
	defer hooksMu.Unlock()
	hooks = append(hooks, fn)
}

func runShutdownHooks() {
	hooksMu.Lock()
	list := append([]func(){}, hooks...)
	hooksMu.Unlock()
	for _, fn := range list {
		fn()
	}
}

// Serve 启动 HTTP 服务并处理 SIGTERM / SIGINT。
//
// 返回值语义：正常停机返回 nil（main 里不需要打印错误）；监听失败或 drain 超时
// 返回具体错误，由调用方决定如何退出。
func Serve(service string, srv *http.Server) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return serveWithDrain(service, srv, ctx.Done(), drainTimeout)
}

// serveWithDrain 是去掉信号依赖的核心实现：等待 wait 关闭后开始 drain。
// 拆出来是为了能测——在测试进程里给自己发 SIGTERM 会干扰同包其它用例，
// 而「停机到底有没有把在途请求跑完」恰恰是最该被测的一段。
func serveWithDrain(service string, srv *http.Server, wait <-chan struct{}, timeout time.Duration) error {
	errCh := make(chan error, 1)
	go func() {
		err := srv.ListenAndServe()
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		errCh <- err
	}()

	select {
	case err := <-errCh:
		// 启动即失败（端口占用等）：直接返回，不必等信号。
		return err
	case <-wait:
	}

	draining.Store(true)
	log.Printf("[%s] 收到停机信号：停止接受新连接，开始 drain（最多 %s）", service, timeout)
	start := time.Now()

	// 先关长连：它们不在 Shutdown 的跟踪范围内。
	runShutdownHooks()

	shCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := srv.Shutdown(shCtx); err != nil {
		log.Printf("[%s] drain 未在 %s 内完成：%v", service, timeout, err)
		return err
	}
	log.Printf("[%s] 已优雅退出（drain 耗时 %s）", service, time.Since(start).Round(time.Millisecond))
	return nil
}
