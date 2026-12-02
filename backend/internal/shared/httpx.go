package shared

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"runtime/debug"
	"strings"
	"time"
)

type ctxKey string

const RequestIDKey ctxKey = "request-id"

type Envelope struct {
	Code      int    `json:"code"`
	Message   string `json:"message"`
	Data      any    `json:"data,omitempty"`
	RequestID string `json:"request_id"`
}

func RequestID(r *http.Request) string {
	if v, ok := r.Context().Value(RequestIDKey).(string); ok {
		return v
	}
	return r.Header.Get("X-Request-ID")
}

func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func OK(w http.ResponseWriter, r *http.Request, data any) {
	WriteJSON(w, http.StatusOK, Envelope{Code: 0, Message: "ok", Data: data, RequestID: RequestID(r)})
}

func Created(w http.ResponseWriter, r *http.Request, data any) {
	WriteJSON(w, http.StatusCreated, Envelope{Code: 0, Message: "created", Data: data, RequestID: RequestID(r)})
}

// Fail 返回业务错误，code 与 HTTP 状态码一致，便于前端统一处理。
func Fail(w http.ResponseWriter, r *http.Request, status int, message string) {
	WriteJSON(w, status, Envelope{Code: status, Message: message, RequestID: RequestID(r)})
}

func Decode(r *http.Request, dst any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid request body: %w", err)
	}
	return nil
}

// DecodeBytes 用于「请求体已被读取（例如先做签名校验）」的场景，避免二次读 body。
func DecodeBytes(raw []byte, dst any) error {
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("invalid request body: %w", err)
	}
	return nil
}

var ErrBadRequest = errors.New("bad request")

func NewMux(service string) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		OK(w, r, map[string]any{"service": service, "status": "UP", "time": time.Now().Format(time.RFC3339)})
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		OK(w, r, map[string]any{"ready": true})
	})
	return mux
}

// redactPath 在写访问日志前对路径里的敏感片段脱敏。
// 导出凭据放在路径上（GET /api/v1/account/export/{token}），若原样落盘，
// 任何能读日志的人都能在 TTL 内拿走一份完整个人数据副本。
func RedactPath(p string) string {
	if strings.HasPrefix(p, "/api/v1/account/export/") {
		return "/api/v1/account/export/{token}"
	}
	return p
}

// Middleware 提供 RequestID、CORS、访问日志与 panic 恢复。
func Middleware(service string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rid := r.Header.Get("X-Request-ID")
		if rid == "" {
			rid = NewID("req")
		}
		w.Header().Set("X-Request-ID", rid)
		// CORS 默认放开是为了本地联调（vite dev server 端口不同）。
		// 同源部署时应当显式留空：前端由网关自己托管，跨源许可一条都不需要，
		// 而通配来源会让任何站点都能在受害者浏览器里直接读接口响应。
		// 注意「未设置」与「设为空」是两种语义，所以这里用 LookupEnv 而不是 Env()：
		// Env() 把空串当未设置，会让"留空收紧"这个开关永远打不开。
		origin := "*"
		if v, ok := os.LookupEnv("CORS_ALLOW_ORIGIN"); ok {
			origin = strings.TrimSpace(v)
		}
		if origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
		}
		// 刻意不列 X-Internal-Token：网关在入口就会剥离该头（见 gateway.forward），
		// 浏览器里根本不该出现它；把它写进允许列表只会让人以为可以从前端调用内部端点。
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Request-ID")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Expose-Headers", "X-Request-ID")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		// v3.19：drain 期间健康检查立刻转 503——「还能接请求」的谎话会让上游
		// 把流量继续打进来，而我们正准备退出。其它路径不动：已进来的请求要跑完。
		if Draining() && r.URL.Path == "/healthz" {
			w.Header().Set("Retry-After", "3")
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"code":503,"message":"service is draining"}`))
			return
		}
		ctx := context.WithValue(r.Context(), RequestIDKey, rid)
		r = r.WithContext(ctx)
		// v3.57 内网守卫（纵深防御第二层）：所有服务的 /internal/* 端点统一
		// 校验 X-Internal-Token。第一层是网关不转发 /internal/*（入口剥离
		// 伪造头并直接 403），这一层兜住「网关路由回归」与「服务端口被旁路
		// 暴露」两种情形——v3.55/3.56 新增的消息/通知按 uid 读口让这层的
		// 缺失从「理论风险」变成「一个查询参数就能拉走任意人的私聊」。
		// 服务间调用方（shared.Post / GetAs）恒带令牌，不受影响。
		if strings.HasPrefix(r.URL.Path, "/internal/") && !internalGuardExempt(r.URL.Path) && !IsInternal(r) {
			log.Printf("[%s] blocked internal access without token: %s %s rid=%s", service, r.Method, RedactPath(r.URL.Path), rid)
			Fail(w, r, http.StatusForbidden, "内部端点仅限服务间调用")
			return
		}
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("[%s] panic rid=%s err=%v\n%s", service, rid, rec, debug.Stack())
				Fail(w, r, http.StatusInternalServerError, "internal server error")
			}
			log.Printf("[%s] %s %s -> %dms rid=%s", service, r.Method, RedactPath(r.URL.Path), time.Since(start).Milliseconds(), rid)
		}()
		next.ServeHTTP(w, r)
	})
}

// internalGuardExempt 判断内网端点是否豁免内网令牌校验：
// 清单里只有「调用方是外部系统、由各自的强鉴权（而非内网令牌）保证真实性」
// 的端点——/internal/payments/callback 由支付机构的 HMAC 签名
// （ts.nonce.body 覆盖、时间戳窗口、nonce 防重放，v2.8）鉴权。
// 新增豁免必须有同等级的独立鉴权模型，且要在本注释里写明是谁、凭什么。
func internalGuardExempt(path string) bool {
	// 精确匹配：不允许相邻路径搭车（/internal/payments/callback/replay
	// 这类变体必须照常过内网令牌校验）。
	return path == "/internal/payments/callback"
}

func ListenAndServe(service string, mux *http.ServeMux) {
	if err := ValidateProductionConfig(); err != nil {
		log.Fatalf("[%s] production config invalid: %v", service, err)
	}
	addr := AddrFor(service)
	srv := &http.Server{
		Addr:              addr,
		Handler:           Middleware(service, mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Printf("[%s] listening on %s", service, addr)
	if err := Serve(service, srv); err != nil {
		log.Fatalf("[%s] server failed: %v", service, err)
	}
}
