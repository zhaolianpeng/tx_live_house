package shared

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

var internalHTTP = &http.Client{Timeout: 5 * time.Second}

type ServiceError struct {
	Service string
	Status  int
	Message string
}

func (e *ServiceError) Error() string {
	return fmt.Sprintf("%s returned %d: %s", e.Service, e.Status, e.Message)
}

// Call 服务间同步调用。所有内部调用自动携带内部令牌与链路 ID。
func Call(ctx context.Context, service, method, path string, body, out any) error {
	return callWith(ctx, service, method, path, body, out, nil)
}

// CallAs 以「内部令牌 + 可信身份头」代表某个用户调用业务服务，用于服务端编排
// 需要按用户视角聚合数据的场景（如个人数据导出）。
//
// 安全边界：X-Gateway / X-User-* / X-Internal-Token 在网关入口即被剥离，外部
// 客户端无法伪造这组头；调用方还会带上只有内网服务知道的 X-Internal-Token。
// 因此 Identity() 在业务服务内看到的身份与网关注入的等价。
func CallAs(ctx context.Context, service, method, path, uid, role string, out any) error {
	extra := map[string]string{"X-Gateway": "1", "X-User-ID": uid}
	if role != "" {
		extra["X-User-Role"] = role
	}
	return callWith(ctx, service, method, path, nil, out, extra)
}

// GetAs 是 CallAs 的 GET 便捷写法。
func GetAs(ctx context.Context, service, path, uid, role string, out any) error {
	return CallAs(ctx, service, http.MethodGet, path, uid, role, out)
}

func callWith(ctx context.Context, service, method, path string, body, out any, extra map[string]string) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	url := ServiceURL(service) + path
	req, err := http.NewRequestWithContext(ctx, method, url, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Internal-Token", InternalToken())
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	if rid, ok := ctx.Value(RequestIDKey).(string); ok {
		req.Header.Set("X-Request-ID", rid)
	}
	resp, err := internalHTTP.Do(req)
	if err != nil {
		return fmt.Errorf("call %s%s: %w", service, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		var env Envelope
		_ = json.Unmarshal(raw, &env)
		return &ServiceError{Service: service, Status: resp.StatusCode, Message: env.Message}
	}
	if out != nil && len(raw) > 0 {
		var env Envelope
		if err := json.Unmarshal(raw, &env); err == nil && env.Code == 0 {
			b, _ := json.Marshal(env.Data)
			return json.Unmarshal(b, out)
		}
		return json.Unmarshal(raw, out)
	}
	return nil
}

func Post(ctx context.Context, service, path string, body, out any) error {
	return Call(ctx, service, http.MethodPost, path, body, out)
}

func Get(ctx context.Context, service, path string, out any) error {
	return Call(ctx, service, http.MethodGet, path, nil, out)
}
