package shared

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// 内容安全厂商适配层（v2.6）
//
// ModerateText 的统一流程：
//   ① 危机表达短路放行 —— 求助必须送达，厂商不可用或误判都不得拦截；
//   ② 本地高风险规则命中即拒绝（零依赖、可离线）；
//   ③ MODERATION_PROVIDER=http 时调厂商 API 二次判定，按故障策略处理失败。
//
// 厂商接口约定（POST JSON）：
//   请求  {"text": "...", "scene": "session_message"}
//   响应  {"allowed": bool, "reason": "...", "labels": ["涉黄", ...]}
//   请求头 X-Moderation-Signature: sha256=<hex(HMAC-SHA256(secret, body))>
//
// 故障策略 MODERATION_FAIL_MODE：
//   closed（默认）—— 厂商不可用即拒绝投递（合规优先，宁停不放过）
//   open          —— 厂商不可用则放行本地已通过的内容（可用性优先，仅限内部演示）
// ---------------------------------------------------------------------------

// ModerationProvider 返回当前生效的审核通道：local（默认）/ http。
func ModerationProvider() string {
	return strings.ToLower(strings.TrimSpace(Env("MODERATION_PROVIDER", "local")))
}

// ModerationFailMode 返回到厂商故障时的处置策略：open / closed（默认）。
func ModerationFailMode() string {
	if ModerationFailOpen() {
		return "open"
	}
	return "closed"
}

// ModerationFailOpen 表示厂商故障时是否放行。
func ModerationFailOpen() bool {
	return strings.EqualFold(strings.TrimSpace(Env("MODERATION_FAIL_MODE", "closed")), "open")
}

// ModerationTimeout 是单次厂商调用超时，默认 1.5s（消息链路不能长时间阻塞）。
func ModerationTimeout() time.Duration {
	v, err := time.ParseDuration(Env("MODERATION_TIMEOUT", "1500ms"))
	if err != nil || v <= 0 {
		return 1500 * time.Millisecond
	}
	return v
}

// ModerationVerdict 是厂商返回的判定结果。
type ModerationVerdict struct {
	Allowed bool     `json:"allowed"`
	Reason  string   `json:"reason"`
	Labels  []string `json:"labels"`
}

var moderationHTTP = &http.Client{Timeout: 2 * time.Second}

// moderateRemote 调厂商 API 做二次判定。返回 (allowed, reason)。
func moderateRemote(text string) (bool, string) {
	verdict, err := callModerationVendor(text)
	if err != nil {
		if ModerationFailOpen() {
			return true, ""
		}
		return false, "内容安全服务暂不可用，消息未投递（fail-closed）：" + err.Error()
	}
	if verdict.Allowed {
		return true, ""
	}
	reason := strings.TrimSpace(verdict.Reason)
	if reason == "" && len(verdict.Labels) > 0 {
		reason = strings.Join(verdict.Labels, "、")
	}
	if reason == "" {
		reason = "厂商判定违规"
	}
	return false, "命中内容安全厂商策略：" + reason
}

func callModerationVendor(text string) (ModerationVerdict, error) {
	var zero ModerationVerdict
	endpoint := strings.TrimSpace(os.Getenv("MODERATION_ENDPOINT"))
	if endpoint == "" {
		return zero, fmt.Errorf("未配置 MODERATION_ENDPOINT")
	}
	body, err := json.Marshal(map[string]string{"text": text, "scene": "session_message"})
	if err != nil {
		return zero, fmt.Errorf("encode request: %w", err)
	}
	ctxReq, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return zero, fmt.Errorf("build request: %w", err)
	}
	ctxReq.Header.Set("Content-Type", "application/json")
	if secret := os.Getenv("MODERATION_SECRET"); secret != "" {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		ctxReq.Header.Set("X-Moderation-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}

	client := *moderationHTTP
	client.Timeout = ModerationTimeout()
	resp, err := client.Do(ctxReq)
	if err != nil {
		return zero, fmt.Errorf("call vendor: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return zero, fmt.Errorf("read vendor response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return zero, fmt.Errorf("vendor status %d", resp.StatusCode)
	}
	var v ModerationVerdict
	if err := json.Unmarshal(raw, &v); err != nil {
		return zero, fmt.Errorf("decode vendor response: %w", err)
	}
	return v, nil
}
