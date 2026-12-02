package shared

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// v3.8 短信验证码通道：可插拔适配层。
//
// 两个通道：
//   log  —— 只把验证码写进服务日志（本地开发/冒烟用）。日志会落盘并被采集，
//           因此生产守卫强制拒绝该通道（见 ValidateProductionConfig）。
//   http —— POST {phone, code, scene} 到 SMS_ENDPOINT，带
//           X-SMS-Signature: sha256=HMAC-SHA256(SMS_SECRET, body)。接具体短信
//           服务商时按其签名规则做一层转换即可（与内容安全厂商适配层同构）。
//
// 验证码本身不落库明文：user 服务只存 HMAC 校验值（见 user/reset.go）。

func SMSProvider() string {
	return strings.ToLower(strings.TrimSpace(Env("SMS_PROVIDER", "log")))
}

func SMSEndpoint() string { return strings.TrimSpace(os.Getenv("SMS_ENDPOINT")) }
func SMSSecret() string   { return os.Getenv("SMS_SECRET") }

func SMSTimeout() time.Duration { return envDuration("SMS_TIMEOUT", 3*time.Second) }

// SMSCodeTTL 是验证码有效期：短信到达有延迟，太短会把正常用户挡在门外。
func SMSCodeTTL() time.Duration { return envDuration("SMS_CODE_TTL", 5*time.Minute) }

// SMSResendCooldown 是同一手机号的重发冷却：既是成本控制，也挡住「刷短信」。
func SMSResendCooldown() time.Duration { return envDuration("SMS_RESEND_COOLDOWN", 60*time.Second) }

// SMSDailyLimit 是同一手机号 24h 内的发送上限。
func SMSDailyLimit() int { return envInt("SMS_DAILY_LIMIT", 5) }

// SMSMaxAttempts 是单条验证码允许的校验失败次数，达到即作废（防 6 位码暴力枚举）。
func SMSMaxAttempts() int { return envInt("SMS_MAX_ATTEMPTS", 5) }

func envDuration(key string, def time.Duration) time.Duration {
	v, err := time.ParseDuration(Env(key, def.String()))
	if err != nil || v <= 0 {
		return def
	}
	return v
}

func envInt(key string, def int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return def
	}
	return n
}

// SendSMS 投递验证码。业务侧不关心通道细节，失败只记日志（不能因为短信
// 服务商抖动就把「验证码已发送」的响应改成错误——那会泄露账号是否存在）。
func SendSMS(ctx context.Context, phone, code, scene string) error {
	switch SMSProvider() {
	case "http":
		return sendSMSHTTP(ctx, phone, code, scene)
	case "log", "":
		// 仅开发：写日志便于本地联调与冒烟测试取值。生产守卫会拒绝该通道。
		log.Printf("[sms] code delivered phone=%s scene=%s code=%s provider=log",
			MaskPhone(phone), scene, code)
		return nil
	default:
		return fmt.Errorf("未知 SMS_PROVIDER: %s", SMSProvider())
	}
}

func sendSMSHTTP(ctx context.Context, phone, code, scene string) error {
	endpoint := SMSEndpoint()
	if endpoint == "" {
		return errors.New("SMS_ENDPOINT 未配置")
	}
	payload, err := json.Marshal(map[string]any{"phone": phone, "code": code, "scene": scene})
	if err != nil {
		return err
	}
	reqCtx, cancel := context.WithTimeout(ctx, SMSTimeout())
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if secret := SMSSecret(); secret != "" {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(payload)
		req.Header.Set("X-SMS-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("短信通道返回 %d", resp.StatusCode)
	}
	return nil
}
