package shared

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// v3.8 短信通道适配层：log 通道只写日志（生产守卫拒绝）、http 通道带签名、
// 参数非法回落默认值。签名对照测试用独立实现重算，避免两侧读同一份 env 导致恒通过。

func TestSMSProviderDefaultIsLog(t *testing.T) {
	t.Setenv("SMS_PROVIDER", "")
	if got := SMSProvider(); got != "log" {
		t.Fatalf("默认通道应为 log，实际 %q", got)
	}
	t.Setenv("SMS_PROVIDER", "HTTP ")
	if got := SMSProvider(); got != "http" {
		t.Fatalf("通道名应大小写/空格不敏感，实际 %q", got)
	}
}

func TestSMSParamsFallback(t *testing.T) {
	for _, key := range []string{"SMS_TIMEOUT", "SMS_CODE_TTL", "SMS_RESEND_COOLDOWN", "SMS_DAILY_LIMIT", "SMS_MAX_ATTEMPTS"} {
		t.Setenv(key, "")
	}
	if SMSTimeout() != 3*time.Second || SMSCodeTTL() != 5*time.Minute || SMSResendCooldown() != time.Minute {
		t.Fatalf("默认时长不符：%v %v %v", SMSTimeout(), SMSCodeTTL(), SMSResendCooldown())
	}
	if SMSDailyLimit() != 5 || SMSMaxAttempts() != 5 {
		t.Fatalf("默认次数不符：%d %d", SMSDailyLimit(), SMSMaxAttempts())
	}
	t.Setenv("SMS_CODE_TTL", "abc")
	t.Setenv("SMS_DAILY_LIMIT", "-3")
	if SMSCodeTTL() != 5*time.Minute || SMSDailyLimit() != 5 {
		t.Fatal("非法值应回退默认")
	}
	t.Setenv("SMS_CODE_TTL", "90s")
	t.Setenv("SMS_DAILY_LIMIT", "2")
	if SMSCodeTTL() != 90*time.Second || SMSDailyLimit() != 2 {
		t.Fatal("合法值应生效")
	}
}

func TestSMSHTTPChannelSignsPayload(t *testing.T) {
	var gotBody []byte
	var gotSig, gotCT string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		gotSig = r.Header.Get("X-SMS-Signature")
		gotCT = r.Header.Get("Content-Type")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	t.Setenv("SMS_PROVIDER", "http")
	t.Setenv("SMS_ENDPOINT", srv.URL)
	t.Setenv("SMS_SECRET", "sms-test-secret")

	if err := SendSMS(context.Background(), "13800001111", "123456", "reset_password"); err != nil {
		t.Fatalf("投递应成功：%v", err)
	}
	if gotCT != "application/json" {
		t.Fatalf("Content-Type 应为 json，实际 %q", gotCT)
	}
	var payload map[string]any
	if err := json.Unmarshal(gotBody, &payload); err != nil {
		t.Fatalf("报文应可解析：%v", err)
	}
	if payload["phone"] != "13800001111" || payload["code"] != "123456" || payload["scene"] != "reset_password" {
		t.Fatalf("报文字段不符：%v", payload)
	}
	// 独立重算签名（不复用被测实现）。
	mac := hmac.New(sha256.New, []byte("sms-test-secret"))
	mac.Write(gotBody)
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig != want {
		t.Fatalf("签名不符：got %q want %q", gotSig, want)
	}
}

func TestSMSHTTPChannelErrors(t *testing.T) {
	t.Setenv("SMS_PROVIDER", "http")
	t.Setenv("SMS_ENDPOINT", "")
	if err := SendSMS(context.Background(), "13800001111", "123456", "reset_password"); err == nil {
		t.Fatal("缺 SMS_ENDPOINT 应报错")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()
	t.Setenv("SMS_ENDPOINT", srv.URL)
	if err := SendSMS(context.Background(), "13800001111", "123456", "reset_password"); err == nil ||
		!strings.Contains(err.Error(), "502") {
		t.Fatalf("非 2xx 应报错并带状态码，实际 %v", err)
	}
}

func TestSMSLogChannelNeedsNoEndpoint(t *testing.T) {
	t.Setenv("SMS_PROVIDER", "log")
	t.Setenv("SMS_ENDPOINT", "")
	if err := SendSMS(context.Background(), "13800001111", "123456", "reset_password"); err != nil {
		t.Fatalf("log 通道不应报错：%v", err)
	}
}

// 生产守卫：log 通道必须被拒绝（验证码写日志等于发给所有能看日志的人）。
func TestProductionGuardRejectsLogSMS(t *testing.T) {
	t.Setenv("APP_ENV", "production")
	t.Setenv("SMS_PROVIDER", "log")
	err := ValidateProductionConfig()
	if err == nil || !strings.Contains(err.Error(), "SMS_PROVIDER=http") {
		t.Fatalf("生产应拒绝 log 通道，实际 %v", err)
	}
	// http 但缺 endpoint / secret 也要拒绝。
	t.Setenv("SMS_PROVIDER", "http")
	err = ValidateProductionConfig()
	if err == nil || !strings.Contains(err.Error(), "SMS_ENDPOINT") {
		t.Fatalf("生产缺 SMS_ENDPOINT 应报错，实际 %v", err)
	}
}
