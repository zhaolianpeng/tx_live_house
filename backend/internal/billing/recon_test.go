package billing

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"liveplatform/internal/shared"
)

func reconReset() {
	recon.mu.Lock()
	defer recon.mu.Unlock()
	recon.attempts = nil
	recon.lastTryAt = map[string]time.Time{}
}

func reconSeeds(t *testing.T, s *Service, day string) {
	t.Helper()
	s.orders.Put(shared.Order{
		ID: "ord_rc1", UserID: "usr_u", AmountFen: 3000, State: "paid",
		Channel: "wechat_pay", TradeNo: "tr_rc_1", PaidAt: day + "T10:00:00+08:00",
		CreatedAt: day + "T10:00:00+08:00",
	})
	s.orders.Put(shared.Order{
		ID: "ord_rc2", UserID: "usr_u", AmountFen: 1200, State: "settled",
		Channel: "wechat_pay", TradeNo: "tr_rc_2", PaidAt: day + "T11:00:00+08:00",
		CreatedAt: day + "T11:00:00+08:00",
	})
	s.orders.Put(shared.Order{
		ID: "ord_rc3", UserID: "usr_u", AmountFen: 5000, State: "paid",
		Channel: "coins", TradeNo: "", PaidAt: day + "T12:00:00+08:00",
		CreatedAt: day + "T12:00:00+08:00",
	})
}

func reconYesterday() string {
	return time.Now().AddDate(0, 0, -1).Format("2006-01-02")
}

func reconLastResult(t *testing.T) reconAttempt {
	t.Helper()
	recon.mu.Lock()
	defer recon.mu.Unlock()
	if len(recon.attempts) == 0 {
		t.Fatal("没有任何拉取轨迹")
	}
	return recon.attempts[len(recon.attempts)-1]
}

func TestReconMockFileAutoReconciles(t *testing.T) {
	reconReset()
	t.Setenv("RECON_PROVIDER", "mock")
	day := reconYesterday()
	csvPath := filepath.Join(t.TempDir(), "stmt.csv")
	if err := os.WriteFile(csvPath, []byte(
		"trade_no,amount_fen,status,paid_at\ntr_rc_1,3000,success,\ntr_rc_2,1200,success,\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RECON_MOCK_FILE", csvPath)

	s := New()
	reconSeeds(t, s, day)
	s.autoReconcile(context.Background())

	got := reconLastResult(t)
	if got.Result != "reconciled" || got.BatchID == "" {
		t.Fatalf("应自动核销成功：%+v", got)
	}
	items := s.channelBatches.List()
	if len(items) != 1 || items[0].Matched != 2 || items[0].MissingIn != 0 {
		t.Fatalf("批次应 2 笔全匹配：%+v", items)
	}
	// 金币单不产生渠道流水，不应进入待核销日期。
	if !strings.Contains(got.Detail, "entries=2") {
		t.Fatalf("金币单不应计入渠道收款：%+v", got)
	}

	// 核销完成后该日期不再进入待核销列表：不会重复拉取、不会产生第二批次。
	// （同文件幂等重放由批次确定性主键保证，已在 channel.go 单测覆盖。）
	if dates := s.pendingReconDates(todayDate()); len(dates) != 0 {
		t.Fatalf("核销后不应再有待核销日期：%v", dates)
	}
	if len(s.channelBatches.List()) != 1 {
		t.Fatalf("不得产生第二份批次：%d", len(s.channelBatches.List()))
	}
}

func TestReconAmountYuanCSVAndMismatch(t *testing.T) {
	reconReset()
	t.Setenv("RECON_PROVIDER", "mock")
	day := reconYesterday()
	csvPath := filepath.Join(t.TempDir(), "stmt.csv")
	// tr_rc_1 用 amount_yuan 列；tr_rc_2 金额不符 → amount_mismatch。
	if err := os.WriteFile(csvPath, []byte(
		"trade_no,amount_yuan,status\ntr_rc_1,30.00,success\ntr_rc_2,12.50,success\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RECON_MOCK_FILE", csvPath)
	s := New()
	reconSeeds(t, s, day)
	s.autoReconcile(context.Background())
	batches := s.channelBatches.List()
	if len(batches) != 1 || batches[0].AmountBad != 1 {
		t.Fatalf("长短款应被识别：%+v", batches)
	}
	if batches[0].Matched != 1 {
		t.Fatalf("amount_yuan 列应正确换算为分：%+v", batches[0])
	}
}

func TestReconFileNotReadySkips(t *testing.T) {
	reconReset()
	t.Setenv("RECON_PROVIDER", "mock")
	t.Setenv("RECON_MOCK_FILE", filepath.Join(t.TempDir(), "not_exists.csv"))
	s := New()
	reconSeeds(t, s, reconYesterday())
	s.autoReconcile(context.Background())
	got := reconLastResult(t)
	if got.Result != "file_not_ready" {
		t.Fatalf("文件未到应跳过：%+v", got)
	}
	if len(s.channelBatches.List()) != 0 {
		t.Fatal("文件未到不得产生批次")
	}
}

func TestReconHTTPFetchAndFailure(t *testing.T) {
	reconReset()
	day := reconYesterday()
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Query().Get("channel") == "" || r.URL.Query().Get("date") == "" {
			t.Errorf("拉取必须带 channel 与 date 参数：%s", r.URL.RawQuery)
		}
		if r.Header.Get("X-Recon-Signature") == "" {
			t.Errorf("拉取请求必须带签名")
		}
		if calls == 1 {
			jsonWrite(w, `{"entries":[{"trade_no":"tr_rc_1","amount_fen":3000,"status":"success"}]}`)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	t.Setenv("RECON_PROVIDER", "http")
	t.Setenv("RECON_ENDPOINT", srv.URL)
	t.Setenv("RECON_SECRET", "recon-test")

	s := New()
	reconSeeds(t, s, day)
	s.autoReconcile(context.Background())
	if got := reconLastResult(t); got.Result != "reconciled" {
		t.Fatalf("http 拉取应核销成功：%+v", got)
	}
	if len(s.channelBatches.List()) != 1 || s.channelBatches.List()[0].Matched != 1 {
		t.Fatalf("http 批次内容不符：%+v", s.channelBatches.List())
	}

	// 另一个未核销日期的收款：服务 500 → failed，不产生新批次。
	reconReset()
	earlier := time.Now().AddDate(0, 0, -2).Format("2006-01-02")
	s.orders.Put(shared.Order{
		ID: "ord_rc4", UserID: "usr_u", AmountFen: 800, State: "paid",
		Channel: "wechat_pay", TradeNo: "tr_rc_4", PaidAt: earlier + "T09:00:00+08:00",
		CreatedAt: earlier + "T09:00:00+08:00",
	})
	s.autoReconcile(context.Background())
	if got := reconLastResult(t); got.Result != "failed" {
		t.Fatalf("服务故障应记 failed：%+v", got)
	}
	if len(s.channelBatches.List()) != 1 {
		t.Fatal("拉取失败不得产生新批次")
	}
}

func TestReconLogProviderDoesNothing(t *testing.T) {
	reconReset()
	t.Setenv("RECON_PROVIDER", "log")
	s := New()
	reconSeeds(t, s, reconYesterday())
	s.autoReconcile(context.Background())
	recon.mu.Lock()
	n := len(recon.attempts)
	recon.mu.Unlock()
	if n != 0 {
		t.Fatalf("log 模式不得产生拉取轨迹：%d", n)
	}
	if len(s.channelBatches.List()) != 0 {
		t.Fatal("log 模式不得产生批次")
	}
}

func TestReconStatusRequiresInternal(t *testing.T) {
	s := New()
	rec := httptest.NewRecorder()
	s.reconStatus(rec, payReq(http.MethodGet, "/internal/recon/status", "", ""))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("状态端点应拒绝外部访问，实际 %d", rec.Code)
	}
	r := payReq(http.MethodGet, "/internal/recon/status", "", "")
	r.Header.Set("X-Internal-Token", shared.InternalToken())
	rec2 := httptest.NewRecorder()
	s.reconStatus(rec2, r)
	if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), `"provider":"log"`) {
		t.Fatalf("状态端点应如实返回适配层配置：%d %s", rec2.Code, rec2.Body.String())
	}
}

func TestReconBadCSVIsFailedAttempt(t *testing.T) {
	reconReset()
	t.Setenv("RECON_PROVIDER", "mock")
	csvPath := filepath.Join(t.TempDir(), "bad.csv")
	if err := os.WriteFile(csvPath, []byte("foo,bar\n1,2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RECON_MOCK_FILE", csvPath)
	s := New()
	reconSeeds(t, s, reconYesterday())
	s.autoReconcile(context.Background())
	got := reconLastResult(t)
	if got.Result != "failed" || !strings.Contains(got.Detail, "trade_no") {
		t.Fatalf("缺列 CSV 应记 failed 并说明原因：%+v", got)
	}
	if len(s.channelBatches.List()) != 0 {
		t.Fatal("非法对账单不得产生批次")
	}
}

func jsonWrite(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(body))
}
