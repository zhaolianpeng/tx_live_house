package billing

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.40 T+1 渠道对账文件自动拉取与核销
//
// v3.26 把核销做成了人工导入，v3.27 的缺口 advisory 能发现「有收款没核销」，
// 但发现之后仍然等人——对账流程悄悄停了，不变量依然每天全绿。这里补上
// 「拉取」这一步：调度器定期找「本地有渠道收款且无核销批次」的日期，自动
// 从适配层拉文件并核销。
//
// 三条立场：
//   · 只读 + 只写结论：自动拉取不改订单、不改流水，差异仍是人工处置
//     （与人工导入完全共用 runChannelReconcile 的校验、匹配、幂等与告警）；
//   · 文件未到不是错误：T+1 文件本就可能延迟/周末不生成，静默跳过，
//     持续缺口由既有 advisory（channel_statement_gap）负责提示；
//   · log 模式不假装拉取：默认 RECON_PROVIDER=log 时调度器根本不启动，
//     状态端点如实说明「不会自动拉取」，绝不伪造一份对账单。
// ---------------------------------------------------------------------------

// reconAttempt 是一次自动拉取+核销的尝试记录（可观测，不落库：对账结论
// 本身已落 channel_reconciliations，这里只是调度器的运行轨迹）。
type reconAttempt struct {
	Date    string `json:"date"`
	Result  string `json:"result"` // reconciled / idempotent / file_not_ready / failed
	BatchID string `json:"batch_id,omitempty"`
	Detail  string `json:"detail,omitempty"`
	At      string `json:"at"`
}

const (
	reconMaxAttempts  = 50 // 状态端点最多保留的轨迹条数
	reconRetryGapSecs = 60 // 同一日期两次拉取的最小间隔（防抖）
)

type reconState struct {
	mu        sync.Mutex
	attempts  []reconAttempt
	lastRun   string
	lastTryAt map[string]time.Time // date → 上次拉取时间（防抖）
}

var recon = &reconState{lastTryAt: map[string]time.Time{}}

func reconRecord(a reconAttempt) {
	recon.mu.Lock()
	defer recon.mu.Unlock()
	a.At = shared.Now()
	recon.attempts = append(recon.attempts, a)
	if len(recon.attempts) > reconMaxAttempts {
		recon.attempts = recon.attempts[len(recon.attempts)-reconMaxAttempts:]
	}
}

func reconShouldTry(date string) bool {
	recon.mu.Lock()
	defer recon.mu.Unlock()
	if t, ok := recon.lastTryAt[date]; ok && time.Since(t) < reconRetryGapSecs*time.Second {
		return false
	}
	recon.lastTryAt[date] = time.Now()
	return true
}

// pendingReconDates 找「本地有渠道收款且无核销批次」的日期（排除今天——
// T+1 文件当日必未到；口径与 reconcile.go 的 gap advisory 完全一致）。
func (s *Service) pendingReconDates(today string) []string {
	reconciled := map[string]bool{}
	for _, b := range s.channelBatches.List() {
		reconciled[b.Date] = true
	}
	days := map[string]bool{}
	for _, o := range s.orders.List() {
		if o.TradeNo == "" || (o.State != "paid" && o.State != "settled") {
			continue
		}
		if o.Channel == "" || o.Channel == "pending" || o.Channel == "coins" {
			continue
		}
		day := o.PaidAt
		if len(day) > 10 {
			day = day[:10]
		}
		if day == "" || day == today {
			continue
		}
		days[day] = true
	}
	out := []string{}
	for d := range days {
		if !reconciled[d] {
			out = append(out, d)
		}
	}
	sortStrings(out)
	return out
}

func sortStrings(v []string) {
	for i := 1; i < len(v); i++ {
		for j := i; j > 0 && v[j] < v[j-1]; j-- {
			v[j], v[j-1] = v[j-1], v[j]
		}
	}
}

// fetchStatement 从适配层拉取某日对账单。文件未到返回 file_not_ready（不是错误）。
func fetchStatement(ctx context.Context, channel, date string) ([]ChannelEntry, string, error) {
	switch shared.ReconProvider() {
	case "mock":
		return fetchStatementMockFile()
	case "http":
		return fetchStatementHTTP(ctx, channel, date)
	default:
		return nil, "failed", fmt.Errorf("log 适配层不具备拉取能力（RECON_PROVIDER=log）")
	}
}

// fetchStatementMockFile 读 RECON_MOCK_FILE 指定的 CSV，列约定与
// scripts/reconcile.py 一致：header 必须含 trade_no 与 amount_fen（或 amount_yuan），
// 可选 status、paid_at。mock 文件是联调数据，与日期无关。
func fetchStatementMockFile() ([]ChannelEntry, string, error) {
	path := shared.ReconMockFile()
	if path == "" {
		return nil, "file_not_ready", nil
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			// 文件未到：T+1 场景的正常态，静默跳过（不是错误、不告警）。
			return nil, "file_not_ready", nil
		}
		return nil, "failed", fmt.Errorf("读取 mock 对账文件失败: %w", err)
	}
	defer f.Close()
	return parseStatementCSV(f)
}

func parseStatementCSV(r io.Reader) ([]ChannelEntry, string, error) {
	rows, err := csv.NewReader(r).ReadAll()
	if err != nil {
		return nil, "failed", fmt.Errorf("解析 CSV 失败: %w", err)
	}
	if len(rows) < 2 {
		return nil, "file_not_ready", nil // 只有 header = 空对账单，按未到处理
	}
	idx := map[string]int{}
	for i, h := range rows[0] {
		idx[strings.ToLower(strings.TrimSpace(h))] = i
	}
	tcol, okT := idx["trade_no"]
	if !okT {
		return nil, "failed", fmt.Errorf("CSV 缺少 trade_no 列")
	}
	acol, okFen := idx["amount_fen"]
	okYuan := false
	icol := 0
	if !okFen {
		icol, okYuan = idx["amount_yuan"]
		if !okYuan {
			return nil, "failed", fmt.Errorf("CSV 缺少 amount_fen / amount_yuan 列")
		}
	}
	scol, okS := idx["status"]
	pcol, okP := idx["paid_at"]
	var out []ChannelEntry
	for _, row := range rows[1:] {
		if len(row) <= tcol {
			continue
		}
		e := ChannelEntry{TradeNo: strings.TrimSpace(row[tcol])}
		if e.TradeNo == "" {
			continue
		}
		if okFen && len(row) > acol {
			e.AmountFen, _ = strconv.Atoi(strings.TrimSpace(row[acol]))
		} else if okYuan && len(row) > icol {
			yuan, _ := strconv.ParseFloat(strings.TrimSpace(row[icol]), 64)
			e.AmountFen = int(yuan*100 + 0.5)
		}
		if okS && len(row) > scol {
			e.Status = strings.TrimSpace(row[scol])
		}
		if okP && len(row) > pcol {
			e.PaidAt = strings.TrimSpace(row[pcol])
		}
		out = append(out, e)
	}
	return out, "fetched", nil
}

// fetchStatementHTTP 调机构文件服务。GET endpoint?channel=&date=，
// 签名覆盖 channel|date（GET 无请求体）；404/204 视为文件未到。
func fetchStatementHTTP(ctx context.Context, channel, date string) ([]ChannelEntry, string, error) {
	endpoint := shared.ReconEndpoint()
	if endpoint == "" {
		return nil, "failed", fmt.Errorf("RECON_ENDPOINT 未配置")
	}
	url := strings.TrimRight(endpoint, "/") +
		"?channel=" + channel + "&date=" + date
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, "failed", err
	}
	req.Header.Set("X-Recon-Signature", shared.SignReconRequest([]byte(channel+"|"+date)))
	req.Header.Set("X-Recon-Key-ID", shared.ActiveReconKeyID())
	resp, err := internalHTTPClient().Do(req)
	if err != nil {
		return nil, "failed", fmt.Errorf("拉取对账文件失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusNoContent {
		return nil, "file_not_ready", nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, "failed", err
	}
	if resp.StatusCode >= 400 {
		return nil, "failed", fmt.Errorf("对账文件服务返回 HTTP %d", resp.StatusCode)
	}
	var wrapper struct {
		Entries []ChannelEntry `json:"entries"`
	}
	if err := json.Unmarshal(raw, &wrapper); err == nil && wrapper.Entries != nil {
		return wrapper.Entries, "fetched", nil
	}
	var direct []ChannelEntry
	if err := json.Unmarshal(raw, &direct); err == nil {
		return direct, "fetched", nil
	}
	return nil, "failed", fmt.Errorf("对账文件响应格式无法解析")
}

// autoReconcile 是调度器的一轮：找待核销日期 → 拉取 → 复用核销核心。
// log 模式或适配层未就绪时直接返回——「不配置文件源」的合法姿态是
// 「不产生任何拉取动作」，而不是记一条永远失败的轨迹。
func (s *Service) autoReconcile(ctx context.Context) {
	if shared.ReconProvider() == "log" || !shared.ReconAutoFetchReady() {
		return
	}
	today := todayDate()
	dates := s.pendingReconDates(today)
	if len(dates) == 0 {
		return
	}
	channel := shared.ReconChannel()
	for _, date := range dates {
		if !reconShouldTry(date) {
			continue
		}
		entries, result, err := fetchStatement(ctx, channel, date)
		if err != nil {
			reconRecord(reconAttempt{Date: date, Result: "failed", Detail: err.Error()})
			// 拉取失败不打扰告警通道：持续缺口由 channel_statement_gap
			// advisory 提示，这里只留运行轨迹与日志。
			log.Printf("[recon] 拉取 %s 对账文件失败: %v", date, err)
			continue
		}
		if result == "file_not_ready" {
			reconRecord(reconAttempt{Date: date, Result: "file_not_ready",
				Detail: "对账文件未生成（T+1 延迟或非工作日），跳过"})
			continue
		}
		if len(entries) == 0 {
			reconRecord(reconAttempt{Date: date, Result: "file_not_ready",
				Detail: "对账文件无有效行，跳过"})
			continue
		}
		batch, created, rerr := s.runChannelReconcile(ctx, channel, date, entries)
		if rerr != nil {
			reconRecord(reconAttempt{Date: date, Result: "failed",
				Detail: "对账单校验失败：" + rerr.Error()})
			log.Printf("[recon] %s 对账单校验失败: %v", date, rerr)
			continue
		}
		if created {
			reconRecord(reconAttempt{Date: date, Result: "reconciled",
				BatchID: batch.ID,
				Detail: fmt.Sprintf("entries=%d matched=%d missing_in=%d missing_local=%d diff_fen=%d",
					batch.Entries, batch.Matched, batch.MissingIn, batch.MissingLo, batch.DiffFen)})
		} else {
			reconRecord(reconAttempt{Date: date, Result: "idempotent", BatchID: batch.ID,
				Detail: "同一文件此前已核销，复用既有结论"})
		}
	}
}

func reconSweepInterval() time.Duration {
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("RECON_SWEEP_SECONDS"))); err == nil && v > 0 {
		return time.Duration(v) * time.Second
	}
	return 5 * time.Minute
}

// StartReconSweeper 启动 T+1 自动核销调度器。log 模式（默认）直接返回——
// 「不配置文件源」的合法姿态是「不自动拉取」，而不是假装在拉。
func (s *Service) StartReconSweeper() {
	if shared.ReconProvider() == "log" || !shared.ReconAutoFetchReady() {
		return
	}
	go func() {
		ticker := time.NewTicker(reconSweepInterval())
		defer ticker.Stop()
		for range ticker.C {
			s.autoReconcile(context.Background())
		}
	}()
}

// reconStatus 内网状态端点：适配层配置 + 调度轨迹 + 当前待核销日期。
func (s *Service) reconStatus(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "仅内网服务可查看对账拉取状态")
		return
	}
	recon.mu.Lock()
	attempts := make([]reconAttempt, 0, len(recon.attempts))
	attempts = append(attempts, recon.attempts...)
	lastRun := ""
	if n := len(recon.attempts); n > 0 {
		lastRun = recon.attempts[n-1].At
	}
	recon.mu.Unlock()
	shared.OK(w, r, map[string]any{
		"config":   shared.ReconStatus(),
		"sweeper":  map[string]any{"running": shared.ReconProvider() != "log" && shared.ReconAutoFetchReady()},
		"pending":  s.pendingReconDates(todayDate()),
		"attempts": attempts,
		"last_run": lastRun,
	})
}

func internalHTTPClient() *http.Client { return &http.Client{Timeout: 10 * time.Second} }
