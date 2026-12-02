package shared

import (
	"os"
	"strings"
)

// ---------------------------------------------------------------------------
// v3.40 T+1 渠道对账文件自动拉取适配层
//
// v3.26 的核销依赖人工导入对账单，v3.27 的缺口 advisory 能发现「该核没核」，
// 但发现之后仍然等人。这里把「拉取」也收口成本地契约，与 v3.35 支付适配层
// 同一模式：
//
//	RECON_PROVIDER = log（默认，不拉取） / mock（读本地 CSV，联调用） / http（机构文件服务）
//	RECON_ENDPOINT / RECON_SECRET  —— http 模式必填，生产守卫强制
//	RECON_CHANNEL   —— 渠道标识（默认 wechat_pay）
//	RECON_MOCK_FILE —— mock 模式的对账 CSV，列约定与 scripts/reconcile.py 一致
//
// 诚实边界：log 只声明「不会自动拉取」，绝不伪造一份对账单；mock 读的
// CSV 是联调数据，不代表机构侧有任何文件。生产必须 http 且 endpoint/secret
// 齐全（见 ValidateProductionConfig）。
// ---------------------------------------------------------------------------

func ReconProvider() string {
	v := strings.ToLower(strings.TrimSpace(Env("RECON_PROVIDER", "log")))
	if v == "" {
		return "log"
	}
	return v
}

func ReconEndpoint() string { return strings.TrimSpace(Env("RECON_ENDPOINT", "")) }

func ReconSecret() string { return strings.TrimSpace(Env("RECON_SECRET", "")) }

// ReconKeys 与 PayKeys 同一套轮换语义（v3.41）：`key_id:secret` 逗号分隔，
// 第一枚为活跃密钥（出站拉取签名），其余为宽限期；裸值兼容为单密钥。
func ReconKeys() []PayKey {
	keys, problem := ParseSecretKeys(strings.TrimSpace(os.Getenv("RECON_SECRET")), "RECON_SECRET")
	if problem != "" || len(keys) == 0 {
		return []PayKey{{ID: DefaultSecretKeyID, Secret: ReconSecret()}}
	}
	return keys
}

func ActiveReconKeyID() string { return ReconKeys()[0].ID }

func ReconChannel() string {
	v := strings.TrimSpace(Env("RECON_CHANNEL", "wechat_pay"))
	if v == "" {
		return "wechat_pay"
	}
	return v
}

func ReconMockFile() string { return strings.TrimSpace(Env("RECON_MOCK_FILE", "")) }

// ReconAutoFetchReady 表示自动拉取适配层已就绪（能真正拉到文件）。
// log 模式不具备拉取能力——调度器在 log 模式下完全不启动。
func ReconAutoFetchReady() bool {
	p := ReconProvider()
	return (p == "http" && ReconEndpoint() != "") ||
		(p == "mock" && ReconMockFile() != "")
}

// SignReconRequest 用活跃对账密钥给出站拉取请求签名，与支付出站签名同一契约
// （HMAC-SHA256 + sha256= 前缀）。出站请求同时携带 X-Recon-Key-ID 头。
// 密钥独立于 PAY_SECRET——对账文件源是另一条通道，密钥不共享才能独立轮换。
func SignReconRequest(body []byte) string {
	return hmacHex(ReconKeys()[0].Secret, body)
}

// ReconHTTPProblem 返回 http 模式配置缺口，供生产守卫复用；配置齐全返回空。
// v3.41 起密钥格式由 ParseSecretKeys 校验（空段/重复 ID/缺 secret 拒绝）。
func ReconHTTPProblem() string {
	if ReconProvider() != "http" {
		return ""
	}
	if ReconEndpoint() == "" {
		return "RECON_ENDPOINT"
	}
	if _, problem := ParseSecretKeys(ReconSecret(), "RECON_SECRET"); problem != "" {
		return problem
	}
	return ""
}

// ReconStatus 供状态端点复用的配置快照，不含密钥本身。
func ReconStatus() map[string]any {
	return map[string]any{
		"provider":             ReconProvider(),
		"endpoint_configured":  ReconEndpoint() != "",
		"channel":              ReconChannel(),
		"mock_file_configured": ReconMockFile() != "",
		"auto_fetch_ready":     ReconAutoFetchReady(),
		"note":                 "log 适配层不会自动拉取对账文件；mock 读本地 CSV 仅用于联调，不代表机构侧有任何文件",
	}
}
