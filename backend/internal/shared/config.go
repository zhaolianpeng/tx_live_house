package shared

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// 服务名 -> 默认端口。所有端口均可通过 PORT 或 SERVICE_<NAME>_URL 覆盖。
var ServicePorts = map[string]string{
	"gateway":   "18080",
	"user":      "18101",
	"provider":  "18102",
	"session":   "18103",
	"signaling": "18104",
	"safety":    "18105",
	"billing":   "18106",
	"risk":      "18107",
	"notify":    "18108",
	"admin":     "18109",
}

func Env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// AddrFor 返回服务监听地址，PORT 环境变量优先级最高。
func AddrFor(name string) string {
	port := Env("PORT", ServicePorts[name])
	if port == "" {
		port = "18000"
	}
	if strings.HasPrefix(port, ":") {
		return port
	}
	return ":" + port
}

// ServiceURL 返回服务间调用基址，便于本地进程与 K8s Service 双模式运行。
func ServiceURL(name string) string {
	key := "SERVICE_" + strings.ToUpper(name) + "_URL"
	if v := os.Getenv(key); v != "" {
		return strings.TrimRight(v, "/")
	}
	return fmt.Sprintf("http://127.0.0.1:%s", ServicePorts[name])
}

func JWTSecret() string     { return Env("JWT_SECRET", "liveplatform-dev-secret-change-me") }
func InternalToken() string { return Env("INTERNAL_TOKEN", "liveplatform-internal-token") }
func SnapshotDir() string   { return os.Getenv("SNAPSHOT_DIR") }
func DatabaseDSN() string   { return os.Getenv("DATABASE_DSN") }
func AppEnv() string        { return Env("APP_ENV", "development") }

// ICEServers 返回房间令牌接口下发给客户端的 ICE 配置。
// 演示环境只有公共 STUN；生产必须通过 TURN_URLS（或 TURN_URL）+ TURN_SECRET
// 指定自建或云厂商 TURN（REST API 短期凭证），否则对称 NAT / 跨运营商场景无法连通。
// 每条中继都是独立的 iceServers 条目（浏览器按序尝试），多地域部署可声明多个
// turn: / turns: 地址实现故障切换。TURN_SECRET 存在时按 coturn REST 规范生成
// 短期凭证；不存在则回退到 TURN_USERNAME / TURN_CREDENTIAL（仅演示，生产守卫会拒绝）。
func ICEServers() []map[string]any {
	out := []map[string]any{{"urls": Env("STUN_URL", "stun:stun.l.google.com:19302")}}
	urls := TURNURLs()
	if len(urls) == 0 {
		return out
	}
	// 同一批凭证供所有中继复用：coturn REST 凭证与具体中继地址无关，
	// 多地中继只要共享同一个 static-auth-secret 即可通用。
	username, credential := TurnCredentials(TurnTTL(), time.Now())
	for _, u := range urls {
		turn := map[string]any{"urls": u}
		if username != "" {
			turn["username"] = username
			turn["credential"] = credential
			turn["credentialType"] = "password"
		} else {
			if v := os.Getenv("TURN_USERNAME"); v != "" {
				turn["username"] = v
			}
			if v := os.Getenv("TURN_CREDENTIAL"); v != "" {
				turn["credential"] = v
			}
		}
		out = append(out, turn)
	}
	return out
}

// ValidateProductionConfig 生产环境强制要求显式密钥与 TURN 中继，避免开发默认值带入线上。
func ValidateProductionConfig() error {
	if AppEnv() != "production" {
		return nil
	}
	var missing []string
	if os.Getenv("JWT_SECRET") == "" {
		missing = append(missing, "JWT_SECRET")
	}
	if os.Getenv("INTERNAL_TOKEN") == "" {
		missing = append(missing, "INTERNAL_TOKEN")
	}
	if DatabaseDSN() == "" {
		missing = append(missing, "DATABASE_DSN")
	}
	// v3.62：快照完整性签名密钥。生产强制 DATABASE_DSN，但 MySQL 不可用时会
	// fallback 到内存表——若恰好配置了 SNAPSHOT_DIR，未签名的快照文件可以被
	// 离线篡改后重启生效；强制配钥让 fallback 路径也覆盖完整性校验。
	if SnapshotHMACKey() == "" {
		missing = append(missing, "SNAPSHOT_HMAC_KEY")
	}
	// v3.63：生产 HTTPS 部署必须启用 HSTS（180 天起）——SSL 剥离攻击的浏览器
	// 侧防线，由网关随响应下发。守卫直接读 env（gateway 逻辑在网关包，避免循环依赖）。
	if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv("HSTS_MAX_AGE"))); err != nil || n < 15552000 {
		missing = append(missing, "HSTS_MAX_AGE（生产 HTTPS 部署必须启用，>= 15552000）")
	}
	// v3.64：新设备冷却窗。本地默认关闭（不打扰演示），生产必须 >= 24 小时——
	// 盗号止损窗口短于一天就形同虚设。
	if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv("DEVICE_TRUST_COOLDOWN_HOURS"))); err != nil || n < 24 {
		missing = append(missing, "DEVICE_TRUST_COOLDOWN_HOURS（生产必须 >= 24）")
	}
	if len(TURNURLs()) == 0 {
		missing = append(missing, "TURN_URLS/TURN_URL")
	}
	// v2.3：生产强制 TURN REST 短期凭证，固定用户名/口令模式直接拒绝启动。
	if os.Getenv("TURN_SECRET") == "" {
		missing = append(missing, "TURN_SECRET")
	}
	// v2.4：生产至少需要一条 turns: TLS 中继，避免凭证与媒体在明文链路上传输。
	if len(TURNURLs()) > 0 && !HasTURNTLS() {
		missing = append(missing, "TURN_URLS 需包含 turns: TLS 中继")
	}
	// v2.6：生产不允许只靠本地关键词表，必须接内容安全厂商且为 fail-closed。
	switch ModerationProvider() {
	case "local":
		missing = append(missing, "MODERATION_PROVIDER=http")
	case "http":
		if os.Getenv("MODERATION_ENDPOINT") == "" {
			missing = append(missing, "MODERATION_ENDPOINT")
		}
		if os.Getenv("MODERATION_SECRET") == "" {
			missing = append(missing, "MODERATION_SECRET")
		}
		if ModerationFailOpen() {
			missing = append(missing, "MODERATION_FAIL_MODE=closed")
		}
	default:
		missing = append(missing, "MODERATION_PROVIDER(local|http)")
	}
	// v2.8：生产必须能验证支付机构回调，且不得保留「客户端直付」这条演示捷径。
	// v3.41：密钥格式升级校验——多密钥轮换列表必须为合法的 key_id:secret 段
	//（空段/缺 ID/缺 secret/ID 重复都会让宽限期验签顺序不可预期）。
	if _, problem := ParseSecretKeys(os.Getenv("PAY_SECRET"), "PAY_SECRET"); problem != "" {
		missing = append(missing, problem)
	}
	// 直接读环境变量而不是 MockPayAllowed()：后者在生产恒为 false，
	// 用它判断会让守卫永远通过。生产必须显式声明关闭。
	if !strings.EqualFold(strings.TrimSpace(os.Getenv("ALLOW_MOCK_PAY")), "false") {
		missing = append(missing, "ALLOW_MOCK_PAY=false")
	}
	// v3.35：预授权/代扣适配层在生产必须接真实机构，log/mock 只能本地联调。
	// PAY_SECRET 已在上一段检查，这里不重复；它同时覆盖回调验签与出站签名。
	switch PayProvider() {
	case "log", "mock", "":
		missing = append(missing, "PAY_PROVIDER=http")
	case "http":
		if PayEndpoint() == "" {
			missing = append(missing, "PAY_ENDPOINT")
		}
	default:
		missing = append(missing, "PAY_PROVIDER(log|mock|http)")
	}
	// v3.40：对账文件自动拉取在生产必须接真实文件源——log/mock 模式意味着
	// T+1 核销永远靠人工导入，v3.27 的缺口 advisory 会一直挂着没人处理。
	switch ReconProvider() {
	case "log", "mock", "":
		missing = append(missing, "RECON_PROVIDER=http")
	case "http":
		if problem := ReconHTTPProblem(); problem != "" {
			missing = append(missing, problem)
		}
	default:
		missing = append(missing, "RECON_PROVIDER(log|mock|http)")
	}
	// v3.3：密码摘要参数不得低于 OWASP 最低配置。允许通过环境变量调参是为了
	// 让小规格机器能跑，但不能让「省 CPU」把线上悄悄打回弱哈希。
	if problem := PasswordParamsProblem(); problem != "" {
		missing = append(missing, problem)
	}
	// v3.8：验证码不能写日志——日志会落盘并被采集，等于把验证码发给所有能看日志的人。
	// 生产必须接真实短信通道（http），且必须有签名密钥。
	switch SMSProvider() {
	case "log", "":
		missing = append(missing, "SMS_PROVIDER=http")
	case "http":
		if SMSEndpoint() == "" {
			missing = append(missing, "SMS_ENDPOINT")
		}
		if SMSSecret() == "" {
			missing = append(missing, "SMS_SECRET")
		}
	default:
		missing = append(missing, "SMS_PROVIDER(log|http)")
	}
	// v3.30：用户触达不能只写 outbox 日志——匹配成功、退款到账若没有主动出口，
	// 用户不登录就永远不知道发生了什么。生产必须接真实服务商并带签名。
	switch strings.ToLower(strings.TrimSpace(os.Getenv("NOTIFY_PROVIDER"))) {
	case "log", "":
		missing = append(missing, "NOTIFY_PROVIDER=http")
	case "http":
		if os.Getenv("NOTIFY_ENDPOINT") == "" {
			missing = append(missing, "NOTIFY_ENDPOINT")
		}
		if os.Getenv("NOTIFY_SECRET") == "" {
			missing = append(missing, "NOTIFY_SECRET")
		}
	default:
		missing = append(missing, "NOTIFY_PROVIDER(log|http)")
	}
	// v3.33：图片必须写在无鉴权 static() 目录之外。把 UPLOAD_DIR 指到
	// WEB_DIST（或其子目录）等于绕过「审核后才可下载」的全部闸门。
	uploadDir := strings.TrimSpace(os.Getenv("UPLOAD_DIR"))
	webDist := strings.TrimSpace(os.Getenv("WEB_DIST"))
	if uploadDir == "" || webDist == "" {
		missing = append(missing, "UPLOAD_DIR 与 WEB_DIST 必须显式配置且分离")
	} else {
		u, eu := filepath.Abs(filepath.Clean(uploadDir))
		w, ew := filepath.Abs(filepath.Clean(webDist))
		if eu == nil && ew == nil {
			rel, err := filepath.Rel(w, u)
			if err == nil && (rel == "." || (!strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel))) {
				missing = append(missing, "UPLOAD_DIR 不能位于 WEB_DIST 内（网关静态分支无鉴权）")
			}
		}
	}
	// v3.10：token 版本校验的 fail-open 会把「user-svc 抖一下」变成吊销绕过窗口，
	// 生产必须 fail-closed（回源失败即 401，而不是放行）。
	switch strings.ToLower(strings.TrimSpace(os.Getenv("TOKEN_VER_FAIL_OPEN"))) {
	case "", "0", "false", "off", "no":
	case "1", "true", "on", "yes":
		missing = append(missing, "TOKEN_VER_FAIL_OPEN=0")
	default:
		missing = append(missing, "TOKEN_VER_FAIL_OPEN(0|1)")
	}
	// v3.11：生产必须启用密码摘要信封加密——argon2id 只让爆破变慢，
	// 拖库那一刻摘要已经泄露；密钥交给 KMS 才有独立的权限与审计。
	if problem := SecretBoxProblem(); problem != "" {
		missing = append(missing, problem)
	}
	// v3.12：生产必须对管理员强制两步验证。这一条不是「建议开启」——
	// 管理员账号一旦被口令撞开，攻击者拿到的不是一个用户的会话，而是整条
	// 审核 / 封禁 / 数据看板链路；而管理员的登录入口与普通用户完全同一条，
	// 不多一道因子就等于把最高权限挂在最普通的凭证上。
	if roles := MFARequiredRoles(); len(roles) == 0 {
		missing = append(missing, "MFA_REQUIRED_ROLES（生产必须包含 admin）")
	} else if !MFARoleRequires2FA("admin") {
		missing = append(missing, "MFA_REQUIRED_ROLES 需包含 admin")
	}
	if len(missing) > 0 {
		return fmt.Errorf("production mode requires explicit env: %s", strings.Join(missing, ", "))
	}
	return nil
}
