package gateway

import (
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------------------
// v3.63 浏览器安全响应头：网关全站一次收口。
//
// 这些头的价值在于补「浏览器替用户做决定」的缺口——服务端代码没有漏洞，
// 但浏览器默认行为可能被滥用：
//   - X-Content-Type-Options: nosniff——禁止浏览器嗅探 MIME。没有它，
//     用户上传的「图片」里夹一段 <script>，被直链访问时可能被嗅探成 HTML 执行
//     （衣橱照片已做魔数校验 + 解码重编码，但这层防线属于全站所有响应）。
//   - X-Frame-Options: DENY + CSP frame-ancestors 'none'——双保险防点击劫持：
//     平台页面不允许被任何第三方页面嵌进 iframe，钓鱼站无法叠一层透明按钮
//     诱导用户在不知情下点击「确认支付/同意授权」。
//   - Content-Security-Policy——即使某处将来出现 XSS 注入点，script-src 'self'
//     让注入的 <script> 不执行、外链恶意脚本加载被浏览器直接拒绝；这是对
//     「输入过滤永远可能有漏网」的浏览器侧兜底，与后端转义正交。
//   - Referrer-Policy: strict-origin-when-cross-origin——站外请求只带 origin
//     不带完整 URL，避免 token 型 URL 参数、用户路径经 Referer 泄露到第三方。
//   - Permissions-Policy——把地理定位、支付、USB 等高危能力显式关闭，
//     摄像头/麦克风只留同源（直播连麦是平台核心能力，必须可用）。
//   - Strict-Transport-Security——生产经 HTTPS 时告诉浏览器此后只走 TLS，
//     防 SSL 剥离；本地 http 不发（发了也无效，默认关闭避免混淆）。
//
// CSP 的边界（诚实声明）：connect-src 允许 ws:/wss: 任意主机是演示期的妥协
// （信令 WS 与页面同源，'self' 在现代浏览器覆盖同源 ws，但未来 WS 独立端口
// 或多地域部署时会需要放宽）；style-src 保留 'unsafe-inline'——React 的
// style 属性与运行时注入样式依赖它，去掉会白屏。两处放松都有明确理由，
// 默认策略可用 CSP_POLICY env 整体覆盖（部署侧按需收紧/调整）。
// ---------------------------------------------------------------------------

// defaultCSP 是为 vite 构建的 React SPA 定制的默认策略：
// 脚本/样式/字体全同源，图片允许 data:/blob:（头像与画布导出），
// 连接允许同源与 WebSocket（信令长连），对象/内嵌全部禁止。
const defaultCSP = "default-src 'self'; " +
	"script-src 'self'; " +
	"style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data: blob:; " +
	"font-src 'self' data:; " +
	"connect-src 'self' ws: wss:; " +
	"media-src 'self' blob:; " +
	"object-src 'none'; " +
	"base-uri 'self'; " +
	"form-action 'self'; " +
	"frame-ancestors 'none'"

// cspPolicy 读 CSP_POLICY env：off 显式关闭（应急逃生口，如策略误杀功能），
// 其余非空值整体替换默认策略，空值用默认。
func cspPolicy() string {
	v := strings.TrimSpace(os.Getenv("CSP_POLICY"))
	switch strings.ToLower(v) {
	case "off":
		return ""
	case "":
		return defaultCSP
	default:
		return v
	}
}

// hstsHeader 读 HSTS_MAX_AGE env（秒）：>0 才下发。本地 http 场景默认 0
// 不发；生产守卫强制 >= 15552000（180 天，浏览器 preload 项目门槛）。
func hstsHeader() string {
	raw := strings.TrimSpace(os.Getenv("HSTS_MAX_AGE"))
	if raw == "" {
		return ""
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return ""
	}
	header := fmt.Sprintf("max-age=%d", n)
	if strings.EqualFold(strings.TrimSpace(os.Getenv("HSTS_SUBDOMAINS")), "true") {
		header += "; includeSubDomains"
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("HSTS_PRELOAD")), "true") {
		header += "; preload"
	}
	return header
}

// secureHeaders 是全站响应头中间件：静态页与 API 代理共用一套口径。
// 头部统一在这里设置而不是散在各个 handler——安全基线最容易在
// 「新加一个端点忘了带头」时破洞，集中一处才守得住。
func (s *Service) secureHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		// 直播连麦需要摄像头/麦克风（限同源）；其余高危能力显式关闭。
		h.Set("Permissions-Policy", "camera=(self), microphone=(self), geolocation=(), payment=(), usb=(), interest-cohort=()")
		if csp := cspPolicy(); csp != "" {
			h.Set("Content-Security-Policy", csp)
		}
		if hsts := hstsHeader(); hsts != "" {
			h.Set("Strict-Transport-Security", hsts)
		}
		next.ServeHTTP(w, r)
	})
}
