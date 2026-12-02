package gateway

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"liveplatform/internal/shared"
)

type route struct {
	prefix  string
	service string
}

type bucket struct {
	tokens float64
	last   time.Time
}

type limiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	rate    float64
	burst   float64
}

func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	b, ok := l.buckets[key]
	if !ok {
		l.buckets[key] = &bucket{tokens: l.burst - 1, last: now}
		return true
	}
	b.tokens += now.Sub(b.last).Seconds() * l.rate
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

type Service struct {
	routes    []route
	proxies   map[string]*httputil.ReverseProxy
	limiter   *limiter
	staticDir string
	// vers 是 v3.10 的 token 版本缓存：全集吊销在这里生效（网关是唯一凭证校验点）。
	vers *tokenVerCache
	// sids 是 v3.14 的会话吊销缓存：精确吊销（踢某一台设备）在这里生效。
	sids *sessionRevCache
}

func New() *Service {
	s := &Service{
		routes: []route{
			{"/api/v1/admin", "admin"},
			{"/api/v1/compliance", "admin"},
			{"/api/v1/notifications", "notify"},
			{"/api/v1/providers", "provider"},
			{"/api/v1/categories", "provider"},
			{"/api/v1/reviews", "provider"},
			{"/api/v1/favorites", "provider"},
			{"/api/v1/portfolios", "provider"},
			{"/api/v1/bookings", "session"},
			{"/api/v1/availabilities", "session"},
			{"/api/v1/appeals", "safety"},
			{"/api/v1/consents", "session"},
			{"/api/v1/calls", "session"},
			{"/api/v1/compensations", "session"},
			{"/api/v1/sessions", "session"},
			// v3.24 服务回顾（只读元数据，替代可回放的私密录屏）。
			{"/api/v1/me", "session"},
			{"/api/v1/broadcasts", "session"},
			{"/api/v1/invitations", "session"},
			// v3.30 即时倾诉：排队、接单与配置都由 session-svc 承载。
			{"/api/v1/instant", "session"},
			{"/api/v1/rooms", "signaling"},
			{"/api/v1/safety", "safety"},
			{"/api/v1/orders", "billing"},
			// v3.23 金币钱包：充值 / 余额 / 流水 / 榜单。全部落在 billing-svc，
			// 资金相关逻辑不与业务服务混放（对账时只有一个入口）。
			{"/api/v1/coins", "billing"},
			// v3.24 权益券与对公结算单：券是抽奖/邀请返现的合规替代，
			// 结算单是主播提现的替代（只能看账、开票，没有可提现余额）。
			{"/api/v1/coupons", "billing"},
			{"/api/v1/provider/settlements", "billing"},
			{"/api/v1/bills", "billing"},
			{"/api/v1/payouts", "billing"},
			// v3.35 支付方式能力与绑定：仍然由 billing 统一持有资金入口。
			{"/api/v1/payments", "billing"},
			{"/api/v1/risk", "risk"},
			{"/api/v1/users", "user"},
			{"/api/v1/auth", "user"},
			{"/api/v1/account", "user"},
		},
		proxies: map[string]*httputil.ReverseProxy{},
		limiter: &limiter{buckets: map[string]*bucket{}, rate: 60, burst: 120},
		vers:    newTokenVerCache(),
		sids:    newSessionRevCache(),
	}
	for name := range shared.ServicePorts {
		if name == "gateway" {
			continue
		}
		target, _ := url.Parse(shared.ServiceURL(name))
		proxy := httputil.NewSingleHostReverseProxy(target)
		proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
			log.Printf("[gateway] upstream error %s: %v", shared.RedactPath(r.URL.Path), err)
			shared.Fail(w, r, http.StatusBadGateway, "上游服务不可用："+err.Error())
		}
		s.proxies[name] = proxy
	}
	s.staticDir = findStaticDir()
	return s
}

func findStaticDir() string {
	if v := os.Getenv("WEB_DIST"); v != "" {
		if _, err := os.Stat(filepath.Join(v, "index.html")); err == nil {
			return v
		}
	}
	candidates := []string{"../web/dist", "../../web/dist", "web/dist", "../web/public"}
	for _, c := range candidates {
		abs, err := filepath.Abs(c)
		if err == nil {
			if _, err := os.Stat(filepath.Join(abs, "index.html")); err == nil {
				return abs
			}
		}
	}
	return ""
}

func (s *Service) Register(mux *http.ServeMux) {
	// v3.63：内层 mux + secureHeaders 包装——全部路由（静态页/API/健康检查）
	// 统一获得浏览器安全响应头，新端点不可能漏带头。
	inner := http.NewServeMux()
	inner.HandleFunc("GET /healthz", s.health)
	inner.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		shared.OK(w, r, map[string]any{"ready": true})
	})
	// v3.10：user-svc 在改密 / 重置 / 退出所有设备 / 封禁后把新版本推过来，
	// 让吊销即时生效（不依赖缓存 TTL）。需要内部令牌，外部无法调用。
	inner.HandleFunc("POST /internal/auth/token-version", s.tokenVersionPush)
	// v3.14：user-svc 在精确吊销某台设备后把 sid 推过来，让吊销即时生效。
	inner.HandleFunc("POST /internal/auth/session-revoked", s.sessionRevokedPush)
	inner.Handle("/api/", http.HandlerFunc(s.serveAPI))
	inner.Handle("/", s.static())
	mux.Handle("/", s.secureHeaders(inner))
}

func (s *Service) match(path string) (string, bool) {
	best := ""
	service := ""
	for _, rt := range s.routes {
		if (path == rt.prefix || strings.HasPrefix(path, rt.prefix+"/")) && len(rt.prefix) > len(best) {
			best, service = rt.prefix, rt.service
		}
	}
	return service, service != ""
}

func publicPath(r *http.Request) bool {
	p := r.URL.Path
	if r.Method == http.MethodPost {
		switch p {
		case "/api/v1/auth/register", "/api/v1/auth/login",
			// v3.8：忘记密码的两步必须匿名可达（用户正是因为没有登录态才要重置）。
			"/api/v1/auth/password-reset/request", "/api/v1/auth/password-reset/confirm",
			// v3.12：第二因子校验必须匿名可达——此时用户手里只有 ticket，还没有 token。
			"/api/v1/auth/mfa/verify",
			// v3.43：MFA 死锁兜底同理匿名可达——恢复码用尽 + 设备丢失的用户
			// 连登录都做不到，正是没有登录态的一群人。
			"/api/v1/auth/mfa/recovery-request", "/api/v1/auth/mfa/recovery-confirm",
			// v3.50 注销冷静期撤销：当事人 token 已在申请注销时全部吊销，
			// 撤销通道必须匿名可达（手机号 + 口令 + 短信验证码三因子自证身份）。
			"/api/v1/auth/account-close/code", "/api/v1/auth/account-close/cancel",
			// v3.52 登录锁定的自助提前解锁：被锁用户正是没有登录态的一群人，
			// 申领与确认两步同样匿名可达（三因子自证身份）。
			"/api/v1/auth/guard/unlock/request", "/api/v1/auth/guard/unlock/confirm",
			// v3.59 通行密钥登录的两步：用户此刻没有 token（正是要拿它换登录态），
			// 匿名可达；finish 侧校验断言签名与质询绑定，不依赖前置登录态。
			"/api/v1/auth/webauthn/login/begin", "/api/v1/auth/webauthn/login/finish",
			// v3.60 应急冻结/解冻：被盗用户此刻可能已没有登录态（盗号者先踢线），
			// 三步全部匿名可达；freeze 靠手机号+口令双因子，unfreeze 三因子。
			"/api/v1/auth/emergency/freeze",
			"/api/v1/auth/emergency/unfreeze/request", "/api/v1/auth/emergency/unfreeze/confirm":
			return true
		}
	}
	if r.Method == http.MethodGet {
		// 只读目录 / 合规说明 / 已审核评价可匿名访问；mine / pending 必须带身份。
		if p == "/api/v1/providers" || p == "/api/v1/categories" ||
			p == "/api/v1/compliance" || p == "/api/v1/reviews" {
			return true
		}
		if strings.HasPrefix(p, "/api/v1/providers/") && p != "/api/v1/providers/mine" {
			return true
		}
	}
	return false
}

// mfaEnrollPath 是「还没完成两步验证绑定」时仍然放行的最小集合。
//
// 这份白名单必须刚好够完成绑定，多放一个接口就等于给一条绕过路径：
// 用户要能读自己的账号（知道自己是谁、什么角色）、能取密钥、能确认绑定、
// 能停用（防止绑定到一半换手机）、能退出所有设备（怀疑泄露时的第一反应）。
// 业务接口一律不在其中——那正是两步验证要保护的东西。
func mfaEnrollPath(r *http.Request) bool {
	switch r.URL.Path {
	case "/api/v1/auth/mfa/setup", "/api/v1/auth/mfa/enable",
		"/api/v1/auth/mfa/disable", "/api/v1/auth/mfa",
		"/api/v1/users/me", "/api/v1/auth/logout-all":
		return true
	}
	return false
}

// requiredRole 是网关层的第一道角色闸门：写操作按端隔离，用户端没有任何开播入口。
// 领域服务内还有第二道 requireRole 校验，绕过网关直连业务服务同样会被拒绝。
func requiredRole(method, path string) string {
	if method != http.MethodPost {
		return ""
	}
	const bp = "/api/v1/broadcasts"
	const ip = "/api/v1/invitations"
	const sp = "/api/v1/availabilities"
	const bk = "/api/v1/bookings"
	if path == "/api/v1/sessions" || (strings.HasPrefix(path, "/api/v1/sessions/") && strings.HasSuffix(path, "/camera")) {
		return "user"
	}
	// v1.4 / P0：呼叫、同意书、课前资料与小结按端隔离；资料允许双方写，因此不加闸门。
	if strings.HasPrefix(path, "/api/v1/sessions/") {
		switch {
		case strings.HasSuffix(path, "/consent"), strings.HasSuffix(path, "/call/answer"),
			strings.HasSuffix(path, "/call/decline"):
			return "user"
		case strings.HasSuffix(path, "/call/cancel"), strings.HasSuffix(path, "/call"),
			strings.HasSuffix(path, "/summary"):
			return "provider"
		// v2.1 垂类：衣橱档案与情绪自评是用户本人的结构化输入，仅用户端可写。
		case strings.HasSuffix(path, "/wardrobe"), strings.HasSuffix(path, "/wardrobe/images"),
			strings.HasSuffix(path, "/mood"):
			return "user"
		}
	}
	if strings.HasPrefix(path, "/api/v1/bookings/") && strings.HasSuffix(path, "/no-show") {
		return "user"
	}
	// v1.3：可服务时段仅主播可发布/下架；预约创建与撤回仅用户端，确认/拒绝/完成仅主播端。
	if path == sp || (strings.HasPrefix(path, sp+"/") && strings.HasSuffix(path, "/close")) {
		return "provider"
	}
	if path == bk {
		return "user"
	}
	if strings.HasPrefix(path, bk+"/") {
		if strings.HasSuffix(path, "/confirm") || strings.HasSuffix(path, "/reject") ||
			strings.HasSuffix(path, "/complete") ||
			// v3.20：服务者侧取消是主播端的动作，用户端不该有这条路径
			strings.HasSuffix(path, "/provider-cancel") {
			return "provider"
		}
		if strings.HasSuffix(path, "/cancel") || strings.HasSuffix(path, "/remind") {
			return "user"
		}
		// v3.21：改期的决定权在用户（接受/拒绝），提议权在服务者 —— 两个方向分开收口。
		if strings.HasSuffix(path, "/reschedule/accept") || strings.HasSuffix(path, "/reschedule/decline") {
			return "user"
		}
		if strings.HasSuffix(path, "/reschedule") {
			return "provider"
		}
	}
	if strings.HasPrefix(path, "/api/v1/appeals/") && strings.HasSuffix(path, "/decision") {
		return "admin"
	}
	if path == bp || (strings.HasPrefix(path, bp+"/") &&
		(strings.HasSuffix(path, "/close") || strings.HasSuffix(path, "/instant"))) {
		return "provider"
	}
	// v3.30 即时倾诉：用户端只能发起与取消，接单/忽略是主播端动作。
	const jp = "/api/v1/instant/requests"
	if path == jp || (strings.HasPrefix(path, jp+"/") && strings.HasSuffix(path, "/cancel")) {
		return "user"
	}
	if strings.HasPrefix(path, jp+"/") &&
		(strings.HasSuffix(path, "/accept") || strings.HasSuffix(path, "/decline")) {
		return "provider"
	}
	if path == "/api/v1/reviews" {
		return "user"
	}
	// v3.32 需求推荐只给登录用户：需求描述可能含个人状况，不能匿名提交。
	if path == "/api/v1/providers/recommend" {
		return "user"
	}
	// v3.35 绑定支付方式只允许登录用户端；能力探测是公开的。
	if path == "/api/v1/payments/methods" {
		return "user"
	}
	// v2.2 作品集：发布与删除仅服务者本人（服务内还有归属校验）。
	if path == "/api/v1/portfolios" || (strings.HasPrefix(path, "/api/v1/portfolios/") && strings.HasSuffix(path, "/remove")) {
		return "provider"
	}
	if strings.HasSuffix(path, "/moderate") && strings.HasPrefix(path, "/api/v1/reviews/") {
		return "admin"
	}
	if path == ip {
		return "user"
	}
	// v3.24：绑定邀请关系只能由用户端发起（主播端不参与拉新）。
	// 开票申请只能由服务者本人发起；结算单读取由服务内按身份过滤，不限角色。
	if path == "/api/v1/coupons/referral/bind" {
		return "user"
	}
	if strings.HasPrefix(path, "/api/v1/provider/settlements/") && strings.HasSuffix(path, "/invoice") {
		return "provider"
	}
	if strings.HasPrefix(path, ip+"/") {
		if strings.HasSuffix(path, "/accept") || strings.HasSuffix(path, "/reject") {
			return "provider"
		}
		if strings.HasSuffix(path, "/cancel") {
			return "user"
		}
		// v3.39：失败邀请的一键重试由用户本人发起（服务内还校验归属与请款状态）。
		if strings.HasSuffix(path, "/retry") {
			return "user"
		}
	}
	return ""
}

func roleCN(role string) string {
	switch role {
	case "provider":
		return "主播端"
	case "admin":
		return "管理端"
	default:
		return "用户端"
	}
}

// serveWebSocket 是长连专用鉴权分支：校验 query 中的 JWT 与房间令牌，
// 剥离客户端可伪造的身份头，注入可信身份后再交给 ReverseProxy 升级转发。
func (s *Service) serveWebSocket(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	if token == "" {
		token = shared.BearerToken(r)
	}
	claims, err := shared.ParseToken(token)
	if err != nil {
		shared.Fail(w, r, http.StatusUnauthorized, "WebSocket 登录凭证无效或已过期")
		return
	}
	// v3.10：长连也要吊销——否则改密后攻击者手里的 token 仍能重连信令。
	if err := s.vers.check(r.Context(), claims.Sub, claims.Ver); err != nil {
		status, msg := failMessage(err)
		shared.Fail(w, r, status, msg)
		return
	}
	// v3.14：被精确吊销的会话同样不能重连长连。
	if claims.SID != "" {
		if err := s.sids.check(r.Context(), claims.SID); err != nil {
			status, msg := sessionFailMessage()
			shared.Fail(w, r, status, msg)
			return
		}
	}
	roomToken := r.URL.Query().Get("room_token")
	if roomToken == "" {
		shared.Fail(w, r, http.StatusBadRequest, "缺少房间令牌")
		return
	}
	if !s.limiter.allow(clientIP(r) + "|signaling") {
		shared.Fail(w, r, http.StatusTooManyRequests, "请求过于频繁，请稍后重试")
		return
	}
	r2 := r.Clone(r.Context())
	for _, h := range []string{"X-User-ID", "X-User-Role", "X-User-Name", "X-Gateway", "X-Internal-Token", "X-Room-Token", "X-User-MFA"} {
		r2.Header.Del(h)
	}
	r2.Header.Set("X-Gateway", "1")
	r2.Header.Set("X-User-ID", claims.Sub)
	r2.Header.Set("X-User-Role", claims.Role)
	r2.Header.Set("X-User-Name", claims.Name)
	r2.Header.Set("X-Room-Token", roomToken)
	if rid := shared.RequestID(r); rid != "" {
		r2.Header.Set("X-Request-ID", rid)
	}
	// 令牌只用于网关校验，不下发到业务服务，避免出现在上游访问日志中。
	q := r2.URL.Query()
	q.Del("token")
	q.Del("room_token")
	r2.URL.RawQuery = q.Encode()
	s.proxies["signaling"].ServeHTTP(w, r2)
}

func (s *Service) serveAPI(w http.ResponseWriter, r *http.Request) {
	// 内部端点不经网关暴露，避免绕过合规闸门。
	if strings.HasPrefix(r.URL.Path, "/internal/") || strings.Contains(r.URL.Path, "/internal/") {
		shared.Fail(w, r, http.StatusForbidden, "内部端点不允许外部访问")
		return
	}
	if shared.IsWSUpgrade(r) {
		if !strings.HasPrefix(r.URL.Path, "/api/v1/rooms/") || !strings.HasSuffix(r.URL.Path, "/ws") {
			shared.Fail(w, r, http.StatusBadRequest, "仅房间信令端点支持 WebSocket 升级")
			return
		}
		s.serveWebSocket(w, r)
		return
	}
	service, ok := s.match(r.URL.Path)
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "未匹配到服务路由")
		return
	}
	if !s.limiter.allow(clientIP(r) + "|" + service) {
		shared.Fail(w, r, http.StatusTooManyRequests, "请求过于频繁，请稍后重试")
		return
	}

	// 客户端可能伪造身份头，先全部清除，再由网关注入可信身份。
	for _, h := range []string{"X-User-ID", "X-User-Role", "X-User-Name", "X-Gateway", "X-Internal-Token", "X-User-MFA"} {
		r.Header.Del(h)
	}
	var claims shared.Claims
	if !publicPath(r) {
		token := shared.BearerToken(r)
		c, err := shared.ParseToken(token)
		if err != nil {
			shared.Fail(w, r, http.StatusUnauthorized, "登录凭证无效或已过期")
			return
		}
		claims = c
		// v3.10：签名有效不等于仍然有效——token 版本落后于用户当前版本即已吊销。
		if claims.Sub != "" {
			if err := s.vers.check(r.Context(), claims.Sub, claims.Ver); err != nil {
				status, msg := failMessage(err)
				shared.Fail(w, r, status, msg)
				return
			}
		}
		// v3.14：精确吊销——只踢一台设备，不动其它会话。与版本校验同层
		// （凭证有效性），因此同样放在 MFA 角色闸门之前：失效先于权限。
		// 老 token 没有 sid，跳过该检查（只受版本号控制）。
		if claims.SID != "" {
			if err := s.sids.check(r.Context(), claims.SID); err != nil {
				status, msg := sessionFailMessage()
				shared.Fail(w, r, status, msg)
				return
			}
		}
	}
	// v3.12：被强制两步验证的角色（生产守卫保证含 admin）必须手持
	// 「已通过第二因子」的 token。这里刻意放在版本校验之后、角色闸门之前：
	// 版本落后先当吊销处理（401），两步验证缺失再谈权限（403）——
	// 顺序反了会让「已吊销的 token 缺 MFA」这类请求拿到 403，
	// 客户端会误以为「补个码就行」，而实际上得重新登录。
	if !publicPath(r) && shared.MFARoleRequires2FA(claims.Role) && !claims.MFA && !mfaEnrollPath(r) {
		shared.Fail(w, r, http.StatusForbidden, "该账号角色要求两步验证，请先在账户安全中完成绑定")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/v1/admin") && claims.Role != "admin" {
		shared.Fail(w, r, http.StatusForbidden, "管理端接口需要管理员权限")
		return
	}
	if need := requiredRole(r.Method, r.URL.Path); need != "" && claims.Role != need {
		shared.Fail(w, r, http.StatusForbidden, "该操作仅允许"+roleCN(need)+"执行，网关已按角色隔离拒绝")
		return
	}
	r.Header.Set("X-Gateway", "1")
	r.Header.Set("X-User-ID", claims.Sub)
	r.Header.Set("X-User-Role", claims.Role)
	r.Header.Set("X-User-Name", claims.Name)
	// v3.45：MFA 开启状态随可信头下发。资金高危操作（退款 / 余额退现）的
	// step-up 新鲜度闸门只对 MFAEnabled 用户生效，而 billing 等下游服务
	// 拿不到用户表——MFA 与否由签发 token 时的 claims.MFA 给出，
	// 客户端伪造不了（同组头已先剥离）。
	if claims.MFA {
		r.Header.Set("X-User-MFA", "1")
	}
	if rid := shared.RequestID(r); rid != "" {
		r.Header.Set("X-Request-ID", rid)
	}
	s.proxies[service].ServeHTTP(w, r)
}

func clientIP(r *http.Request) string {
	if v := r.Header.Get("X-Forwarded-For"); v != "" {
		return strings.TrimSpace(strings.Split(v, ",")[0])
	}
	return r.RemoteAddr
}

func (s *Service) health(w http.ResponseWriter, r *http.Request) {
	type result struct {
		Name   string `json:"name"`
		Status string `json:"status"`
	}
	results := make([]result, 0, len(shared.ServicePorts))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for name := range shared.ServicePorts {
		if name == "gateway" {
			continue
		}
		wg.Add(1)
		go func(n string) {
			defer wg.Done()
			status := "UP"
			client := &http.Client{Timeout: 800 * time.Millisecond}
			resp, err := client.Get(shared.ServiceURL(n) + "/healthz")
			if err != nil {
				status = "DOWN"
			} else {
				defer resp.Body.Close()
				if resp.StatusCode != 200 {
					status = "DEGRADED"
				}
			}
			mu.Lock()
			results = append(results, result{Name: n, Status: status})
			mu.Unlock()
		}(name)
	}
	wg.Wait()
	shared.OK(w, r, map[string]any{"gateway": "UP", "services": results, "web_dist": s.staticDir != ""})
}

func (s *Service) static() http.Handler {
	if s.staticDir == "" {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0, "message": "backend online",
				"hint": fmt.Sprintf("前端尚未构建：cd web && npm install && npm run build，或设置 WEB_DIST 指向静态目录。API 入口：%s", "/api/v1"),
			})
		})
	}
	fs := http.FileServer(http.Dir(s.staticDir))
	// 缓存策略（2026-11-17 白屏事故的防复发加固）：
	//   - index.html（含 SPA 回退）：no-cache——每次使用前必须重验证，保证发版后
	//     浏览器立刻拿到引用新 bundle 的页面，绝不用缓存的旧壳。
	//   - /assets/*：文件名带内容哈希（vite build 产物），内容不变则文件名不变，
	//     可以放心长缓存 immutable；故障期间的坏响应（HTML 当 JS）也会因为
	//     index.html 不再被缓存、发版即换新 hash 而无法长期毒化客户端。
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			target := filepath.Join(s.staticDir, filepath.Clean("/"+r.URL.Path))
			if _, err := os.Stat(target); err != nil {
				w.Header().Set("Cache-Control", "no-cache")
				http.ServeFile(w, r, filepath.Join(s.staticDir, "index.html"))
				return
			}
			if strings.HasPrefix(r.URL.Path, "/assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			}
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		fs.ServeHTTP(w, r)
	})
}
