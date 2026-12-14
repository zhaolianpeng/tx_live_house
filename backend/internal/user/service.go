package user

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"liveplatform/internal/shared"
)

type Service struct {
	users shared.Storer[shared.User]
	// tickets 是导出申领工单：只记「谁在什么时候申领/换取过」，不含任何业务数据副本。
	tickets shared.Storer[shared.ExportTicket]
	// guard 是 v3.4 的登录失败计数与临时锁定（按手机号派生，见 loginguard.go）。
	guard *loginGuard
	// codes 是 v3.8 的短信验证码记录（按手机号派生，只存 HMAC 校验值，见 reset.go）。
	codes shared.Storer[smsCode]
	// guardAlerts 是 v3.9 的撞库告警（按「网段 + 窗口」派生，见 guardalert.go）。
	guardAlerts shared.Storer[guardAlert]
	// loginNets 是 v3.13 的登录网段记录（按「用户 + 网段」派生，见 loginnet.go）。
	loginNets shared.Storer[loginNet]
	// sessions 是 v3.14 的登录会话记录（sid 即主键，见 loginsessions.go）。
	sessions shared.Storer[loginSession]
	// v3.59 WebAuthn：通行密钥凭证存储 + 一次性协议质询（见 webauthn.go）。
	waCreds      shared.Storer[shared.WebAuthnCred]
	waMu         sync.Mutex
	waChallenges map[string]waChallenge
	// v3.68 质询表上次清扫时刻（惰性清扫节流，见 webauthn.go putChallenge）。
	waSweptAt time.Time
	// v3.69 匿名可达存储表的惰性清扫节流，以及登录失败记录「读改写」与
	// 「判定过期并删除」之间的互斥（见 stalerecords.go）。
	sweepMu                       sync.Mutex
	attemptsSweptAt, codesSweptAt time.Time
	guardWriteMu                  sync.Mutex
	// v3.60 应急冻结：24h 窗口内的冻结次数记录（防滥用，见 emergency.go）。
	freezeMu  sync.Mutex
	freezeLog map[string][]time.Time
	// v3.70 自救通道的口令错误限次：账号本身已处于锁定/冻结等非正常状态，
	// 登录守卫的计数对它没有约束力，这里按手机号另记一张进程内滑窗
	// （见 loginguard.go failRescuePassword）。
	rescueFailMu sync.Mutex
	rescueFails  map[string][]time.Time
	// v3.64 新设备冷却：设备首见登记（见 devicetrust.go）。
	devTrust shared.Storer[deviceTrust]
}

type loginGuard struct {
	attempts shared.Storer[shared.LoginAttempt]
}

func New() *Service {
	s := &Service{
		users:        shared.NewTable[shared.User]("users"),
		tickets:      shared.NewTable[shared.ExportTicket]("export_tickets"),
		guard:        &loginGuard{attempts: shared.NewTable[shared.LoginAttempt]("login_attempts")},
		codes:        shared.NewTable[smsCode]("sms_codes"),
		guardAlerts:  shared.NewTable[guardAlert]("guard_alerts"),
		loginNets:    shared.NewTable[loginNet]("login_nets"),
		sessions:     shared.NewTable[loginSession]("login_sessions"),
		waCreds:      shared.NewTable[shared.WebAuthnCred]("webauthn_creds"),
		waChallenges: make(map[string]waChallenge),
		freezeLog:    make(map[string][]time.Time),
		rescueFails:  make(map[string][]time.Time),
		devTrust:     shared.NewTable[deviceTrust]("device_trust"),
	}
	s.seed()
	return s
}

func (s *Service) seed() {
	if s.users.Count() > 0 {
		return
	}
	adminPW, demoPW, err := seedPasswords()
	if err != nil {
		// 种子口令配错就别启动：跑起来意味着管理员入口用的是「以为改过、其实没改」的口令，
		// 这比启动失败危险得多。
		log.Fatalf("[user] 种子口令配置有误：%v", err)
	}
	admin := newUserWithID("usr_admin", "13800000000", adminPW, "平台管理员", "admin")
	admin.KYCStatus, admin.Adult = "verified", true
	// v3.47 双人复核的前提：撤销安全处置需要两名不同管理员，一个管理员账号
	// 永远凑不齐确认——第二个管理员不是冗余，是双人规则的物理前提。
	admin2 := newUserWithID("usr_admin2", "13800000001", adminPW, "复核管理员", "admin")
	admin2.KYCStatus, admin2.Adult = "verified", true
	demo := newUserWithID("usr_demo", "13900000001", demoPW, "注册用户", "user")
	demo.KYCStatus, demo.Adult, demo.BirthDate = "verified", true, "1990-06-07"
	host := newUserWithID("usr_provider_demo", "13900000002", demoPW, "入驻服务者", "provider")
	host.KYCStatus, host.Adult, host.BirthDate = "verified", true, "1992-03-12"
	for _, u := range []shared.User{admin, admin2, demo, host} {
		s.users.Put(u)
	}
	// 日志只说「口令来自环境变量还是内置默认」，绝不打印口令本身。
	adminSrc, demoPwSrc := "内置默认", "内置默认"
	if os.Getenv("SEED_ADMIN_PASSWORD") != "" {
		adminSrc = "SEED_ADMIN_PASSWORD"
	}
	if os.Getenv("SEED_DEMO_PASSWORD") != "" {
		demoPwSrc = "SEED_DEMO_PASSWORD"
	}
	log.Printf("[user] seeded accounts: admin/13800000000, admin2/13800000001 (%s), demo/13900000001, provider/13900000002 (%s)",
		adminSrc, demoPwSrc)
}

// seedPasswords 让演示账号的口令可以来自环境变量。
//
// 为什么必须可配置：种子口令写死在代码里，就等于「任何拿到仓库的人都知道
// 公网实例的管理员口令」。演示环境可以公开，但只要这台机器能被公网访问，
// 写死的管理员口令就是一条真实的管理入口泄露路径 —— 口令不该由代码决定。
//
// 为什么过短直接报错而不是回退默认：静默回退会让运维以为「我改过了」，
// 实际仍在用公开口令 —— 那比启动失败危险得多。12 位是下限，
// 与注册口的弱口令策略同源（长度只是最低要求，不替代强度判断）。
func seedPasswords() (admin, demo string, err error) {
	admin, err = seedPassword("SEED_ADMIN_PASSWORD", "Admin@12345")
	if err != nil {
		return "", "", err
	}
	demo, err = seedPassword("SEED_DEMO_PASSWORD", "Demo@12345")
	if err != nil {
		return "", "", err
	}
	return admin, demo, nil
}

func seedPassword(env, def string) (string, error) {
	v := os.Getenv(env)
	if v == "" {
		return def, nil
	}
	if len(v) < 12 {
		return "", fmt.Errorf("%s 至少 12 位（当前 %d 位）", env, len(v))
	}
	return v, nil
}

func newUser(phone, password, nickname, role string) shared.User {
	return newUserWithID(shared.NewID("usr"), phone, password, nickname, role)
}

// newUserWithID 先定 id 再算摘要：v3.11 的信封加密把用户 id 作为 AAD，
// 因此摘要与「这一行属于谁」绑在一起（换行=解不开）。
// 种子账号必须走这个入口——先随机 id 再改 id 的写法，会让摘要用错误的 AAD 加密，
// 结果就是「账号存在但永远登不上」（冒烟第一次跑就撞上了这个）。
func newUserWithID(id, phone, password, nickname, role string) shared.User {
	hash, err := sealHash(id, shared.HashPassword(password))
	if err != nil {
		// 启动阶段没有 request 上下文，只能记日志后按明文存：
		// 生产守卫保证启用了加密时密钥环必须有效，走不到这里。
		log.Printf("[user] seed password sealing failed for %s: %v", id, err)
		hash = shared.HashPassword(password)
	}
	return shared.User{
		ID: id, Phone: phone,
		// v3.3：摘要自描述（$argon2id$...$salt$hash），盐内嵌，salt 列不再需要，
		// 留空即表示「本条记录已迁移到新格式」。
		PasswordHash: hash, Nickname: nickname,
		Role: role, KYCStatus: "unverified", Status: "active", CreatedAt: shared.Now(),
	}
}

func (s *Service) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/auth/register", s.register)
	mux.HandleFunc("POST /api/v1/auth/login", s.login)
	mux.HandleFunc("POST /api/v1/auth/change-password", s.changePassword)
	mux.HandleFunc("POST /api/v1/auth/password-reset/request", s.requestPasswordReset)
	mux.HandleFunc("POST /api/v1/auth/password-reset/confirm", s.confirmPasswordReset)
	// v3.52 登录锁定的自助提前解锁：被锁用户没有登录态，两步必须匿名可达。
	mux.HandleFunc("POST /api/v1/auth/guard/unlock/request", s.requestGuardUnlock)
	mux.HandleFunc("POST /api/v1/auth/guard/unlock/confirm", s.confirmGuardUnlock)
	// v3.60 应急冻结（自我熔断）：被盗时本人可能已没有登录态，冻结一步匿名可达
	// （手机号+口令）；解冻走三因子（request/confirm 两步，同样匿名可达）。
	mux.HandleFunc("POST /api/v1/auth/emergency/freeze", s.emergencyFreeze)
	mux.HandleFunc("POST /api/v1/auth/emergency/unfreeze/request", s.requestEmergencyUnfreeze)
	mux.HandleFunc("POST /api/v1/auth/emergency/unfreeze/confirm", s.confirmEmergencyUnfreeze)
	mux.HandleFunc("GET /internal/users/{id}/status", s.userStatusInternal)
	// v3.10 吊销：让本账号在所有设备上的旧 token 立即失效（不改口令也能自救）。
	mux.HandleFunc("POST /api/v1/auth/logout-all", s.logoutAll)
	// v3.12 两步验证：绑定与停用需要登录态；verify 必须匿名可达
	// （用户此时手里只有 ticket，还没有 token）。
	mux.HandleFunc("POST /api/v1/auth/mfa/setup", s.setupMFA)
	mux.HandleFunc("POST /api/v1/auth/mfa/enable", s.enableMFA)
	mux.HandleFunc("POST /api/v1/auth/mfa/verify", s.verifyMFA)
	// v3.44 step-up：高危操作（导出申领）前的第二因子再验证，换取短时新鲜度票据。
	mux.HandleFunc("POST /api/v1/auth/mfa/step-up", s.stepUpMFA)
	mux.HandleFunc("POST /api/v1/auth/mfa/disable", s.disableMFA)
	mux.HandleFunc("GET /api/v1/auth/mfa", s.mfaStatus)
	// v3.43 MFA 死锁兜底：恢复码用尽 + 设备丢失时凭手机验证码重置恢复码
	//（verify 同理必须匿名可达——用户此刻没有登录态）；管理员兜底走内部端点。
	mux.HandleFunc("POST /api/v1/auth/mfa/recovery-request", s.requestMFARecovery)
	mux.HandleFunc("POST /api/v1/auth/mfa/recovery-confirm", s.confirmMFARecovery)
	mux.HandleFunc("POST /internal/mfa/disable", s.internalDisableMFA)
	// v3.59 WebAuthn / 通行密钥：register/list/delete 需登录态；login 两步匿名可达。
	mux.HandleFunc("POST /api/v1/auth/webauthn/register/begin", s.webauthnRegisterBegin)
	mux.HandleFunc("POST /api/v1/auth/webauthn/register/finish", s.webauthnRegisterFinish)
	mux.HandleFunc("POST /api/v1/auth/webauthn/login/begin", s.webauthnLoginBegin)
	mux.HandleFunc("POST /api/v1/auth/webauthn/login/finish", s.webauthnLoginFinish)
	mux.HandleFunc("GET /api/v1/auth/webauthn/credentials", s.webauthnListCredentials)
	mux.HandleFunc("POST /api/v1/auth/webauthn/credentials/{id}/delete", s.webauthnDeleteCredential)
	mux.HandleFunc("GET /api/v1/auth/login-nets", s.loginNetsMine)
	mux.HandleFunc("GET /api/v1/auth/sessions", s.sessionsList)
	mux.HandleFunc("POST /api/v1/auth/sessions/{sid}/revoke", s.revokeSession)
	mux.HandleFunc("GET /internal/auth/session-status/{sid}", s.sessionStatus)
	mux.HandleFunc("GET /api/v1/users/me", s.me)
	mux.HandleFunc("POST /api/v1/users/kyc", s.kyc)
	mux.HandleFunc("GET /api/v1/users", s.list)
	mux.HandleFunc("GET /api/v1/users/{id}", s.get)
	mux.HandleFunc("POST /api/v1/users/{id}/ban", s.ban)
	mux.HandleFunc("POST /api/v1/users/{id}/unban", s.unban)
	mux.HandleFunc("POST /internal/users/{id}/role", s.grantProviderRole)
	// v3.10 吊销：网关按 uid 取当前 token 版本，判断手里的 token 是否已落后。
	mux.HandleFunc("GET /internal/users/{id}/token-version", s.tokenVersion)
	// v3.20：按角色取管理员 id 列表，供其他服务发运营告警（只回 id）
	mux.HandleFunc("GET /internal/users/admins", s.internalAdmins)
	// v3.30：notify-svc 解析短信/邮件收件人，外网不可达。
	mux.HandleFunc("GET /internal/users/{id}/contact", s.internalContact)
	// v3.11 摘要加密迁移进度（内部诊断，外部不可达）。
	mux.HandleFunc("GET /internal/auth/password-sealing", s.passwordSealingStatus)
	// v3.15 摘要重封批处理：把 plain/stale 主动收敛为当前活跃密钥（admin-svc 转发）。
	mux.HandleFunc("POST /internal/auth/password-reseal", s.passwordReseal)

	// v2.7 个人数据导出：先申领短期一次性凭据，再用凭据换取服务端聚合的副本。
	mux.HandleFunc("POST /api/v1/account/export", s.requestExport)
	mux.HandleFunc("GET /api/v1/account/export/{token}", s.downloadExport)
	// v3.50 注销：申请需登录态；撤销走匿名三因子通道（网关白名单放行）。
	mux.HandleFunc("POST /api/v1/account/close", s.closeAccount)
	mux.HandleFunc("POST /api/v1/auth/account-close/code", s.requestCloseCancelCode)
	mux.HandleFunc("POST /api/v1/auth/account-close/cancel", s.cancelClose)

	// v3.4 登录防护：内部端点由 admin-svc 转发，外部不能直达（/internal/* 不经网关）。
	mux.HandleFunc("GET /internal/login-guard", s.loginGuardStatus)
	mux.HandleFunc("POST /internal/login-guard/unlock", s.loginGuardUnlock)
}

// grantProviderRole 由 provider-svc 在资质审核通过时调用，完成「用户 → 主播」的权限升级。
// 只允许升级为 provider，且必须携带内部令牌；外部无法经网关访问 /internal/*。
func (s *Service) grantProviderRole(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "仅内部服务可调用")
		return
	}
	var in struct {
		Role string `json:"role"`
	}
	_ = shared.Decode(r, &in)
	if in.Role != "provider" {
		shared.Fail(w, r, http.StatusBadRequest, "仅支持升级为 provider")
		return
	}
	u, ok, _ := s.users.Mutate(r.PathValue("id"), func(v *shared.User) error {
		if v.Role == "admin" {
			return shared.ErrBadRequest
		}
		v.Role = "provider"
		return nil
	})
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "用户不存在")
		return
	}
	if u.Role != "provider" {
		shared.Fail(w, r, http.StatusConflict, "管理员账号不可降级")
		return
	}
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": "provider-svc", "action": "user.role.grant_provider", "target": u.ID, "payload": "资质审核通过",
	}, nil)
	shared.OK(w, r, map[string]any{"user_id": u.ID, "role": u.Role})
}

func (s *Service) register(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Phone    string `json:"phone"`
		Password string `json:"password"`
		Nickname string `json:"nickname"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	in.Phone = strings.TrimSpace(in.Phone)
	if len(in.Phone) < 11 || len(in.Password) < 8 {
		shared.Fail(w, r, http.StatusBadRequest, "手机号或密码格式不符合要求（密码至少 8 位）")
		return
	}
	// v3.6：注册是设置口令的唯一入口，弱口令在这里挡（登录不校验，存量用户不受影响）。
	if shared.PasswordWeakCheckEnabled() {
		if reason := shared.CheckPasswordStrength(in.Password, in.Phone); reason != "" {
			shared.Fail(w, r, http.StatusBadRequest, "口令强度不足："+reason)
			return
		}
	}
	if in.Nickname == "" {
		in.Nickname = "用户" + in.Phone[len(in.Phone)-4:]
	}
	for _, u := range s.users.List() {
		if u.Phone == in.Phone {
			shared.Fail(w, r, http.StatusConflict, "该手机号已注册")
			return
		}
	}
	u := newUser(in.Phone, in.Password, in.Nickname, "user")
	// v3.11：启用了信封加密却拿到明文摘要，说明加密这一步失败了。
	// 宁可让注册失败，也不能悄悄把明文摘要落库（那是无人察觉的降级）。
	if shared.SecretBoxEnabled() && !shared.SecretSealed(u.PasswordHash) {
		shared.Fail(w, r, http.StatusInternalServerError, "注册失败，请稍后重试")
		return
	}
	s.users.Put(u)
	if err := shared.Post(r.Context(), "notify", "/internal/notifications", map[string]any{
		"user_id": u.ID, "title": "欢迎使用", "body": "请先完成实名认证，认证通过后方可发起连线。",
	}, nil); err != nil {
		log.Printf("[user] welcome notification failed: %v", err)
	}
	shared.Created(w, r, map[string]any{"user": u.Public(), "token": s.issueToken(u, r)})
}

func (s *Service) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Phone    string `json:"phone"`
		Password string `json:"password"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	phone := strings.TrimSpace(in.Phone)
	ipMask := clientIPMask(r)
	// 锁定期内即便密码正确也拒绝：否则「锁定」可被一次正确口令绕过，
	// 而撞库字典里本来就可能包含正确口令。这里仍跑一次等时占位，
	// 让「已锁定」的响应不比正常校验更快（否则又是一个枚举信号）。
	if s.rejectIfLocked(w, r, phone, in.Password) {
		return
	}

	var target shared.User
	found := false
	for _, u := range s.users.List() {
		if u.Phone == phone {
			target, found = u, true
			break
		}
	}
	if !found {
		// 账号不存在时也必须付一次哈希成本：否则「没注册」这条路径比「密码错」
		// 快两个数量级，等于把平台上有哪些手机号白送出去（VerifyPassword 的等时占位）。
		shared.VerifyPassword(in.Password, "", "")
		s.failLogin(w, r, phone, ipMask)
		return
	}
	ok, unsealErr := verifyStored(target.ID, target.Salt, target.PasswordHash, in.Password)
	if unsealErr != nil {
		// 解不开按失败处理（不能放行），但要与「密码错」区分开留痕：
		// 常见原因是密钥轮换时删了旧密钥，或这一行被搬动过。
		logUnsealFailure(target.ID, unsealErr)
	}
	if !ok {
		s.failLogin(w, r, phone, ipMask)
		return
	}
	// 封禁状态放在密码校验之后才返回：否则不知道密码的人也能探出哪些号被封了。
	if target.Status == "banned" {
		s.loginCleared(phone)
		shared.Fail(w, r, http.StatusForbidden, "账号已被封禁，请联系平台申诉")
		return
	}
	// v3.60 应急冻结：口令正确也拒绝登录（冻结的全部意义），带标记引导解冻面板。
	if target.Status == "frozen" {
		s.loginCleared(phone)
		shared.WriteJSON(w, http.StatusForbidden, shared.Envelope{
			Code:    http.StatusForbidden,
			Message: "账号处于应急冻结状态：全部登录已失效。确为本人操作可在登录页凭手机号、口令与短信验证码解冻",
			Data:    map[string]any{"frozen": true},
		})
		return
	}
	// v3.50 注销冷静期：口令正确但账号在注销流程中。冷静期未过给出可撤销的
	// 标记（不透露更多状态）；冷静期已过则当场执行匿名化清理，并如实告知。
	if target.Status == "closing" {
		s.loginCleared(phone)
		if s.purgeIfExpired(r.Context(), target) {
			shared.Fail(w, r, http.StatusUnauthorized, "该账号已完成注销并匿名化处理")
			return
		}
		ends := ""
		if at, err := time.Parse(time.RFC3339, target.ClosingAt); err == nil {
			ends = at.Add(time.Duration(CloseCooldownHours()) * time.Hour).Format(time.RFC3339)
		}
		shared.WriteJSON(w, http.StatusForbidden, shared.Envelope{
			Code:      http.StatusForbidden,
			Message:   "该账号处于注销冷静期，可凭手机号、口令与短信验证码撤销注销（POST /api/v1/auth/account-close/cancel）",
			Data:      map[string]any{"account_closing": true, "cooldown_ends_at": ends},
			RequestID: shared.RequestID(r),
		})
		return
	}
	if target.Status == "closed" {
		s.loginCleared(phone)
		shared.Fail(w, r, http.StatusUnauthorized, "该账号已完成注销并匿名化处理")
		return
	}
	s.loginCleared(phone)
	s.upgradePasswordHash(r, target, in.Password)
	// v3.13：登录成功后登记本次网段。放在口令校验通过、封禁检查之后：
	// 失败尝试不属于「本人的登录历史」（那部分由 v3.4/v3.9 覆盖），
	// 而被封禁的账号也不该留下一条新的网段记录。
	s.recordLoginNet(r.Context(), target.ID, ipMask)
	// v3.12：已绑定两步验证的账号，口令正确只换来一枚 5 分钟的一次性 ticket，
	// 必须再用验证器动态码换正式 token。**不在这里发 token**——发出去就等于
	// 第二因子可以跳过（口令泄露即登录，两步验证白配）。
	if target.MFAEnabled {
		shared.OK(w, r, map[string]any{
			"mfa_required": true,
			"ticket":       shared.SignMFATicket(target.ID, shared.MFATicketTTL),
			"expires_in":   mfaTicketExpiresIn(),
			"hint":         "请输入验证器 App 中的 6 位动态码",
		})
		return
	}
	shared.OK(w, r, map[string]any{
		"user": target.Public(), "token": s.issueToken(target, r),
		// 被强制两步验证的角色（生产守卫保证含 admin）在绑定前只能访问
		// 账户与 MFA 端点——前端据此直接跳到绑定流程，而不是让他一个个 403 地试。
		"mfa_setup_required": shared.MFARoleRequires2FA(target.Role),
	})
}

// failLogin 记账并给出响应：达到阈值的那一次直接回 429（真实用户需要知道号被锁了，
// 只回 401 会让他反复重试到彻底莫名其妙），未达阈值回 401 不泄露剩余次数。
func (s *Service) failLogin(w http.ResponseWriter, r *http.Request, phone, ipMask string) {
	s.failLoginMsg(w, r, phone, ipMask, "手机号或密码错误")
}

// failLoginMsg 同 failLogin，但使用调用方自己的未通过文案（口令类自救通道
// 统一说「手机号或口令不正确」）；计账、锁定与告警完全共用。
func (s *Service) failLoginMsg(w http.ResponseWriter, r *http.Request, phone, ipMask, msg string) {
	pol := loginGuardPolicy()
	wait, justLocked := s.loginFail(phone, ipMask)
	if justLocked {
		s.auditLoginLock(r, phone, ipMask, pol.limit)
		// v3.9：单个账号锁定只是点，网段维度才是撞库的面——达阈值即告警运营。
		s.maybeAlertSubnet(r.Context(), ipMask, phone)
	}
	if wait > 0 {
		lockResponse(w, r, wait)
		return
	}
	shared.Fail(w, r, http.StatusUnauthorized, msg)
}

// loginGuardStatus 供管理端查看当前锁定情况（admin-svc 转发，外部不可直达）。
func (s *Service) loginGuardStatus(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "仅内部服务可调用")
		return
	}
	shared.OK(w, r, s.loginGuardSnapshot())
}

// loginGuardUnlock 由管理员解除某个手机号的锁定；body 支持 {"phone": "..."} 或 {"id": "lg_..."}。
func (s *Service) loginGuardUnlock(w http.ResponseWriter, r *http.Request) {
	if !shared.IsInternal(r) {
		shared.Fail(w, r, http.StatusForbidden, "仅内部服务可调用")
		return
	}
	var in struct {
		Phone string `json:"phone"`
		ID    string `json:"id"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	id := strings.TrimSpace(in.ID)
	phone := strings.TrimSpace(in.Phone)
	if id == "" && phone == "" {
		shared.Fail(w, r, http.StatusBadRequest, "请提供 phone 或 id")
		return
	}
	if id == "" {
		id = guardID(phone)
	}
	removed := s.guard.attempts.Delete(id)
	shared.OK(w, r, map[string]any{"unlocked": removed, "id": id})
}

// upgradePasswordHash 在登录成功时把存量旧摘要惰性升级到「当前算法 + 当前信封密钥」。
//
// 只有密码刚校验通过时才有明文可用，所以迁移只能挂在这里——不需要批量刷库，
// 也不需要用户重新设置密码；未登录过的账号继续用旧格式可校验，不会把人锁在门外。
// 两条升级路径合并处理：摘要参数/算法落后（v3.3），或密文用的不是当前活跃密钥
// （v3.11 轮换后逐账号重封）。回写失败不影响本次登录（下次登录会再试），但留日志。
func (s *Service) upgradePasswordHash(r *http.Request, u shared.User, password string) {
	plain, err := shared.OpenPasswordHash(u.ID, u.PasswordHash)
	if err != nil {
		// 解不开就没法重算，也不该在这里报错（本次登录已按失败处理）。
		log.Printf("[user] skip digest upgrade for %s: %v", u.ID, err)
		return
	}
	needRehash := shared.PasswordNeedsRehash(plain)
	needSeal := shared.SecretBoxEnabled() &&
		(!shared.SecretSealed(u.PasswordHash) || shared.SecretKeyIDOf(u.PasswordHash) != shared.SecretBoxKeyID())
	if !needRehash && !needSeal {
		return
	}
	from := shared.PasswordSchemeOf(plain)
	next := plain
	if needRehash {
		next = shared.HashPassword(password)
	}
	stored, err := sealHash(u.ID, next)
	if err != nil {
		log.Printf("[user] password sealing failed for %s: %v", u.ID, err)
		return
	}
	_, ok, err := s.users.Mutate(u.ID, func(v *shared.User) error {
		v.PasswordHash, v.Salt = stored, ""
		return nil
	})
	if err != nil || !ok {
		log.Printf("[user] password rehash failed for %s: ok=%v err=%v", u.ID, ok, err)
		return
	}
	to := shared.PasswordSchemeOf(next)
	payload := from + " -> " + to
	if shared.SecretBoxEnabled() {
		payload += " (sealed)"
	}
	log.Printf("[user] password digest upgraded %s for %s", payload, u.ID)
	// 摘要算法/加密状态变更属于安全事件：进审计链，便于事后回答「哪些账号在什么时候换过」。
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": u.ID, "action": "auth.password.rehash", "target": u.ID, "payload": payload,
	}, nil)
}

func (s *Service) me(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	u, ok := s.users.Get(uid)
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "用户不存在")
		return
	}
	shared.OK(w, r, u.Public())
}

func ageAt(birth time.Time, now time.Time) int {
	age := now.Year() - birth.Year()
	if now.Month() < birth.Month() || (now.Month() == birth.Month() && now.Day() < birth.Day()) {
		age--
	}
	return age
}

func (s *Service) kyc(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	var in struct {
		RealName  string `json:"real_name"`
		IDNumber  string `json:"id_number"`
		BirthDate string `json:"birth_date"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	birth, err := time.Parse("2006-01-02", in.BirthDate)
	if err != nil {
		shared.Fail(w, r, http.StatusBadRequest, "出生日期格式应为 YYYY-MM-DD")
		return
	}
	if in.RealName == "" {
		shared.Fail(w, r, http.StatusBadRequest, "请填写真实姓名")
		return
	}
	// v3.30 生产化清理：身份证号做 GB 11643-1999 格式与校验码真校验，
	// 取代演示期「任意 6 位以上字符」的临时口径；18 位号码的出生日期段
	// 还要与用户填写的出生日期一致，防止两处各说各话。
	if err := shared.ValidateIDCard(in.IDNumber); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if idBirth := shared.IDCardBirthDate(in.IDNumber); idBirth != "" && idBirth != in.BirthDate {
		shared.Fail(w, r, http.StatusBadRequest, "身份证号中的出生日期与填写的出生日期不一致")
		return
	}
	adult := ageAt(birth, time.Now()) >= 18
	status := "verified"
	reason := "实名信息校验通过"
	if !adult {
		status = "rejected"
		reason = "未成年人不准入平台连线服务"
	}
	u, ok, err := s.users.Mutate(uid, func(v *shared.User) error {
		v.KYCStatus, v.Adult, v.BirthDate = status, adult, in.BirthDate
		if !adult {
			v.Status = "banned"
		}
		return nil
	})
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "用户不存在")
		return
	}
	if err != nil {
		shared.Fail(w, r, http.StatusInternalServerError, "实名状态写入失败："+err.Error())
		return
	}
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": uid, "action": "kyc.submit", "target": uid, "payload": reason,
	}, nil)
	if !adult {
		shared.Fail(w, r, http.StatusForbidden, reason)
		return
	}
	shared.OK(w, r, map[string]any{"kyc_status": u.KYCStatus, "adult": u.Adult, "message": reason})
}

func requireAdmin(r *http.Request) error {
	_, role, _ := shared.Identity(r)
	if role != "admin" && !shared.IsInternal(r) {
		return errors.New("forbidden")
	}
	return nil
}

func (s *Service) list(w http.ResponseWriter, r *http.Request) {
	if err := requireAdmin(r); err != nil {
		shared.Fail(w, r, http.StatusForbidden, "需要管理员权限")
		return
	}
	items := []map[string]any{}
	for _, u := range s.users.List() {
		items = append(items, u.Public())
	}
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}

func (s *Service) get(w http.ResponseWriter, r *http.Request) {
	u, ok := s.users.Get(r.PathValue("id"))
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "用户不存在")
		return
	}
	if !shared.IsInternal(r) {
		shared.OK(w, r, u.Public())
		return
	}
	shared.OK(w, r, map[string]any{
		"id": u.ID, "role": u.Role, "status": u.Status, "adult": u.Adult, "kyc_status": u.KYCStatus,
	})
}

func (s *Service) setBan(w http.ResponseWriter, r *http.Request, banned bool) {
	if err := requireAdmin(r); err != nil {
		shared.Fail(w, r, http.StatusForbidden, "需要管理员权限")
		return
	}
	var in struct {
		Reason string `json:"reason"`
	}
	_ = shared.Decode(r, &in)
	status := "active"
	action := "user.unban"
	if banned {
		status, action = "banned", "user.ban"
	}
	u, ok, _ := s.users.Mutate(r.PathValue("id"), func(v *shared.User) error {
		v.Status = status
		// v3.10：封禁也要吊销——此前封禁只挡下一次登录，已登录的 token 还能用满 24h，
		// 等于「处置了一个还在线的账号」。解封后需要重新登录，这是可接受的代价。
		if banned {
			v.TokenVer++
		}
		return nil
	})
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "用户不存在")
		return
	}
	if banned {
		pushTokenVersion(r.Context(), u.ID, u.TokenVer)
		// v3.14：封禁同时把全部会话标记为已退出（管理员处置的是「还在在线的账号」）。
		s.revokeAllSessions(r.Context(), u.ID, "banned")
	}
	actor, _, _ := shared.Identity(r)
	if actor == "" {
		actor = "system"
	}
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": actor, "action": action, "target": u.ID, "payload": in.Reason,
	}, nil)
	shared.OK(w, r, u.Public())
}

func (s *Service) ban(w http.ResponseWriter, r *http.Request)   { s.setBan(w, r, true) }
func (s *Service) unban(w http.ResponseWriter, r *http.Request) { s.setBan(w, r, false) }
