package user

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.59 WebAuthn / Passkey（通行密钥）：防实时钓鱼的根治方向。
//
// TOTP 动态码有一个结构性弱点：用户会把动态码原样转给钓鱼站——钓鱼站
// 拿它立刻反签给真站，30 秒窗口内完成一次完整的实时钓鱼。WebAuthn 把
// 凭证换成**绑定来源的公钥对**：私钥从不离开 authenticator，签名覆盖
// rpIdHash 与 origin，钓鱼站拿到签名也没用（域名不对）——这就是「根治」
// 的含义：不是让用户更难上当，而是让上当也偷不走凭证。
//
// 协议实现（合规取舍）：
//   - **attestation 只收 fmt=="none"**：平台 authenticator（浏览器内置
//     密钥管理）不附带厂商证书；带证书的格式（packed/fido-u2f 等）涉及
//     证书链校验与信任根管理，这里 fail-closed 直接拒绝——宁可少支持
//     一类 authenticator，不接受「没验证过的 attestation 就入库」；
//   - **UV（用户验证）鼓励但不强制**：flags 只要求 UP（用户在场）；
//     UV 由 authenticator 能力决定（有些平台密钥无生物识别）——但
//     origin/rpIdHash 校验是不可让步的底线；
//   - **signCount 单调性**：计数器 >0 的凭证必须严格递增（检测克隆的
//     authenticator——两台设备持有同一私钥时计数器必然回退或重复）；
//     恒 0 的凭证（多数平台密钥不实现计数器）跳过该检查并如实标注；
//   - **passkey 登录等同口令登录**：后续敏感操作仍走 v3.44 step-up
//     闸门——passkey 证明「此刻在场且持有私钥」，不豁免新鲜度要求。
//
// 与 MFA 的关系：passkey 是**替代口令**，不是第二因子——它不能与 TOTP
// 叠加成「双因子」（同一台设备的两次解锁不构成独立因子），所以启用
// passkey 的账号在口令登录路径上仍按既有 MFA 规则走。
// ---------------------------------------------------------------------------

// WebAuthnCred 是一条通行密钥凭证。
type WebAuthnCred = shared.WebAuthnCred

// waChallenge 是一次性协议质询：绑定用途、用户（登录时）与 5 分钟 TTL。
type waChallenge struct {
	Challenge []byte
	Kind      string // "register" / "login"
	UserID    string // login 时绑定（register 时为登录态用户）
	Expires   time.Time
}

func webauthnRPID() string { return strings.TrimSpace(shared.Env("WEBAUTHN_RP_ID", "localhost")) }
func webauthnOrigin() string {
	return strings.TrimSpace(shared.Env("WEBAUTHN_ORIGIN", "http://localhost:5173"))
}

// randomBytes 生成密码学安全的随机字节（challenge 等）。
func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// b64url 是 WebAuthn 规范的 base64url（无填充）口径。
func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func b64urlDecode(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if v, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return v, nil
	}
	// 兼容浏览器 API 偶发的带填充输出。
	return base64.URLEncoding.DecodeString(s)
}

// putChallenge / takeChallenge：challenge 一次性——取出即作废（重放无效）。
//
// v3.68 过期清扫 + 硬上限背压。此前质询表只删「被取出的」条目：登录质询
// 匿名可达，任何人每次调 begin 都会留下一条，没走完 finish 的（放弃登录、
// 打开绑定页后关闭、脚本刷接口）永久滞留——进程内存随调用次数单调增长，
// 没有上限。登录质询 5 分钟后本就作废，留着只是垃圾。
//
//   - **惰性清扫**：挂在 putChallenge 上（与 v3.50 purge、v3.53 保留期同一
//     设计立场——不引入后台任务与新的失效模式），按间隔节流，平时不付
//     扫描成本；
//   - **硬上限**：清扫后表仍满（间隔内的活跃质询超过上限 = 洪水）则拒绝
//     新质询并回 503——对所有调用者一致，不区分账号，不构成探测面。
//
// 配置：WEBAUTHN_CHALLENGE_CAP（默认 4096）、WEBAUTHN_CHALLENGE_SWEEP_SECONDS
// （默认 60，下限 1——0 等于每次请求全表扫描，误配也会被夹住）。
func (s *Service) putChallenge(kind, uid string, ch []byte) string {
	id := shared.NewID("wach")
	now := time.Now()
	cap, interval := waChallengeCap(), waSweepInterval()
	s.waMu.Lock()
	if now.Sub(s.waSweptAt) >= interval || len(s.waChallenges) >= cap {
		for k, c := range s.waChallenges {
			if now.After(c.Expires) {
				delete(s.waChallenges, k)
			}
		}
		s.waSweptAt = now
	}
	if len(s.waChallenges) >= cap {
		s.waMu.Unlock()
		return "" // 背压：调用方回 503
	}
	s.waChallenges[id] = waChallenge{Challenge: ch, Kind: kind, UserID: uid,
		Expires: now.Add(5 * time.Minute)}
	s.waMu.Unlock()
	return id
}

// waChallengeCap 是质询表硬上限（默认 4096；误配回退默认）。
func waChallengeCap() int {
	n, err := strconv.Atoi(strings.TrimSpace(os.Getenv("WEBAUTHN_CHALLENGE_CAP")))
	if err != nil || n <= 0 {
		return 4096
	}
	return n
}

// waSweepInterval 是惰性清扫的最小间隔（默认 60 秒，下限 1 秒）。
func waSweepInterval() time.Duration {
	n, err := strconv.Atoi(strings.TrimSpace(os.Getenv("WEBAUTHN_CHALLENGE_SWEEP_SECONDS")))
	if err != nil || n < 1 {
		return time.Minute
	}
	return time.Duration(n) * time.Second
}

// failChallengeBackpressure 是质询表满时的统一响应（注册与登录两条路径同口径）。
func failChallengeBackpressure(w http.ResponseWriter, r *http.Request) {
	shared.Fail(w, r, http.StatusServiceUnavailable, "登录请求过于集中，请稍后重试")
}

func (s *Service) takeChallenge(id string) (waChallenge, bool) {
	s.waMu.Lock()
	defer s.waMu.Unlock()
	ch, ok := s.waChallenges[id]
	if !ok {
		return ch, false
	}
	delete(s.waChallenges, id)
	if time.Now().After(ch.Expires) {
		return ch, false
	}
	return ch, true
}

// webauthnRegisterBegin 登录态下发注册质询。
func (s *Service) webauthnRegisterBegin(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	// v3.64 新设备冷却：绑定通行密钥是「把访问固化到一台设备」的动作，
	// 盗号者拿到口令后最常见的第二步就是绑自己的 passkey——对所有用户
	// 统一冷却。
	if !s.requireTrustedDevice(w, r, uid, "绑定新的通行密钥") {
		return
	}
	u, ok := s.users.Get(uid)
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "用户不存在")
		return
	}
	// v3.65 MFA step-up：已启用两步验证的用户绑定 passkey 必须刚验过第二因子。
	// passkey 登录是免第二因子的直达路径——若口令被泄的攻击者可凭口令绑自己的
	// passkey，等于给账号固化一个绕过 TOTP 的登录方式，MFA 形同虚设。
	// （绑定本身没有等价于动态码的第二因子，v3.64 的注释在此修正。）
	if u.MFAEnabled && !requireStepUp(r, uid) {
		shared.WriteJSON(w, http.StatusForbidden, shared.Envelope{
			Code:      http.StatusForbidden,
			Message:   "该账号已启用两步验证：绑定通行密钥前请先调用 POST /api/v1/auth/mfa/step-up 验证动态码，并在请求头 X-MFA-StepUp 携带返回的票据",
			Data:      map[string]any{"mfa_stepup_required": true},
			RequestID: shared.RequestID(r),
		})
		return
	}
	ch := randomBytes(32)
	id := s.putChallenge("register", uid, ch)
	if id == "" {
		failChallengeBackpressure(w, r)
		return
	}
	shared.OK(w, r, map[string]any{
		"challenge_id": id,
		"challenge":    b64url(ch),
		"user_handle":  b64url([]byte(u.ID)),
		"rp_id":        webauthnRPID(),
		"origin":       webauthnOrigin(),
		"timeout_ms":   300000,
	})
}

// webauthnRegisterFinish 校验 attestation 并入库凭证。
func (s *Service) webauthnRegisterFinish(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	var in struct {
		ChallengeID       string `json:"challenge_id"`
		CredentialID      string `json:"credential_id"`
		ClientDataJSON    string `json:"client_data_json"`
		AttestationObject string `json:"attestation_object"`
		Name              string `json:"name"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	ch, ok := s.takeChallenge(strings.TrimSpace(in.ChallengeID))
	if !ok || ch.Kind != "register" || ch.UserID != uid {
		shared.Fail(w, r, http.StatusUnauthorized, "质询无效或已过期，请重新发起")
		return
	}
	clientData, err := b64urlDecode(in.ClientDataJSON)
	if err != nil {
		shared.Fail(w, r, http.StatusBadRequest, "clientDataJSON 不是合法的 base64")
		return
	}
	if err := verifyClientData(clientData, "webauthn.create", ch.Challenge); err != nil {
		shared.Fail(w, r, http.StatusUnauthorized, err.Error())
		return
	}
	raw, err := b64urlDecode(in.AttestationObject)
	if err != nil {
		shared.Fail(w, r, http.StatusBadRequest, "attestationObject 不是合法的 base64")
		return
	}
	cred, err := parseAttestation(raw, webauthnRPID())
	if err != nil {
		shared.Fail(w, r, http.StatusUnauthorized, err.Error())
		return
	}
	// 同一凭证重复注册到他人账号：拒绝（换号重新绑定的场景先解绑旧账号）。
	dupOwner := ""
	for _, v := range s.waCreds.Find(func(v shared.WebAuthnCred) bool {
		return v.CredentialID == b64url(cred.ID)
	}) {
		dupOwner = v.UserID
	}
	if dupOwner != "" && dupOwner != uid {
		shared.Fail(w, r, http.StatusConflict, "该通行密钥已绑定在其它账号上")
		return
	}

	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = "通行密钥"
	}
	rec := shared.WebAuthnCred{
		ID: shared.NewID("wa"), UserID: uid, CredentialID: b64url(cred.ID),
		PubX: b64url(cred.PubX), PubY: b64url(cred.PubY), SignCount: cred.SignCount,
		Name: name, CreatedAt: shared.Now(),
	}
	s.waCreds.Put(rec)
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": uid, "action": "auth.webauthn.register", "target": rec.ID,
		"payload": "passkey bound (name=" + name + ")",
	}, nil)
	shared.Created(w, r, map[string]any{"credential": rec})
}

// webauthnLoginBegin 匿名下发登录质询（防探测：账号不存在或有凭证与否
// 都返回质询——差别只在 allow_credentials 是否为空）。
func (s *Service) webauthnLoginBegin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Phone string `json:"phone"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	phone := strings.TrimSpace(in.Phone)
	var allow []string
	if u := s.findByPhone(phone); u != nil && u.Status == "active" {
		for _, c := range s.waCreds.Find(func(v shared.WebAuthnCred) bool { return v.UserID == u.ID }) {
			allow = append(allow, c.CredentialID)
		}
	}
	ch := randomBytes(32)
	uid := ""
	if u := s.findByPhone(phone); u != nil {
		uid = u.ID
	}
	id := s.putChallenge("login", uid, ch)
	if id == "" {
		failChallengeBackpressure(w, r)
		return
	}
	shared.OK(w, r, map[string]any{
		"challenge_id": id, "challenge": b64url(ch),
		"rp_id": webauthnRPID(), "origin": webauthnOrigin(),
		"allow_credentials": allow, "timeout_ms": 300000,
	})
}

// webauthnLoginFinish 校验断言并签发 token（等同口令登录）。
func (s *Service) webauthnLoginFinish(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Phone             string `json:"phone"`
		ChallengeID       string `json:"challenge_id"`
		CredentialID      string `json:"credential_id"`
		ClientDataJSON    string `json:"client_data_json"`
		AuthenticatorData string `json:"authenticator_data"`
		Signature         string `json:"signature"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	ch, ok := s.takeChallenge(strings.TrimSpace(in.ChallengeID))
	if !ok || ch.Kind != "login" {
		shared.Fail(w, r, http.StatusUnauthorized, "质询无效或已过期，请重新发起")
		return
	}
	phone := strings.TrimSpace(in.Phone)
	target := s.findByPhone(phone)
	if target == nil || ch.UserID != target.ID {
		// 质询绑定的用户与登录者不一致：按防探测口径统一 401。
		shared.Fail(w, r, http.StatusUnauthorized, "通行密钥验证失败")
		return
	}
	credID := strings.TrimSpace(in.CredentialID)
	var cred shared.WebAuthnCred
	credFound := false
	for _, v := range s.waCreds.Find(func(v shared.WebAuthnCred) bool {
		return v.UserID == target.ID && v.CredentialID == credID
	}) {
		cred = v
		credFound = true
	}
	if !credFound {
		shared.Fail(w, r, http.StatusUnauthorized, "通行密钥验证失败")
		return
	}

	clientData, err := b64urlDecode(in.ClientDataJSON)
	if err != nil {
		shared.Fail(w, r, http.StatusUnauthorized, "clientDataJSON 不是合法的 base64")
		return
	}
	if err := verifyClientData(clientData, "webauthn.get", ch.Challenge); err != nil {
		shared.Fail(w, r, http.StatusUnauthorized, err.Error())
		return
	}
	authData, err := b64urlDecode(in.AuthenticatorData)
	if err != nil {
		shared.Fail(w, r, http.StatusUnauthorized, "authenticatorData 不是合法的 base64")
		return
	}
	sig, err := b64urlDecode(in.Signature)
	if err != nil {
		shared.Fail(w, r, http.StatusUnauthorized, "signature 不是合法的 base64")
		return
	}
	if err := verifyAssertion(authData, sig, clientData, cred, webauthnRPID()); err != nil {
		shared.Fail(w, r, http.StatusUnauthorized, err.Error())
		return
	}

	// 账号状态与守卫：passkey 绕过口令爆破，但不绕过封禁、应急冻结与注销。
	if target.Status == "banned" {
		shared.Fail(w, r, http.StatusForbidden, "账号已被封禁，如有疑问请联系客服申诉")
		return
	}
	// v3.66 注销生命周期同口径：冷静期拦截此前只在口令登录路径（service.go），
	// passkey finish 是免口令直达路径——closing 账号凭 passkey 可绕过冷静期
	// 正常登录拿到 token，注销期间「token 全吊销、登录被拒」的闸门被打穿。
	// 与口令登录完全同构：冷静期内 403 + account_closing 标记（可撤销的告知），
	// 冷静期已过当场执行惰性 purge（匿名化 + 清场 passkey）后如实告知。
	if target.Status == "closing" {
		if s.purgeIfExpired(r.Context(), *target) {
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
	if target.Status == "frozen" {
		shared.WriteJSON(w, http.StatusForbidden, shared.Envelope{
			Code:    http.StatusForbidden,
			Message: "账号处于应急冻结状态：全部登录已失效。确为本人操作可在登录页凭手机号、口令与短信验证码解冻",
			Data:    map[string]any{"frozen": true},
		})
		return
	}
	if target.Status == "closed" {
		shared.Fail(w, r, http.StatusUnauthorized, "账号已完成注销并匿名化，无法登录")
		return
	}

	// 计数器单调性在 Mutate 闭包内检查并更新：原子完成，无并发竞态窗口。
	count := authDataCount(authData)
	_, mutOK, muErr := s.waCreds.Mutate(cred.ID, func(v *shared.WebAuthnCred) error {
		if count == 0 && v.SignCount == 0 {
			return nil // 恒 0 凭证（多数平台密钥），跳过单调性检查
		}
		if count <= v.SignCount && v.SignCount > 0 {
			return fmt.Errorf("签名计数器异常（可能存在凭证克隆）")
		}
		v.SignCount = count
		return nil
	})
	if muErr != nil || !mutOK {
		shared.Fail(w, r, http.StatusUnauthorized,
			"通行密钥验证失败：签名计数器异常（可能存在凭证克隆）")
		return
	}
	s.loginCleared(phone)
	s.recordLoginNet(r.Context(), target.ID, clientIPMask(r))
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": target.ID, "action": "auth.webauthn.login", "target": target.ID,
		"payload": "passkey sign-in",
	}, nil)
	shared.OK(w, r, map[string]any{
		"user": target.Public(), "token": s.issueToken(*target, r),
		"mfa": map[string]any{"enabled": target.MFAEnabled},
	})
}

// webauthnListCredentials 本人凭证列表。
func (s *Service) webauthnListCredentials(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	items := s.waCreds.Find(func(v shared.WebAuthnCred) bool { return v.UserID == uid })
	shared.OK(w, r, map[string]any{"items": items, "total": len(items)})
}

// webauthnDeleteCredential 删除通行密钥（登录态即可——与设备吊销同级；
// 写审计并通知本人：有人删了我的通行密钥，值得被看见）。
func (s *Service) webauthnDeleteCredential(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	id := r.PathValue("id")
	rec, ok := s.waCreds.Get(id)
	if !ok || rec.UserID != uid {
		shared.Fail(w, r, http.StatusNotFound, "凭证不存在")
		return
	}
	s.waCreds.Delete(id)
	_ = shared.Post(r.Context(), "risk", "/internal/audit", map[string]any{
		"actor": uid, "action": "auth.webauthn.delete", "target": id,
		"payload": "passkey removed",
	}, nil)
	if err := shared.Post(r.Context(), "notify", "/internal/notifications", map[string]any{
		"user_id": uid, "title": "通行密钥已移除",
		"body": "你账号上的一把通行密钥已被移除；若这不是你的操作，请立即修改密码并退出所有其它设备。",
	}, nil); err != nil {
		log.Printf("[user] webauthn delete notification failed: %v", err)
	}
	shared.OK(w, r, map[string]any{"deleted": true})
}

// ---- 协议校验 ----

type waCredPub struct {
	ID         []byte
	PubX, PubY []byte
	SignCount  uint32
}

// verifyClientData 校验 clientDataJSON 三要素：type / challenge / origin。
func verifyClientData(raw []byte, wantType string, challenge []byte) error {
	var cd struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
		Origin    string `json:"origin"`
	}
	if err := json.Unmarshal(raw, &cd); err != nil {
		return fmt.Errorf("clientDataJSON 解析失败")
	}
	if cd.Type != wantType {
		return fmt.Errorf("clientDataJSON type 不匹配")
	}
	got, err := b64urlDecode(cd.Challenge)
	if err != nil || subtle.ConstantTimeCompare(got, challenge) != 1 {
		return fmt.Errorf("质询不匹配")
	}
	if cd.Origin != webauthnOrigin() {
		return fmt.Errorf("origin 不匹配：请从 %s 发起", webauthnOrigin())
	}
	return nil
}

// parseAttestation 解析 attestationObject（仅 fmt=="none"），提取凭证公钥。
func parseAttestation(raw []byte, rpID string) (waCredPub, error) {
	var out waCredPub
	top, _, err := cborDecodeMap(raw)
	if err != nil {
		return out, fmt.Errorf("attestationObject 解析失败")
	}
	if fmtStr, _ := top["fmt"].(string); fmtStr != "none" {
		return out, fmt.Errorf("不支持的 attestation 格式 %q（仅支持 none）", fmtStr)
	}
	authData, _ := top["authData"].([]byte)
	if authData == nil {
		return out, fmt.Errorf("attestationObject 缺少 authData")
	}
	pub, count, err := parseAuthDataAttested(authData, rpID)
	if err != nil {
		return out, err
	}
	out.PubX, out.PubY, out.SignCount, out.ID = pub.PubX, pub.PubY, count, pub.ID
	return out, nil
}

// parseAuthDataAttested 解析带 attestedCredentialData 的 authData（注册路径）。
func parseAuthDataAttested(ad []byte, rpID string) (waCredPub, uint32, error) {
	var out waCredPub
	if len(ad) < 37 {
		return out, 0, fmt.Errorf("authData 过短")
	}
	rpHash := sha256.Sum256([]byte(rpID))
	if subtle.ConstantTimeCompare(ad[:32], rpHash[:]) != 1 {
		return out, 0, fmt.Errorf("rpIdHash 不匹配")
	}
	flags := ad[32]
	if flags&0x01 == 0 {
		return out, 0, fmt.Errorf("用户未在场（UP 未置位）")
	}
	if flags&0x40 == 0 {
		return out, 0, fmt.Errorf("缺少 attestedCredentialData（AT 未置位）")
	}
	count := binary.BigEndian.Uint32(ad[33:37])
	off := 37
	// AAGUID 16 字节 → credentialIdLength 2 字节 → credentialId → COSE key。
	if len(ad) < off+18 {
		return out, 0, fmt.Errorf("attestedCredentialData 截断")
	}
	off += 16
	idLen := int(binary.BigEndian.Uint16(ad[off : off+2]))
	off += 2
	if idLen < 16 || idLen > 1023 || len(ad) < off+idLen {
		return out, 0, fmt.Errorf("credentialId 长度非法")
	}
	out.ID = ad[off : off+idLen]
	off += idLen
	x, y, err := parseCOSEP256(ad[off:])
	if err != nil {
		return out, 0, err
	}
	out.PubX, out.PubY = x, y
	return out, count, nil
}

// parseCOSEP256 从 COSE key map 提取 P-256 公钥坐标。
func parseCOSEP256(b []byte) ([]byte, []byte, error) {
	_, ik, err := cborDecodeMap(b)
	if err != nil {
		return nil, nil, fmt.Errorf("COSE key 解析失败")
	}
	kty, _ := ik[1].(int)
	alg, _ := ik[3].(int)
	crv, _ := ik[-1].(int)
	if kty != 2 || alg != -7 || crv != 1 {
		return nil, nil, fmt.Errorf("仅支持 ES256 / P-256 公钥")
	}
	x, _ := ik[-2].([]byte)
	y, _ := ik[-3].([]byte)
	if len(x) != 32 || len(y) != 32 {
		return nil, nil, fmt.Errorf("公钥坐标长度非法")
	}
	// 坐标必须在 P-256 曲线上：恶意客户端提交任意的 32 字节也能过长度检查，
	// 入库后每条登录断言都白白验签失败——脏数据不如一开始就拒收（fail-closed）。
	pub := &ecdsa.PublicKey{Curve: elliptic.P256(),
		X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
	if !pub.Curve.IsOnCurve(pub.X, pub.Y) {
		return nil, nil, fmt.Errorf("公钥不是合法的 P-256 曲线点")
	}
	return x, y, nil
}

// verifyAssertion 校验登录断言：rpIdHash / UP / 签名（计数器由调用方在
// Mutate 闭包内原子检查）。
func verifyAssertion(ad, sig, clientData []byte, cred WebAuthnCred, rpID string) error {
	if len(ad) < 37 {
		return fmt.Errorf("authenticatorData 过短")
	}
	rpHash := sha256.Sum256([]byte(rpID))
	if subtle.ConstantTimeCompare(ad[:32], rpHash[:]) != 1 {
		return fmt.Errorf("rpIdHash 不匹配")
	}
	if ad[32]&0x01 == 0 {
		return fmt.Errorf("用户未在场（UP 未置位）")
	}
	clientHash := sha256.Sum256(clientData)
	xb, err := b64urlDecode(cred.PubX)
	if err != nil {
		return fmt.Errorf("公钥坐标解码失败")
	}
	yb, err := b64urlDecode(cred.PubY)
	if err != nil {
		return fmt.Errorf("公钥坐标解码失败")
	}
	pub := &ecdsa.PublicKey{Curve: elliptic.P256(),
		X: new(big.Int).SetBytes(xb), Y: new(big.Int).SetBytes(yb)}
	msg := sha256.Sum256(append(append([]byte{}, ad...), clientHash[:]...))
	if !ecdsa.VerifyASN1(pub, msg[:], sig) {
		return fmt.Errorf("签名验证失败")
	}
	return nil
}

// authDataCount 提取 authenticatorData 的签名计数器。
func authDataCount(ad []byte) uint32 {
	if len(ad) < 37 {
		return 0
	}
	return binary.BigEndian.Uint32(ad[33:37])
}
