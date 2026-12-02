package user

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// v3.59 WebAuthn / Passkey（通行密钥）端到端。
//
// 单测用 Go 手写「模拟 authenticator」：生成真实的 P-256 密钥对、按协议
// 构造 clientDataJSON / authenticatorData / attestationObject / 断言签名，
// 走完整 HTTP 流程。要证明的核心安全性质：
//  1. 注册与登录全程校验 clientDataJSON 三要素（type/challenge/origin）、
//     rpIdHash 与 UP/AT flags——错任何一项都 fail-closed；
//  2. challenge 一次性：重放同一质询 ID 立即失效；
//  3. 签名计数器单调：计数器回退（克隆 authenticator 的标志）被拒绝；
//  4. 防探测：不存在的手机号也能拿到登录质询，但凭证列表为空、finish 必败；
//  5. attestation 只收 fmt=none，其它格式 fail-closed 拒绝；
//  6. 凭证管理与归属隔离：列表只含本人、删除他人凭证 404 并留审计 + 通知。

// ---- 模拟 authenticator ----

type fakeAuthn struct {
	priv   *ecdsa.PrivateKey
	credID []byte
}

func newFakeAuthn(t *testing.T) *fakeAuthn {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成 P-256 密钥: %v", err)
	}
	credID := make([]byte, 32)
	if _, err := rand.Read(credID); err != nil {
		t.Fatalf("生成 credentialId: %v", err)
	}
	return &fakeAuthn{priv: priv, credID: credID}
}

func intPtr(v int) *int { return &v }

// coseKey 生成 COSE ES256 公钥 map（kty=2, alg=-7, crv=1, x, y）。
func (f *fakeAuthn) coseKey() []byte {
	x := f.priv.PublicKey.X.FillBytes(make([]byte, 32))
	y := f.priv.PublicKey.Y.FillBytes(make([]byte, 32))
	return cborEncodeMap([]cborEntry{
		{IntKey: intPtr(1), Value: 2},
		{IntKey: intPtr(3), Value: -7},
		{IntKey: intPtr(-1), Value: 1},
		{IntKey: intPtr(-2), Value: x},
		{IntKey: intPtr(-3), Value: y},
	})
}

// authDataBase 构造 authenticatorData 头部（rpIdHash + flags + counter）。
func authDataBase(rpID string, flags byte, count uint32) []byte {
	rp := sha256.Sum256([]byte(rpID))
	ad := append([]byte{}, rp[:]...)
	ad = append(ad, flags)
	return binary.BigEndian.AppendUint32(ad, count)
}

// attestation 生成注册阶段的 attestationObject（fmt=none）。
func (f *fakeAuthn) attestation(t *testing.T, rpID, origin, chB64 string, count uint32) string {
	t.Helper()
	ad := authDataBase(rpID, 0x45, count) // UP | UV | AT
	ad = append(ad, make([]byte, 16)...)  // AAGUID（全零）
	ad = binary.BigEndian.AppendUint16(ad, uint16(len(f.credID)))
	ad = append(ad, f.credID...)
	ad = append(ad, f.coseKey()...)
	top := cborEncodeMap([]cborEntry{
		{TextKey: "fmt", Value: "none"},
		{TextKey: "attStmt", Value: map[string]any{}},
		{TextKey: "authData", Value: ad},
	})
	return b64url(top)
}

// clientData 生成 clientDataJSON（base64url，可注入任意字段供错误路径篡改）。
func clientData(typ, origin, chB64 string) string {
	raw, _ := json.Marshal(map[string]string{
		"type": typ, "challenge": chB64, "origin": origin,
	})
	return b64url(raw)
}

// assertion 生成登录断言：authData + 对 (authData||SHA256(clientData)) 的 ES256 签名。
func (f *fakeAuthn) assertion(t *testing.T, rpID, origin, chB64 string, count uint32) (adB64, sigB64, cdB64 string) {
	t.Helper()
	cd := clientData("webauthn.get", origin, chB64)
	ad := authDataBase(rpID, 0x01, count)
	cdRaw, err := b64urlDecode(cd)
	if err != nil {
		t.Fatalf("解码 clientData: %v", err)
	}
	cdHash := sha256.Sum256(cdRaw)
	msg := sha256.Sum256(append(append([]byte{}, ad...), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, f.priv, msg[:])
	if err != nil {
		t.Fatalf("生成签名: %v", err)
	}
	return b64url(ad), b64url(sig), cd
}

// wrongKey 用另一把无关私钥签同一消息（伪造签名路径）。
func wrongKeySignature(t *testing.T, ad, cd []byte) string {
	t.Helper()
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成干扰密钥: %v", err)
	}
	cdHash := sha256.Sum256(cd)
	msg := sha256.Sum256(append(append([]byte{}, ad...), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, other, msg[:])
	if err != nil {
		t.Fatalf("生成伪造签名: %v", err)
	}
	return b64url(sig)
}

// ---- 测试脚手架 ----

func newWAService(t *testing.T) (*httptest.Server, *stubDownstream) {
	t.Helper()
	t.Setenv("WEBAUTHN_RP_ID", "localhost")
	t.Setenv("WEBAUTHN_ORIGIN", "http://localhost:5173")
	st := newStub(t)
	t.Setenv("SERVICE_NOTIFY_URL", st.srv.URL)
	t.Setenv("PASSWORD_ARGON2_MEMORY", "8192")
	t.Setenv("PASSWORD_ARGON2_ITERATIONS", "1")
	t.Setenv("PASSWORD_ARGON2_PARALLELISM", "1")
	svc := New()
	mux := http.NewServeMux()
	svc.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, st
}

// bindPasskey 走完整注册流程绑定一把 passkey，返回凭证记录。
func bindPasskey(t *testing.T, srv *httptest.Server, uid string, f *fakeAuthn, name string) map[string]any {
	t.Helper()
	code, res, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/webauthn/register/begin", uid, "user", nil, "")
	if code != http.StatusOK {
		t.Fatalf("注册 begin 应 200，实际 %d（%v）", code, res["message"])
	}
	chID, _ := res["data"].(map[string]any)["challenge_id"].(string)
	chB64, _ := res["data"].(map[string]any)["challenge"].(string)
	if chID == "" || chB64 == "" {
		t.Fatalf("注册 begin 应返回质询：%v", res)
	}
	att := f.attestation(t, "localhost", "http://localhost:5173", chB64, 0)
	code, res, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/webauthn/register/finish", uid, "user",
		map[string]any{
			"challenge_id": chID, "credential_id": b64url(f.credID),
			"client_data_json":   clientData("webauthn.create", "http://localhost:5173", chB64),
			"attestation_object": att, "name": name,
		}, "")
	if code != http.StatusCreated {
		t.Fatalf("注册 finish 应 201，实际 %d（%v）", code, res["message"])
	}
	data, _ := res["data"].(map[string]any)
	cred, _ := data["credential"].(map[string]any)
	if cred == nil || cred["id"] == "" {
		t.Fatalf("注册 finish 应返回凭证：%v", res)
	}
	return cred
}

// passkeySignIn 走完整登录流程，返回状态码与响应。
func passkeySignIn(t *testing.T, srv *httptest.Server, phone string, f *fakeAuthn, count uint32) (int, map[string]any) {
	t.Helper()
	code, res, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/webauthn/login/begin", "", "",
		map[string]any{"phone": phone}, "")
	if code != http.StatusOK {
		return code, res
	}
	data, _ := res["data"].(map[string]any)
	chID, _ := data["challenge_id"].(string)
	chB64, _ := data["challenge"].(string)
	ad, sig, cd := f.assertion(t, "localhost", "http://localhost:5173", chB64, count)
	code, res, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/webauthn/login/finish", "", "",
		map[string]any{
			"phone": phone, "challenge_id": chID, "credential_id": b64url(f.credID),
			"client_data_json": cd, "authenticator_data": ad, "signature": sig,
		}, "")
	return code, res
}

// ---- 用例 ----

// 端到端：绑定 passkey → passkey 登录拿到 token（等同口令登录）。
func TestWebAuthnRegisterAndLoginEndToEnd(t *testing.T) {
	srv, _ := newWAService(t)
	uid, phone := registerAndLogin(t, srv)
	f := newFakeAuthn(t)

	bindPasskey(t, srv, uid, f, "iPhone 主力机")

	code, res := passkeySignIn(t, srv, phone, f, 1)
	if code != http.StatusOK {
		t.Fatalf("passkey 登录应 200，实际 %d（%v）", code, res["message"])
	}
	data, _ := res["data"].(map[string]any)
	if tok, _ := data["token"].(string); tok == "" {
		t.Fatal("passkey 登录成功应签发 token")
	}
	user, _ := data["user"].(map[string]any)
	if id, _ := user["id"].(string); id != uid {
		t.Fatalf("登录用户应为 %s，实际 %v", uid, user["id"])
	}

	// 第二次登录计数器继续递增：合法通过。
	code, _ = passkeySignIn(t, srv, phone, f, 2)
	if code != http.StatusOK {
		t.Fatalf("递增计数器的第二次登录应 200，实际 %d", code)
	}
}

// challenge 一次性：同一质询 ID 第二次使用立即失效（重放无效）。
func TestWebAuthnChallengeReplayRejected(t *testing.T) {
	srv, _ := newWAService(t)
	uid, _ := registerAndLogin(t, srv)
	f := newFakeAuthn(t)

	code, res, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/webauthn/register/begin", uid, "user", nil, "")
	data, _ := res["data"].(map[string]any)
	chID, _ := data["challenge_id"].(string)
	chB64, _ := data["challenge"].(string)
	body := map[string]any{
		"challenge_id": chID, "credential_id": b64url(f.credID),
		"client_data_json":   clientData("webauthn.create", "http://localhost:5173", chB64),
		"attestation_object": f.attestation(t, "localhost", "http://localhost:5173", chB64, 0),
		"name":               "first",
	}
	code, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/webauthn/register/finish", uid, "user", body, "")
	if code != http.StatusCreated {
		t.Fatalf("首次注册应 201，实际 %d", code)
	}
	// 同一质询重放：401（取出即作废）。
	code, res, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/webauthn/register/finish", uid, "user", body, "")
	if code != http.StatusUnauthorized {
		t.Fatalf("质询重放应 401，实际 %d（%v）", code, res["message"])
	}
}

// origin 不匹配（钓鱼站域名）：fail-closed 401。
func TestWebAuthnOriginMismatchRejected(t *testing.T) {
	srv, _ := newWAService(t)
	uid, _ := registerAndLogin(t, srv)
	f := newFakeAuthn(t)

	_, res, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/webauthn/register/begin", uid, "user", nil, "")
	data, _ := res["data"].(map[string]any)
	chID, _ := data["challenge_id"].(string)
	chB64, _ := data["challenge"].(string)
	// clientData 声称来自钓鱼站 origin。
	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/webauthn/register/finish", uid, "user",
		map[string]any{
			"challenge_id": chID, "credential_id": b64url(f.credID),
			"client_data_json":   clientData("webauthn.create", "https://evil.example", chB64),
			"attestation_object": f.attestation(t, "localhost", "http://localhost:5173", chB64, 0),
		}, "")
	if code != http.StatusUnauthorized {
		t.Fatalf("origin 不匹配应 401，实际 %d（%v）", code, out["message"])
	}
}

// 签名计数器回退：克隆 authenticator 的标志，必须拒绝。
func TestWebAuthnCloneCounterRejected(t *testing.T) {
	srv, _ := newWAService(t)
	uid, phone := registerAndLogin(t, srv)
	f := newFakeAuthn(t)
	bindPasskey(t, srv, uid, f, "克隆源")

	if code, _ := passkeySignIn(t, srv, phone, f, 5); code != http.StatusOK {
		t.Fatalf("计数器 5 的首次登录应 200，实际 %d", code)
	}
	// 同一凭证再以计数器 4（回退）出断言：克隆特征。
	if code, res := passkeySignIn(t, srv, phone, f, 4); code != http.StatusUnauthorized {
		t.Fatalf("计数器回退应 401，实际 %d（%v）", code, res["message"])
	}
	// 计数器原样重复（不递增）同样可疑。
	if code, _ := passkeySignIn(t, srv, phone, f, 5); code != http.StatusUnauthorized {
		t.Fatalf("计数器重复应 401，实际 %d", code)
	}
}

// 伪造签名（用无关私钥签同一消息）：签名校验拒绝。
func TestWebAuthnWrongKeyRejected(t *testing.T) {
	srv, _ := newWAService(t)
	uid, phone := registerAndLogin(t, srv)
	f := newFakeAuthn(t)
	bindPasskey(t, srv, uid, f, "真凭证")

	code, res, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/webauthn/login/begin", "", "",
		map[string]any{"phone": phone}, "")
	data, _ := res["data"].(map[string]any)
	chID, _ := data["challenge_id"].(string)
	chB64, _ := data["challenge"].(string)
	ad, _, cd := f.assertion(t, "localhost", "http://localhost:5173", chB64, 1)
	cdRaw, _ := b64urlDecode(cd)
	adRaw, _ := b64urlDecode(ad)
	badSig := wrongKeySignature(t, adRaw, cdRaw)
	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/webauthn/login/finish", "", "",
		map[string]any{
			"phone": phone, "challenge_id": chID, "credential_id": b64url(f.credID),
			"client_data_json": cd, "authenticator_data": ad, "signature": badSig,
		}, "")
	if code != http.StatusUnauthorized {
		t.Fatalf("伪造签名应 401，实际 %d（%v）", code, out["message"])
	}
}

// 防探测：不存在的手机号照样下发质询（200），但 allow_credentials 为空、
// finish 必败——攻击者无法从响应差异推断账号是否存在。
func TestWebAuthnAntiProbe(t *testing.T) {
	srv, _ := newWAService(t)
	code, res, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/webauthn/login/begin", "", "",
		map[string]any{"phone": "19900000000"}, "")
	if code != http.StatusOK {
		t.Fatalf("不存在账号的 begin 也应 200（防探测），实际 %d", code)
	}
	data, _ := res["data"].(map[string]any)
	if allow, ok := data["allow_credentials"].([]any); ok && len(allow) != 0 {
		t.Fatalf("不存在账号不应泄露凭证列表：%v", data["allow_credentials"])
	}
	if chID, _ := data["challenge_id"].(string); chID == "" {
		t.Fatal("不存在账号也应拿到质询 ID（口径一致）")
	}
	// 即使编造质询与凭证，finish 也过不了用户绑定校验。
	f := newFakeAuthn(t)
	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/webauthn/login/finish", "", "",
		map[string]any{
			"phone": "19900000000", "challenge_id": "wach_fake", "credential_id": b64url(f.credID),
			"client_data_json": "", "authenticator_data": "", "signature": "",
		}, "")
	if code != http.StatusUnauthorized {
		t.Fatalf("编造质询的 finish 应 401，实际 %d（%v）", code, out["message"])
	}
}

// attestation 格式白名单：fmt != none 直接拒绝（fail-closed）。
func TestWebAuthnAttestationFormatRejected(t *testing.T) {
	srv, _ := newWAService(t)
	uid, _ := registerAndLogin(t, srv)
	f := newFakeAuthn(t)

	_, res, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/webauthn/register/begin", uid, "user", nil, "")
	data, _ := res["data"].(map[string]any)
	chID, _ := data["challenge_id"].(string)
	chB64, _ := data["challenge"].(string)
	ad := authDataBase("localhost", 0x45, 0)
	ad = append(ad, make([]byte, 16)...)
	ad = binary.BigEndian.AppendUint16(ad, uint16(len(f.credID)))
	ad = append(ad, f.credID...)
	ad = append(ad, f.coseKey()...)
	packed := cborEncodeMap([]cborEntry{
		{TextKey: "fmt", Value: "packed"},
		{TextKey: "attStmt", Value: map[string]any{}},
		{TextKey: "authData", Value: ad},
	})
	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/webauthn/register/finish", uid, "user",
		map[string]any{
			"challenge_id": chID, "credential_id": b64url(f.credID),
			"client_data_json":   clientData("webauthn.create", "http://localhost:5173", chB64),
			"attestation_object": b64url(packed),
		}, "")
	if code != http.StatusUnauthorized {
		t.Fatalf("packed attestation 应 401（仅支持 none），实际 %d（%v）", code, out["message"])
	}
}

// 公钥必须落在 P-256 曲线上：任意的 32 字节坐标（大概率不在曲线上）在
// 注册阶段就被拒收——脏凭证入库后每条断言都白白验签失败。
func TestWebAuthnInvalidPointRejected(t *testing.T) {
	srv, _ := newWAService(t)
	uid, _ := registerAndLogin(t, srv)
	f := newFakeAuthn(t)

	_, res, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/webauthn/register/begin", uid, "user", nil, "")
	data, _ := res["data"].(map[string]any)
	chID, _ := data["challenge_id"].(string)
	chB64, _ := data["challenge"].(string)
	ad := authDataBase("localhost", 0x45, 0)
	ad = append(ad, make([]byte, 16)...)
	ad = binary.BigEndian.AppendUint16(ad, uint16(len(f.credID)))
	ad = append(ad, f.credID...)
	badCose := cborEncodeMap([]cborEntry{
		{IntKey: intPtr(1), Value: 2},
		{IntKey: intPtr(3), Value: -7},
		{IntKey: intPtr(-1), Value: 1},
		{IntKey: intPtr(-2), Value: make([]byte, 32)}, // 全零 x：不在曲线上
		{IntKey: intPtr(-3), Value: make([]byte, 32)}, // 全零 y
	})
	ad = append(ad, badCose...)
	packed := cborEncodeMap([]cborEntry{
		{TextKey: "fmt", Value: "none"},
		{TextKey: "attStmt", Value: map[string]any{}},
		{TextKey: "authData", Value: ad},
	})
	code, out, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/webauthn/register/finish", uid, "user",
		map[string]any{
			"challenge_id": chID, "credential_id": b64url(f.credID),
			"client_data_json":   clientData("webauthn.create", "http://localhost:5173", chB64),
			"attestation_object": b64url(packed),
		}, "")
	if code != http.StatusUnauthorized {
		t.Fatalf("非曲线点公钥应 401，实际 %d（%v）", code, out["message"])
	}
}

// 凭证管理：列表只含本人；删除他人凭证 404（不泄露存在性）；删除留审计 + 通知本人。
// registerAs 注册一个指定手机号的用户并返回 uid（registerAndLogin 手机号固定，
// 同一测试内需要两个账号时用这个）。
func registerAs(t *testing.T, srv *httptest.Server, phone string) string {
	t.Helper()
	code, res, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/register", "", "",
		map[string]any{"phone": phone, "password": "Guard@12345", "nickname": "WA 测试"}, "")
	if code != http.StatusCreated {
		t.Fatalf("注册应 201，实际 %d（%v）", code, res["message"])
	}
	data, _ := res["data"].(map[string]any)
	user, _ := data["user"].(map[string]any)
	uid, _ := user["id"].(string)
	if uid == "" {
		t.Fatalf("注册响应缺少 user.id：%v", res)
	}
	return uid
}

func TestWebAuthnCredentialListAndDelete(t *testing.T) {
	srv, st := newWAService(t)
	uidA, _ := registerAndLogin(t, srv)
	uidB := registerAs(t, srv, "13875931644")
	fA := newFakeAuthn(t)
	bindPasskey(t, srv, uidA, fA, "A 的钥匙")

	// 列表只含本人。
	code, res, _ := callWith(t, srv, http.MethodGet, "/api/v1/auth/webauthn/credentials", uidA, "user", nil, "")
	if code != http.StatusOK {
		t.Fatalf("列表应 200，实际 %d", code)
	}
	data, _ := res["data"].(map[string]any)
	if total, _ := data["total"].(float64); total != 1 {
		t.Fatalf("A 应有 1 把钥匙，实际 %v", data["total"])
	}
	code, res, _ = callWith(t, srv, http.MethodGet, "/api/v1/auth/webauthn/credentials", uidB, "user", nil, "")
	data, _ = res["data"].(map[string]any)
	if total, _ := data["total"].(float64); total != 0 {
		t.Fatalf("B 不应看到 A 的凭证，实际 %v", data["total"])
	}

	// B 删除 A 的凭证：404，与「不存在」同口径（不泄露归属）。
	code, res, _ = callWith(t, srv, http.MethodGet, "/api/v1/auth/webauthn/credentials", uidA, "user", nil, "")
	items, _ := res["data"].(map[string]any)["items"].([]any)
	waID, _ := items[0].(map[string]any)["id"].(string)
	code, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/webauthn/credentials/"+waID+"/delete", uidB, "user", nil, "")
	if code != http.StatusNotFound {
		t.Fatalf("删除他人凭证应 404，实际 %d", code)
	}
	// 本人删除：200，列表清空，通知发出。
	code, _, _ = callWith(t, srv, http.MethodPost, "/api/v1/auth/webauthn/credentials/"+waID+"/delete", uidA, "user", nil, "")
	if code != http.StatusOK {
		t.Fatalf("本人删除应 200，实际 %d", code)
	}
	code, res, _ = callWith(t, srv, http.MethodGet, "/api/v1/auth/webauthn/credentials", uidA, "user", nil, "")
	data, _ = res["data"].(map[string]any)
	if total, _ := data["total"].(float64); total != 0 {
		t.Fatalf("删除后列表应为空，实际 %v", data["total"])
	}
	if !containsPath(stubPaths(st), "/internal/notifications") {
		t.Fatal("删除凭证应给本人发站内信")
	}
}

// 注册/列表/删除必须登录态；匿名一律 401。
func TestWebAuthnRequiresLogin(t *testing.T) {
	srv, _ := newWAService(t)
	code, _, _ := callWith(t, srv, http.MethodPost, "/api/v1/auth/webauthn/register/begin", "", "", nil, "")
	if code != http.StatusUnauthorized {
		t.Fatalf("匿名注册 begin 应 401，实际 %d", code)
	}
	code, _, _ = callWith(t, srv, http.MethodGet, "/api/v1/auth/webauthn/credentials", "", "", nil, "")
	if code != http.StatusUnauthorized {
		t.Fatalf("匿名列表应 401，实际 %d", code)
	}
}
