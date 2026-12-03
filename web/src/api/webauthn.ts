import { post, get } from './client'
import type { User } from './client'

// ---------------------------------------------------------------------------
// v3.59 WebAuthn / 通行密钥（passkey）浏览器侧封装。
//
// 协议流程（与服务端 webauthn.go 一一对应）：
//   注册：begin（登录态拿质询）→ navigator.credentials.create（authenticator
//         生成密钥对，私钥不出设备）→ finish（上交 attestation，服务端校验
//         type/challenge/origin/rpIdHash 后入库公钥）。
//   登录：begin（匿名拿质询 + 本账号凭证列表）→ navigator.credentials.get
//         （authenticator 用私钥签 challenge）→ finish（服务端验签 + 计数器
//         单调性检查，等同口令登录换 token）。
//
// base64url 约定：服务端返回与前端上交均为 RFC 4648 无填充 base64url。
// ---------------------------------------------------------------------------

function b64ToBuf(s: string): Uint8Array<ArrayBuffer> {
  let t = s.replace(/-/g, '+').replace(/_/g, '/')
  while (t.length % 4) t += '='
  const bin = atob(t)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

function bufToB64(b: ArrayBuffer): string {
  const bytes = new Uint8Array(b)
  let bin = ''
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i])
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

/** 浏览器是否具备通行密钥能力（不含平台 authenticator 可用性，后者报错兜底）。 */
export function passkeySupported(): boolean {
  return typeof window !== 'undefined' && !!window.PublicKeyCredential
}

export interface PasskeyCred {
  id: string
  credential_id: string
  name: string
  created_at: string
  sign_count: number
}

/** 注册一把通行密钥（需登录态；MFA 用户需先验动态码并携带 step-up 票据）。 */
export async function registerPasskey(name: string, stepUpHeaders?: Record<string, string>): Promise<PasskeyCred> {
  const begin = await post<{
    challenge_id: string; challenge: string; user_handle: string
    rp_id: string; timeout_ms: number
  }>('/api/v1/auth/webauthn/register/begin', {}, stepUpHeaders)
  const cred = (await navigator.credentials.create({
    publicKey: {
      challenge: b64ToBuf(begin.challenge),
      rp: { id: begin.rp_id, name: '连线平台' },
      user: { id: b64ToBuf(begin.user_handle), name, displayName: name },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
      timeout: begin.timeout_ms,
    },
  })) as PublicKeyCredential | null
  if (!cred) throw new Error('浏览器没有返回通行密钥')
  const resp = cred.response as AuthenticatorAttestationResponse
  return await post<{ credential: PasskeyCred }>('/api/v1/auth/webauthn/register/finish', {
    challenge_id: begin.challenge_id,
    credential_id: bufToB64(cred.rawId),
    client_data_json: bufToB64(resp.clientDataJSON),
    attestation_object: bufToB64(resp.attestationObject),
    name,
  }).then((d) => d.credential)
}

/** 用通行密钥登录（等同口令登录，换取 token）。 */
export async function loginWithPasskey(phone: string): Promise<{ token: string; user: User }> {
  const begin = await post<{
    challenge_id: string; challenge: string; rp_id: string
    allow_credentials?: string[]; timeout_ms: number
  }>('/api/v1/auth/webauthn/login/begin', { phone })
  const assertion = (await navigator.credentials.get({
    publicKey: {
      challenge: b64ToBuf(begin.challenge),
      rpId: begin.rp_id,
      allowCredentials: (begin.allow_credentials || []).map((id) => ({
        type: 'public-key' as const, id: b64ToBuf(id),
      })),
      userVerification: 'preferred',
      timeout: begin.timeout_ms,
    },
  })) as PublicKeyCredential | null
  if (!assertion) throw new Error('浏览器没有返回通行密钥断言')
  const resp = assertion.response as AuthenticatorAssertionResponse
  return await post<{ token: string; user: User }>('/api/v1/auth/webauthn/login/finish', {
    phone,
    challenge_id: begin.challenge_id,
    credential_id: bufToB64(assertion.rawId),
    client_data_json: bufToB64(resp.clientDataJSON),
    authenticator_data: bufToB64(resp.authenticatorData),
    signature: bufToB64(resp.signature),
  })
}

export function listPasskeys(): Promise<{ items: PasskeyCred[]; total: number }> {
  return get('/api/v1/auth/webauthn/credentials')
}

export function deletePasskey(id: string): Promise<{ deleted: boolean }> {
  return post(`/api/v1/auth/webauthn/credentials/${id}/delete`, {})
}
