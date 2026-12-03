import { useCallback, useEffect, useState } from 'react'
import {
  get, post, fmtFen, fmtTime, categoryName, stateName, stateBadge, bookingStateName, appealStateName, auth,
  securityEventName,
} from '../api/client'
import type { User, Order, Session, Review, Booking, Favorite, Provider, Appeal, SecurityEvent } from '../api/client'
import { registerPasskey, listPasskeys, deletePasskey, passkeySupported } from '../api/webauthn'
import type { PasskeyCred } from '../api/webauthn'
import { useApp } from '../context'
import { PageHead, Notice, Badge, Card, StatCard, Empty } from '../components/ui'

/** 账户中心：身份与角色、消费概览、我的收藏、以及个人信息与交易记录导出（数据可携带）。 */

/** v3.5 导出加密信封（服务端 SealExport 的形态）。 */
interface ExportEnvelope {
  format: string; v: number; encryption: string; aad: string
  kdf: { algorithm: string; iterations: number; salt_length: number; key_length: number }
  salt: string; nonce: string; ciphertext: string; plaintext_sha256: string
}

function downloadBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  document.body.removeChild(a)
  URL.revokeObjectURL(url)
}

function b64ToBytes(s: string): Uint8Array<ArrayBuffer> {
  const norm = s.replace(/-/g, '+').replace(/_/g, '/')
  const binary = atob(norm + '='.repeat((4 - (norm.length % 4)) % 4))
  const out = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i)
  return out
}

function bytesToHex(buf: ArrayBuffer): string {
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('')
}

/**
 * 在浏览器里解密导出信封（PBKDF2-HMAC-SHA256 + AES-256-GCM，与 WebCrypto 兼容——
 * 这也是导出选择 PBKDF2 而非 argon2id 的原因）。解不开（口令错 / 篡改）返回 null。
 * 需要 Secure Context（https 或 localhost）。
 */
async function decryptExport(env: ExportEnvelope, pass: string): Promise<Record<string, unknown> | null> {
  if (!pass || !crypto?.subtle) return null
  try {
    const enc = new TextEncoder()
    const baseKey = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveBits'])
    const bits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', hash: 'SHA-256', salt: b64ToBytes(env.salt), iterations: Number(env.kdf?.iterations) || 600000 },
      baseKey, 256)
    const key = await crypto.subtle.importKey('raw', bits, 'AES-GCM', false, ['decrypt'])
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: b64ToBytes(env.nonce), additionalData: enc.encode(env.aad || 'liveplatform-export') },
      key, b64ToBytes(env.ciphertext))
    const digest = bytesToHex(await crypto.subtle.digest('SHA-256', plain))
    if (env.plaintext_sha256 && digest !== env.plaintext_sha256) return null
    return JSON.parse(new TextDecoder().decode(plain)) as Record<string, unknown>
  } catch {
    return null
  }
}

/** v3.30 用户触达：渠道偏好与投递结果。交易类通知不可全关。 */
function NotificationPreferences() {
  const { toast } = useApp()
  const [pref, setPref] = useState<any>(null)
  const [deliveries, setDeliveries] = useState<any[]>([])
  const [saving, setSaving] = useState(false)
  const [channels, setChannels] = useState<string[]>(['inbox', 'push'])

  useEffect(() => {
    get<any>('/api/v1/notifications/preferences').then((d) => {
      setPref(d); setChannels((d.channels || ['inbox']).filter((c: string) => c !== 'inbox'))
    }).catch(() => {})
    get<any>('/api/v1/notifications/deliveries').then((d) => setDeliveries(d.items || [])).catch(() => {})
  }, [])

  async function save() {
    setSaving(true)
    try {
      const d = await post<any>('/api/v1/notifications/preferences', {
        channels, quiet_hours: pref?.quiet_hours || '',
      })
      setPref(d)
      toast('通知偏好已保存', '站内信作为交易凭证始终保留')
    } catch (e) {
      toast('保存失败', (e as Error).message, 'error')
    } finally {
      setSaving(false)
    }
  }

  function toggle(c: string) {
    setChannels((prev) => prev.includes(c) ? prev.filter((x) => x !== c) : [...prev, c])
  }

  const stateName: Record<string, string> = {
    sent: '已送出', failed: '失败', disabled: '未配置出口', duplicate: '重复投递', suppressed: '静默时段',
  }
  return (
    <Card title="通知渠道" className="mt-16" note="v3.30：匹配成功、退款到账、改期与呼叫未接会主动外推；投递失败只记录，不影响业务">
      <div className="row" style={{ gap: 18 }}>
        {['push', 'sms', 'email'].map((c) => (
          <label key={c} className="small">
            <input type="checkbox" checked={channels.includes(c)} onChange={() => toggle(c)} />
            {{ push: 'App / 网页推送', sms: '短信', email: '邮件（含日历 .ics）' }[c as 'push' | 'sms' | 'email']}
          </label>
        ))}
      </div>
      <div className="field mt-8">
        <label>静默时段（HH:MM-HH:MM，交易与安全通知不受影响）</label>
        <input value={pref?.quiet_hours || ''} placeholder="22:00-08:00"
          onChange={(e) => setPref({ ...pref, quiet_hours: e.target.value })} />
      </div>
      <div className="row"><button className="btn btn-sm" disabled={saving} onClick={save}>{saving ? '保存中…' : '保存通知偏好'}</button>
        <span className="tiny dim">当前渠道：{(pref?.channels || []).join(' / ') || '—'}</span></div>
      <div className="table-wrap mt-16">
        <table><thead><tr><th>渠道</th><th>模板</th><th>状态</th><th>说明</th></tr></thead>
          <tbody>{deliveries.slice(0, 12).map((d) => <tr key={d.id}>
            <td>{d.channel}</td><td>{d.template || '—'}</td><td>{stateName[d.state] || d.state}</td>
            <td className="small muted">{d.error || d.created_at}</td>
          </tr>)}</tbody></table>
        {deliveries.length === 0 && <Empty text="暂无外推记录" />}
      </div>
    </Card>
  )
}

export default function Account() {
  const { user, setUser, toast, navigate, tick } = useApp()
  const [me, setMe] = useState<User | null>(null)
  const [orders, setOrders] = useState<Order[]>([])
  const [sessions, setSessions] = useState<Session[]>([])
  const [reviews, setReviews] = useState<Review[]>([])
  const [bookings, setBookings] = useState<Booking[]>([])
  const [favorites, setFavorites] = useState<Favorite[]>([])
  const [appeals, setAppeals] = useState<Appeal[]>([])
  const [providers, setProviders] = useState<Provider[]>([])
  const [ledgerCount, setLedgerCount] = useState(0)
  const [busy, setBusy] = useState('')
  const [exported, setExported] = useState<{
    at: string; digest: string; counts: Record<string, number>; remaining: number; dailyLimit: number
  } | null>(null)

  const load = useCallback(async () => {
    const [u, b, s, rv, bk, fav, ap, pl] = await Promise.all([
      get<User>('/api/v1/users/me').catch(() => null),
      get<any>('/api/v1/bills').catch(() => ({ orders: [], ledger: [] })),
      get<any>('/api/v1/sessions').catch(() => ({ items: [] })),
      get<any>('/api/v1/reviews/mine').catch(() => ({ items: [] })),
      get<any>('/api/v1/bookings?scope=mine').catch(() => ({ items: [] })),
      get<any>('/api/v1/favorites').catch(() => ({ items: [] })),
      get<any>('/api/v1/appeals').catch(() => ({ items: [] })),
      get<any>('/api/v1/providers').catch(() => ({ items: [] })),
    ])
    setMe(u)
    setOrders(b.orders || [])
    setLedgerCount((b.ledger || []).length)
    setSessions(s.items || [])
    setReviews(rv.items || [])
    setBookings(bk.items || [])
    setFavorites(fav.items || [])
    setAppeals(ap.items || [])
    setProviders(pl.items || [])
  }, [])

  useEffect(() => { load() }, [load, tick])

  async function removeFav(id: string) {
    setBusy(id)
    try {
      await post(`/api/v1/favorites/${id}/remove`, {})
      toast('已取消收藏', '')
      await load()
    } catch (e) { toast('操作失败', (e as Error).message, 'error') }
    finally { setBusy('') }
  }

  // v3.54 删除自己的评价：pending 撤回直接消失；approved 删除后公开列表
  // 立即移除且服务者评分同步重算。删除不可撤销（评价是主观表达，
  // 不是交易记录——订单与会话才是）。
  async function withdrawReview(id: string) {
    if (!window.confirm('确定删除这条评价吗？删除后将从公开主页移除并不再计入评分，此操作不可撤销。')) return
    setBusy('rv-' + id)
    try {
      await post(`/api/v1/reviews/${id}/withdraw`, {})
      toast('评价已删除', '已从公开主页移除并不再计入评分')
      await load()
    } catch (e) { toast('删除失败', (e as Error).message, 'error') }
    finally { setBusy('') }
  }

  // v3.7 修改密码：旧口令由服务端校验（与登录共用守卫），新口令过弱口令检查。
  // 成功后服务端返回一枚新 token，本设备立即切换登录态；旧口令立即失效。
  const [oldPass, setOldPass] = useState('')
  const [newPass, setNewPass] = useState('')

  async function doChangePassword() {
    setBusy('pwd')
    try {
      const out = await post<{ changed: boolean; token: string; scheme: string }>(
        '/api/v1/auth/change-password', { old_password: oldPass, new_password: newPass })
      if (me && out.token) auth.save(out.token, me)
      setOldPass('')
      setNewPass('')
      toast('密码已修改', '旧密码已失效，本设备已切换到新登录态；若非本人操作请立即联系平台')
    } catch (e) {
      toast('修改失败', (e as Error).message, 'error')
    } finally { setBusy('') }
  }

  // v3.10 退出所有设备：不用改口令也能把别处的登录态清掉。
  // 服务端把 token 版本号 +1 并返回本设备的新 token，因此「当前这台继续用，
  // 其它全部失效」——这是「总觉得号在别处登着」时用户能自己做的最轻的动作。
  async function doLogoutAll() {
    if (!window.confirm('确定要让该账号在所有设备（含本机以外的浏览器 / App）退出登录吗？本机会自动换成新的登录态。')) return
    setBusy('logout-all')
    try {
      const out = await post<{ revoked: boolean; token: string; version: number }>('/api/v1/auth/logout-all', {})
      if (me && out.token) auth.save(out.token, me)
      toast('已退出其它设备', `登录版本已推进到 v${out.version}，其它设备的旧登录态立即失效`)
    } catch (e) {
      toast('操作失败', (e as Error).message, 'error')
    } finally { setBusy('') }
  }

  // v3.12 两步验证（TOTP）：口令泄露之后还有第二道门。
  // 绑定必须用一次正确动态码确认——否则「二维码扫不进 / 手机时钟不对」的用户
  // 会被自己锁在门外，而那时恢复码还没生成，等于没有任何出路。
  type MFAStatus = { enabled: boolean; recovery_remaining: number; required: boolean; hint: string }
  const [mfa, setMfa] = useState<MFAStatus | null>(null)
  const [mfaSetup, setMfaSetup] = useState<{ secret: string; otpauth_uri: string } | null>(null)
  const [mfaCode, setMfaCode] = useState('')
  const [mfaPass, setMfaPass] = useState('')
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([])
  const [recoverySaved, setRecoverySaved] = useState(false)

  const loadMFA = useCallback(async () => {
    setMfa(await get<MFAStatus>('/api/v1/auth/mfa').catch(() => null))
  }, [])
  useEffect(() => { loadMFA() }, [loadMFA, tick])

  // v3.13 异地登录告警：让用户看得见「我的账号从哪些网段登录过」。
  // 判据是网段不是设备（CGNAT / 办公网出口会合并），所以文案给的是
  // 「确认是否本人操作」而不是「你被盗号了」；出现没去过的网段 →
  // 改密 + 退出所有其它设备，这两个入口就在下面两张卡里。
  type LoginNet = { net: string; first_seen_at: string; last_seen_at: string; login_count: number; alerted: boolean }
  const [loginNets, setLoginNets] = useState<LoginNet[] | null>(null)
  const [netPolicy, setNetPolicy] = useState<{ alert_limit: number; alert_window: string; retention_days?: number } | null>(null)

  const loadLoginNets = useCallback(async () => {
    const out = await get<{ nets: LoginNet[]; alert_limit: number; alert_window: string; retention_days?: number }>('/api/v1/auth/login-nets')
      .catch(() => null)
    if (out) {
      setLoginNets(out.nets || [])
      setNetPolicy({ alert_limit: out.alert_limit, alert_window: out.alert_window, retention_days: out.retention_days })
    }
  }, [])
  useEffect(() => { loadLoginNets() }, [loadLoginNets, tick])

  // v3.14 在线设备列表与精确吊销：「退出所有设备」是一刀切，日常想要的是
  // 「看到有哪些设备登着，把可疑的那一台踢掉，自己这台别动」。列表只显示
  // 设备形态与网段（不存完整 IP 与完整 UA），「本机」标记来自 token 签名，
  // 客户端伪造不了。踢出当前设备会被服务端拒绝——退出本机用「退出登录」。
  type DeviceSession = {
    sid: string; device: string; net: string
    created_at: string; last_seen_at: string
    revoked: boolean; current: boolean
  }
  const [devices, setDevices] = useState<DeviceSession[] | null>(null)

  const loadDevices = useCallback(async () => {
    const out = await get<{ sessions: DeviceSession[] }>('/api/v1/auth/sessions').catch(() => null)
    setDevices(out ? out.sessions || [] : null)
  }, [])
  useEffect(() => { loadDevices() }, [loadDevices, tick])

  // ---------------- v3.59 通行密钥（passkey）管理 ----------------
  // passkey 是「替代口令」的登录凭证：私钥不出设备、签名绑定来源域名，
  // 钓鱼站拿到签名也无法回放。这里做绑定（注册）、列表与吊销；
  // 吊销立即生效（服务端删除凭证后该密钥再也无法通过登录断言），
  // 并给本人发站内信 + 写审计——「有人删了我的通行密钥」必须被看见。
  const [passkeys, setPasskeys] = useState<PasskeyCred[] | null>(null)
  const [passkeyName, setPasskeyName] = useState('')
  // v3.65：MFA 用户绑定通行密钥需要 step-up 票据（防口令被泄者固化绕过
  // TOTP 的登录方式）。首次 403 后展开动态码输入。
  const [waStepUpCode, setWaStepUpCode] = useState('')
  const [waNeedStepUp, setWaNeedStepUp] = useState(false)

  const loadPasskeys = useCallback(async () => {
    const out = await listPasskeys().catch(() => null)
    setPasskeys(out ? out.items || [] : null)
  }, [])
  useEffect(() => { loadPasskeys() }, [loadPasskeys, tick])

  async function bindPasskey() {
    const name = (passkeyName || '').trim() || '通行密钥'
    setBusy('wa-bind')
    try {
      const headers: Record<string, string> = {}
      if (waNeedStepUp && waStepUpCode.trim()) {
        // v3.65：MFA 用户先验一次动态码拿 step-up 票据，再发起浏览器绑定。
        const su = await post<{ ticket: string }>('/api/v1/auth/mfa/step-up',
          { code: waStepUpCode.trim() })
        headers['X-MFA-StepUp'] = su.ticket
        setWaStepUpCode('')
      }
      const cred = await registerPasskey(name, Object.keys(headers).length ? headers : undefined)
      setPasskeyName('')
      setWaNeedStepUp(false)
      toast('通行密钥已绑定', `「${cred.name}」已生效，下次登录可直接使用（免输口令）`, 'ok')
      await loadPasskeys()
    } catch (e) {
      const err = e as Error & { data?: { mfa_stepup_required?: boolean } }
      if (err.data?.mfa_stepup_required) {
        setWaNeedStepUp(true)
        toast('需要动态码', '该账号已启用两步验证：绑定通行密钥前请先输入验证器动态码', 'error')
      } else {
        toast('绑定失败', err.message || '浏览器拒绝了通行密钥请求', 'error')
      }
    } finally { setBusy('') }
  }

  async function removePasskey(id: string, name: string) {
    if (!window.confirm(`确定移除通行密钥「${name}」吗？移除后该密钥立即无法登录你的账号。`)) return
    setBusy('wa-' + id)
    try {
      await deletePasskey(id)
      toast('通行密钥已移除', '该密钥已立即失效；若这不是你的操作，请立即修改密码', 'ok')
      await loadPasskeys()
    } catch (e) { toast('操作失败', (e as Error).message, 'error') }
    finally { setBusy('') }
  }

  // ---------------- v3.60 应急冻结（自我熔断） ----------------
  // 收到「非本人登录」类通知、判断账号可能被盗时的一键止血：全部登录立即失效、
  // 消费与接单被拦截。解冻在登录页走三因子（手机号+口令+短信验证码）。
  // 高危操作，要求重新输入手机号与口令确认（不接受当前登录态代替口令——
  // 冻结能力本身若被浏览器劫持的会话触发，等于给攻击者一个 DoS 开关）。
  const [emgOpen, setEmgOpen] = useState(false)
  const [emgPhone, setEmgPhone] = useState('')
  const [emgPass, setEmgPass] = useState('')

  async function doEmergencyFreeze() {
    if (!window.confirm('确定应急冻结该账号吗？全部登录将立即失效、消费与接单被拦截；解冻需短信验证码三因子验证。')) return
    setBusy('emg-freeze')
    try {
      await post('/api/v1/auth/emergency/freeze', { phone: emgPhone, password: emgPass })
      setEmgOpen(false)
      setEmgPhone('')
      setEmgPass('')
      toast('账号已应急冻结', '全部登录态已作废；解冻请前往登录页，凭手机号、口令与短信验证码完成三因子验证', 'ok')
    } catch (e) { toast('冻结失败', (e as Error).message, 'error') }
    finally { setBusy('') }
  }

  // ---------------- v3.51 账号安全活动时间线（数据主体透明权） ----------------
  // 审计链的本人视图：改密、MFA 启停、设备吊销、注销申请这些「发生在
  // 我的账号上的事」不再散落在站内信里。服务端按主体过滤 + 白名单动作，
  // 哈希字段不下发——验链是管理端职责，这里只做「看得见」。
  const [secEvents, setSecEvents] = useState<SecurityEvent[] | null>(null)

  const loadSecEvents = useCallback(async () => {
    const out = await get<{ items: SecurityEvent[] }>('/api/v1/risk/audit/mine?limit=100')
      .catch(() => null)
    setSecEvents(out ? out.items || [] : null)
  }, [])
  useEffect(() => { loadSecEvents() }, [loadSecEvents, tick])

  async function revokeDevice(sid: string) {
    if (!window.confirm('确定移除这台设备吗？该设备的登录状态会立即失效，需要重新登录。')) return
    setBusy('dev-' + sid)
    try {
      await post(`/api/v1/auth/sessions/${sid}/revoke`, {})
      toast('设备已移除', '该设备上的登录状态已被移除；若这不是你的操作，请立即修改密码')
      await loadDevices()
    } catch (e) { toast('操作失败', (e as Error).message, 'error') }
    finally { setBusy('') }
  }

  async function startMFA() {
    setBusy('mfa-setup')
    try {
      const out = await post<{ secret: string; otpauth_uri: string }>('/api/v1/auth/mfa/setup', {})
      setMfaSetup(out)
      setMfaCode('')
      toast('已生成绑定密钥', '在验证器 App 中打开链接或手动录入密钥，再输入一次动态码确认')
    } catch (e) { toast('生成失败', (e as Error).message, 'error') }
    finally { setBusy('') }
  }

  async function confirmMFA() {
    setBusy('mfa-enable')
    try {
      const out = await post<{ enabled: boolean; recovery_codes: string[]; token: string }>(
        '/api/v1/auth/mfa/enable', { code: mfaCode })
      // 服务端在确认绑定后直接换发一枚"已通过第二因子"的 token：
      // 用户刚用动态码证明了持机，再让他重新登录一次纯属折磨。
      if (me && out.token) auth.save(out.token, me)
      setRecoveryCodes(out.recovery_codes || [])
      setRecoverySaved(false)
      setMfaSetup(null)
      setMfaCode('')
      await loadMFA()
      toast('两步验证已启用', '恢复码只显示这一次，请离线保存（手机丢失时是唯一出路）')
    } catch (e) { toast('启用失败', (e as Error).message, 'error') }
    finally { setBusy('') }
  }

  async function disableMFA() {
    if (!window.confirm('停用两步验证后，仅凭口令即可登录。确定继续？本操作会让所有旧登录态失效。')) return
    setBusy('mfa-disable')
    try {
      const out = await post<{ enabled: boolean; token: string }>(
        '/api/v1/auth/mfa/disable', { password: mfaPass, code: mfaCode })
      if (me && out.token) auth.save(out.token, me)
      setMfaPass('')
      setMfaCode('')
      setRecoveryCodes([])
      await loadMFA()
      toast('两步验证已停用', '所有旧登录态已失效，其它设备需重新登录')
    } catch (e) { toast('停用失败', (e as Error).message, 'error') }
    finally { setBusy('') }
  }

  // 两步式导出：先向服务端申领一枚短期、一次性、绑定本人的凭据，再用凭据换取
  // 服务端聚合的副本。前端不再自己拼数据，因此不会有「少拉一个域」的残缺副本，
  // 频次与审计也由服务端强制。
  //
  // v3.5：申领时可选设置口令。设置后换取得到的是 AES-256-GCM 加密信封——
  // 导出文件会离开服务器（本地 / 网盘 / 邮件附件），口令保护让文件本体不裸奔。
  // 下载后立即在浏览器里解密一次：既验证口令没输错，也给出可读的条目数。
  // v3.44 step-up：已启用两步验证的用户，导出前要先验一次动态码。
  // 票据 10 分钟内有效，期间多次导出不必反复输码；过期后服务端 403，
  // 前端据此清掉票据重新引导输入。
  const [exportPass, setExportPass] = useState('')
  const [exportStepUp, setExportStepUp] = useState('')
  const [stepUpCode, setStepUpCode] = useState('')
  const [decrypted, setDecrypted] = useState<Record<string, unknown> | null>(null)

  async function exportData() {
    setBusy('export')
    try {
      let stepTicket = exportStepUp
      if (mfa?.enabled && !stepTicket) {
        if (!stepUpCode.trim()) {
          toast('需要动态码', '该账号已启用两步验证：导出前请在下方输入验证器动态码，再点击导出', 'error')
          return
        }
        const su = await post<{ ticket: string; expires_in: number }>(
          '/api/v1/auth/mfa/step-up', { code: stepUpCode.trim() })
        stepTicket = su.ticket
        setExportStepUp(su.ticket)
        setStepUpCode('')
      }
      const exportHeaders: Record<string, string> = {}
      if (stepTicket) exportHeaders['X-MFA-StepUp'] = stepTicket
      const ticket = await post<{
        token: string; expires_at: string; ttl_seconds: number
        encrypted?: boolean
        daily_limit: number; remaining: number
      }>('/api/v1/account/export', exportPass ? { passphrase: exportPass } : {},
        Object.keys(exportHeaders).length ? exportHeaders : undefined)
      const dlHeaders = exportPass ? { 'X-Export-Passphrase': exportPass } : undefined
      const pack = await get<{
        generated_at: string
        counts: Record<string, number>
        integrity?: { digest: string }
        data?: Record<string, unknown>
        envelope?: ExportEnvelope
      }>(`/api/v1/account/export/${ticket.token}`, dlHeaders)

      const stamp = (me?.id || 'user').slice(0, 20)
      const day = pack.generated_at.slice(0, 10)
      if (ticket.encrypted && pack.envelope) {
        // 保存到本地的就是加密信封：没有口令谁也打不开（包括拿到文件的第三方）。
        downloadBlob(new Blob([JSON.stringify(pack, null, 2)], { type: 'application/json;charset=utf-8' }),
          `live-platform-data-${stamp}-${day}.encrypted.json`)
        const plain = await decryptExport(pack.envelope, exportPass)
        if (plain == null) {
          // 加密成功但本地解不开（口令输错 / WebView 非安全上下文）：
          // 文件仍可用口令在外部工具解开，这里明确提示而不是静默。
          toast('已导出加密副本', '本地未能自动解密：请核对口令；WebView 明文环境（非 localhost）不支持 WebCrypto', 'error')
        } else {
          setDecrypted(plain)
          toast('已导出口令保护副本', '已用你的口令加密，并在本地验证口令正确')
        }
        setExported({
          at: pack.generated_at, digest: pack.envelope.plaintext_sha256 || '',
          counts: pack.counts || {}, remaining: ticket.remaining, dailyLimit: ticket.daily_limit,
        })
        return
      }

      const blob = new Blob([JSON.stringify(pack, null, 2)], { type: 'application/json;charset=utf-8' })
      downloadBlob(blob, `live-platform-data-${stamp}-${day}.json`)

      setDecrypted(null)
      setExported({
        at: pack.generated_at, digest: pack.integrity?.digest || '',
        counts: pack.counts || {}, remaining: ticket.remaining, dailyLimit: ticket.daily_limit,
      })
      toast('导出已完成', `凭据有效期 ${Math.round(ticket.ttl_seconds / 60)} 分钟，已一次性使用`)
    } catch (e) {
      const msg = (e as Error).message || ''
      if ((e as Error & { data?: { device_cooldown?: boolean } }).data?.device_cooldown || msg.includes('止损窗口')) {
        // v3.64 新设备冷却：被盗止损窗口，等冷却结束或换回常用设备，不是故障。
        toast('新设备暂时不能导出', msg, 'error')
      } else if (msg.includes('step-up') || msg.includes('两步验证')) {
        // 服务端 403（票据缺失 / 过期 / 换人）：清掉票据重新引导输入，而不是让用户卡死。
        setExportStepUp('')
        toast('需要重新验证动态码', msg, 'error')
      } else {
        toast('导出失败', msg, 'error')
      }
    } finally { setBusy('') }
  }

  const settled = orders.filter((o) => o.state === 'settled')
  const spentFen = settled.reduce((n, o) => n + o.amount_fen, 0)
  const refunded = orders.filter((o) => o.state === 'refunded').length
  const roleLabel = user?.role === 'admin' ? '平台管理员' : user?.role === 'provider' ? '主播端' : '用户端'
  const providerName = (id: string) => providers.find((p) => p.id === id)?.display_name || id.slice(0, 16)

  // ---------------- v3.50 账号注销（危险区） ----------------
  // 个保法的注销权 / 删除权：注册进来的路有多宽，离开的路就该有多宽。
  // 申请后进入冷静期（默认 72 小时），期间可凭三因子撤销；逾期匿名化。
  const [closeConfirm, setCloseConfirm] = useState('')
  const [closeAgree, setCloseAgree] = useState(false)
  const [closeStepUp, setCloseStepUp] = useState('')
  const [closeStepUpCode, setCloseStepUpCode] = useState('')

  async function doCloseAccount() {
    if (!closeAgree) {
      toast('请先勾选确认', '注销不可轻率：请阅读后果说明并勾选确认', 'error')
      return
    }
    setBusy('close')
    try {
      let stepTicket = closeStepUp
      if (mfa?.enabled && !stepTicket) {
        if (!closeStepUpCode.trim()) {
          toast('需要动态码', '该账号已启用两步验证：注销前请在下方输入验证器动态码，再点击申请注销', 'error')
          return
        }
        const su = await post<{ ticket: string }>('/api/v1/auth/mfa/step-up', { code: closeStepUpCode.trim() })
        stepTicket = su.ticket
        setCloseStepUp(su.ticket)
        setCloseStepUpCode('')
      }
      const headers: Record<string, string> = {}
      if (stepTicket) headers['X-MFA-StepUp'] = stepTicket
      await post('/api/v1/account/close', { confirm_phone: closeConfirm },
        Object.keys(headers).length ? headers : undefined)
      // 注销受理即全部 token 吊销：本机也失去登录态，回登录页。
      // 冷静期内反悔 → 登录页会就地带出撤销面板。
      auth.clear()
      setUser(null)
      navigate('/login')
      toast('注销已受理', '已进入冷静期：期间可重新登录并凭短信验证码撤销；逾期账号将匿名化', 'ok')
    } catch (e) {
      const msg = (e as Error).message || ''
      if (msg.includes('step-up') || msg.includes('两步验证')) {
        setCloseStepUp('')
        toast('需要重新验证动态码', msg, 'error')
      } else {
        toast('注销失败', msg, 'error')
      }
    } finally { setBusy('') }
  }

  return (
    <>
      <PageHead title="账户中心" desc="身份与角色、消费概览、我的收藏与个人数据导出"
        action={<button className="btn btn-sm" onClick={load}>刷新</button>} />
      <Notice>
        本页汇总与你本人相关的平台数据。预约不产生任何扣费，所有实际支付均为人民币直付订单并按实际时长结算；
        金币为单用途预付（不可提现/转让，余额可原路退现），平台不设用户提现。你可以随时导出本人数据副本。
      </Notice>

      <div className="grid grid-4 mt-16">
        <StatCard label="会话总数" value={sessions.length} foot={`已结束 ${sessions.filter((s) => s.state === 'ended').length}`} tone="blue" />
        <StatCard label="累计实付" value={fmtFen(spentFen)} foot={`${settled.length} 笔已结算`} tone="accent" />
        <StatCard label="我的预约" value={bookings.length} foot={`已确认 ${bookings.filter((b) => b.status === 'confirmed').length}`} tone="amber" />
        <StatCard label="收藏服务者" value={favorites.length} foot={`评价 ${reviews.length} 条`} />
      </div>

      <div className="grid grid-2 mt-24">
        <Card title="账户信息" note="角色与实名状态由服务端签发，前端无法自行提权">
          {!me ? <Empty text="正在加载账户信息…" /> : (
            <div className="table-wrap"><table><tbody>
              <tr><td>昵称</td><td><strong>{me.nickname}</strong></td></tr>
              <tr><td>手机号</td><td className="mono">{me.phone}</td></tr>
              <tr><td>账号 ID</td><td className="mono tiny">{me.id}</td></tr>
              <tr><td>角色</td><td><Badge text={roleLabel} tone={me.role === 'provider' ? 'badge-purple' : 'badge-info'} /></td></tr>
              <tr><td>实名认证</td><td><Badge text={stateName[me.kyc_status] || me.kyc_status} tone={stateBadge(me.kyc_status)} /></td></tr>
              <tr><td>成年人校验</td><td><Badge text={me.adult ? '已通过' : '未通过'} tone={me.adult ? 'badge-ok' : 'badge-danger'} /></td></tr>
              <tr><td>账号状态</td><td><Badge text={me.status === 'active' ? '正常' : me.status} tone={me.status === 'active' ? 'badge-ok' : 'badge-danger'} /></td></tr>
              <tr><td>注册时间</td><td>{fmtTime(me.created_at)}</td></tr>
            </tbody></table></div>
          )}
          <div className="small dim mt-16">
            {me?.role === 'user'
              ? '你可浏览开播场次、付费邀请连麦、预约时段、评价服务与发起申诉；用户端没有开播能力。'
              : me?.role === 'provider'
                ? '你可主动开播、发布可服务时段、处理预约与付费邀请；不能代用户开启摄像头。'
                : '管理端可复核资质、巡查开播、审核评价与复核申诉，所有动作写入审计链。'}
          </div>
        </Card>

        <Card title="消费与合规概览" note="复式流水只追加，不含充值/提现/返佣方向">
          <div className="table-wrap"><table><tbody>
            <tr><td>订单总数</td><td>{orders.length} 笔</td></tr>
            <tr><td>已结算</td><td>{settled.length} 笔 · {fmtFen(spentFen)}</td></tr>
            <tr><td>已退款</td><td>{refunded} 笔</td></tr>
            <tr><td>复式流水条目</td><td>{ledgerCount} 条</td></tr>
            <tr><td>会话被强制断流</td><td>{sessions.filter((s) => s.state === 'terminated').length} 次</td></tr>
            <tr><td>待复核申诉</td><td>{appeals.filter((a) => a.state === 'pending').length} 条</td></tr>
          </tbody></table></div>
          <div className="row mt-16">
            <button className="btn btn-sm" onClick={() => navigate('/bills')}>查看完整账单</button>
            <button className="btn btn-sm" onClick={() => navigate('/tickets')}>举报与申诉</button>
          </div>
        </Card>
      </div>

      <div className="grid grid-2 mt-16">
        <Card title="我的收藏" note="私有列表，不参与任何公开排序或推荐">
          {favorites.length === 0 ? <Empty text="尚未收藏服务者，可在服务大厅点击星标" /> : (
            <div className="table-wrap"><table>
              <thead><tr><th>服务者</th><th>类目</th><th>收藏时间</th><th /></tr></thead>
              <tbody>{favorites.map((f) => {
                const p = providers.find((x) => x.id === f.provider_id)
                return (
                  <tr key={f.id}>
                    <td>{p?.display_name || f.provider_id.slice(0, 16)}</td>
                    <td>{p ? (categoryName[p.category] || p.category) : '—'}</td>
                    <td className="tiny dim">{fmtTime(f.created_at)}</td>
                    <td><button className="btn btn-sm" disabled={!!busy} onClick={() => removeFav(f.id)}>取消收藏</button></td>
                  </tr>
                )
              })}</tbody>
            </table></div>
          )}
        </Card>

        <Card title="我的评价与申诉" note="评价经审核通过后公开；申诉由管理员人工复核">
          {reviews.length === 0 && appeals.length === 0 ? <Empty text="暂无评价或申诉记录" /> : (
            <div className="review-list">
              {reviews.slice(0, 4).map((r) => (
                <div className="review-item" key={r.id}>
                  <div className="spread">
                    <span className="stars-mini">{'★'.repeat(r.rating)}{'☆'.repeat(5 - r.rating)}</span>
                    <span>
                      <Badge text={stateName[r.state] || r.state} tone={stateBadge(r.state)} />
                      {r.state !== 'withdrawn' && (
                        <button className="btn btn-sm mt-8" style={{ marginLeft: 8 }}
                          disabled={busy === 'rv-' + r.id}
                          onClick={() => withdrawReview(r.id)}>
                          {busy === 'rv-' + r.id ? '删除中…' : '删除'}
                        </button>
                      )}
                    </span>
                  </div>
                  <div className="small mt-8">{r.comment || '（未填写文字评价）'}</div>
                </div>
              ))}
              {appeals.slice(0, 4).map((a) => (
                <div className="review-item" key={a.id}>
                  <div className="spread">
                    <span className="small">申诉 · 会话 {a.session_id.slice(0, 16)}</span>
                    <Badge text={appealStateName[a.state] || a.state} tone={stateBadge(a.state)} />
                  </div>
                  <div className="small mt-8 dim">{a.reason}</div>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>

      <Card title="修改密码" className="mt-16" note="v3.7：存量弱口令的自助升级路径；旧口令错误与登录共用失败计数与锁定">
        <div className="row">
          <div style={{ flex: 1 }}>
            <div className="field">
              <label>当前密码</label>
              <input type="password" value={oldPass} onChange={(e) => setOldPass(e.target.value)}
                placeholder="用于证明是你本人在操作" autoComplete="current-password" />
            </div>
            <div className="field mt-8">
              <label>新密码（≥ 8 位）</label>
              <input type="password" value={newPass} onChange={(e) => setNewPass(e.target.value)}
                placeholder="纯数字、键盘序列、常见弱词与含手机号的口令会被拒绝" autoComplete="new-password" />
            </div>
            <div className="tiny dim mt-8">
              新口令会在服务端做弱口令检查（常见弱口令库 / 纯数字 / 键盘顺手序列 / 弱词根 / 与手机号相关），
              错误的当前密码与登录失败共用同一套计数与锁定策略。修改成功后旧口令立即失效，
              <strong>其它设备上的旧登录态也会立即失效</strong>（v3.10 token 版本号吊销），
              本设备自动切换到新登录态。
            </div>
          </div>
          <button className="btn btn-primary" disabled={busy === 'pwd' || !oldPass || !newPass} onClick={doChangePassword}>
            {busy === 'pwd' ? '正在修改…' : '修改密码'}
          </button>
        </div>
      </Card>

      <Card title="两步验证（TOTP）" className="mt-16"
        note="v3.12：口令泄露之后还有第二道门；共享密钥与口令摘要同样信封加密落库，拖库也解不开">
        {recoveryCodes.length > 0 && (
          <div className="mb-16">
            <Notice tone="warn">
              恢复码<strong>只显示这一次</strong>，请立刻抄到离线位置（纸质 / 密码管理器）。
              每个码只能用一次，手机丢失时用它登录；全部用完后需停用再重新绑定才能生成新的。
            </Notice>
            <div className="mono small mt-8" style={{ lineHeight: 2, letterSpacing: '0.06em' }}>
              {recoveryCodes.map((c) => <div key={c}>{c}</div>)}
            </div>
            <label className="tiny dim mt-8" style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
              <input type="checkbox" checked={recoverySaved} onChange={(e) => setRecoverySaved(e.target.checked)} />
              我已离线保存这 {recoveryCodes.length} 个恢复码
            </label>
            <button className="btn btn-sm mt-8" disabled={!recoverySaved}
              onClick={() => { setRecoveryCodes([]); setRecoverySaved(false) }}>
              已保存，关闭
            </button>
          </div>
        )}

        {mfa?.enabled ? (
          <>
            <div className="row">
              <div className="small muted" style={{ flex: 1, lineHeight: 1.9 }}>
                已启用：登录时除口令外还需输入验证器 App 中的 6 位动态码，<strong>同一枚码只能用一次</strong>
                （截获后 30 秒内也无法重放）。<br />
                恢复码余量 <strong>{mfa.recovery_remaining}</strong> 个 —— {mfa.hint}
              </div>
              <Badge text="已启用" tone="ok" />
            </div>
            <div className="field mt-16">
              <label>停用：当前口令</label>
              <input type="password" value={mfaPass} onChange={(e) => setMfaPass(e.target.value)}
                placeholder="证明是你本人操作" autoComplete="current-password" />
            </div>
            <div className="field mt-8">
              <label>停用：动态码或恢复码</label>
              <input value={mfaCode} onChange={(e) => setMfaCode(e.target.value)}
                placeholder="6 位动态码，或 10 位恢复码" />
            </div>
            <button className="btn mt-8" onClick={disableMFA}
              disabled={busy === 'mfa-disable' || !mfaPass || !mfaCode}>
              {busy === 'mfa-disable' ? '停用中…' : '停用两步验证'}
            </button>
            <div className="tiny dim mt-8">
              停用是<strong>安全降级</strong>：必须同时给出当前口令与一个有效动态码（或恢复码），
              否则「token 被盗」就等于「攻击者可以自己关掉两步验证」。停用会让所有旧登录态立即失效。
            </div>
          </>
        ) : mfaSetup ? (
          <>
            <div className="field">
              <label>共享密钥（手动录入验证器 App）</label>
              <input readOnly value={mfaSetup.secret} className="mono"
                onFocus={(e) => e.currentTarget.select()} />
            </div>
            <div className="tiny dim mt-8">
              手机端可直接打开：
              <a href={mfaSetup.otpauth_uri}>在验证器 App 中打开</a>
              （支持 Google Authenticator / 1Password / Microsoft Authenticator 等，算法 SHA1、6 位、30 秒）
            </div>
            <div className="field mt-16">
              <label>确认动态码</label>
              <input value={mfaCode} onChange={(e) => setMfaCode(e.target.value)}
                placeholder="输入 App 里当前的 6 位码" inputMode="numeric" autoComplete="one-time-code" />
            </div>
            <div className="row mt-8">
              <button className="btn btn-primary" onClick={confirmMFA}
                disabled={busy === 'mfa-enable' || mfaCode.length < 6}>
                {busy === 'mfa-enable' ? '确认中…' : '确认并启用'}
              </button>
              <button className="btn" onClick={startMFA} disabled={busy === 'mfa-setup'}>
                重新生成密钥
              </button>
              <button className="btn" onClick={() => { setMfaSetup(null); setMfaCode('') }}>
                取消
              </button>
            </div>
            <div className="tiny dim mt-8">
              必须用一次正确动态码确认后才生效：否则「二维码扫不进 / 手机时钟不对」的用户会被自己锁在门外，
              而那时恢复码还没生成，等于没有出路。确认成功后会一次性展示 10 个恢复码。
            </div>
          </>
        ) : (
          <>
            <div className="row">
              <div className="small muted" style={{ flex: 1, lineHeight: 1.9 }}>
                口令可能被撞开、被复用、被钓鱼、被肩窥——这些都是「知道什么」这一层的失守。
                两步验证把「知道什么」与「有什么」拆开：即使口令泄露，没有你手机上的动态码也登不进来。
                {mfa?.required && <> 该账号角色<strong>被要求必须开启</strong>，未开启时业务接口会被网关拒绝。</>}
              </div>
              <button className="btn btn-primary" onClick={startMFA} disabled={busy === 'mfa-setup'}>
                {busy === 'mfa-setup' ? '生成中…' : '启用两步验证'}
              </button>
            </div>
            <div className="tiny dim mt-8">
              不依赖短信：短信通道会受可达性、成本与 SIM 劫持影响，而它是「忘记口令」的救济通道，
              不应同时充当第二因子。验证器 App 离线也能算码。
            </div>
          </>
        )}
      </Card>

      <Card title="最近登录网段" className="mt-16" note="v3.13：新网段登录会主动提醒你本人；只记录网段，不记录完整 IP">
        <div className="small muted" style={{ lineHeight: 1.9 }}>
          下面是你这个账号登录过的网络网段。<strong>出现一个你认不出的网段</strong>，往往意味着口令已经落到别人手里
          （钓鱼页、别处泄露后复用、被看到）——请立即<strong>修改密码</strong>并<strong>退出所有其它设备</strong>
          （下面两张卡里都有入口）；已开启两步验证的用户，也请确认验证器 App 没有被他人看到。
          网段而不是完整 IP：既能回答「是不是同一批来源」，又不至于把账户中心变成一份可定位到人的网络日志。
          {netPolicy && (
            <div className="tiny dim mt-8">
              同一账号 {netPolicy.alert_window} 内最多收到 {netPolicy.alert_limit} 条新网段提醒（防止通知被刷爆后被你忽略）；
              同一网段重复登录只累计次数，不会重复打扰。
              {netPolicy.retention_days && <> 网段记录仅保留最近 <strong>{netPolicy.retention_days} 天</strong>（个人信息的最短必要保存期限，到期自动清理）。</>}
            </div>
          )}
        </div>
        {loginNets === null ? (
          <div className="small dim mt-12">加载中…</div>
        ) : loginNets.length === 0 ? (
          <Empty text="还没有登录记录" />
        ) : (
          <div className="table-wrap mt-12"><table>
            <thead>
              <tr><th>网段</th><th>首次登录</th><th>最近登录</th><th>次数</th><th>提醒过</th></tr>
            </thead>
            <tbody>
              {loginNets.map((n) => (
                <tr key={n.net}>
                  <td className="mono">{n.net}</td>
                  <td>{fmtTime(n.first_seen_at)}</td>
                  <td>{fmtTime(n.last_seen_at)}</td>
                  <td>{n.login_count}</td>
                  <td>{n.alerted ? <Badge text="已提醒" tone="amber" /> : <span className="dim">—</span>}</td>
                </tr>
              ))}
            </tbody>
          </table></div>
        )}
      </Card>

      <Card title="登录设备管理" className="mt-16" note="v3.14：可以精确踢掉某一台设备；v3.10 的「退出所有设备」仍是一键兜底（token 版本号吊销全部旧凭证）；v3.53：已退出的设备记录仅保留最近 180 天（可配置），在线设备不受影响">
        {devices === null ? (
          <div className="small dim mt-12">加载中…</div>
        ) : devices.length === 0 ? (
          <Empty text="还没有设备记录" />
        ) : (
          <div className="table-wrap mt-12"><table>
            <thead>
              <tr><th>设备</th><th>网段</th><th>登录时间</th><th>最近活跃</th><th>状态</th><th></th></tr>
            </thead>
            <tbody>
              {devices.map((d) => (
                <tr key={d.sid} style={d.revoked ? { opacity: 0.55 } : undefined}>
                  <td>{d.device}{d.current && <> <Badge text="本机" tone="accent" /></>}</td>
                  <td className="mono">{d.net}</td>
                  <td>{fmtTime(d.created_at)}</td>
                  <td>{fmtTime(d.last_seen_at)}</td>
                  <td>{d.revoked ? <Badge text="已退出" /> : <Badge text="在线" tone="blue" />}</td>
                  <td>
                    {!d.revoked && !d.current && (
                      <button className="btn btn-sm" disabled={busy === 'dev-' + d.sid}
                        onClick={() => revokeDevice(d.sid)}>
                        {busy === 'dev-' + d.sid ? '移除中…' : '移除'}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table></div>
        )}
        <div className="row mt-16">
          <div className="small muted" style={{ flex: 1, lineHeight: 1.9 }}>
            如果可疑设备太多或拿不准，点这里即可让
            <strong>所有旧登录态立即失效</strong>，本设备会自动换成新的登录态继续使用。
            管理员封禁账号、修改密码时同样会作废全部旧登录态。
          </div>
          <button className="btn" disabled={busy === 'logout-all'} onClick={doLogoutAll}>
            {busy === 'logout-all' ? '处理中…' : '退出所有其它设备'}
          </button>
        </div>
      </Card>

      <Card title="通行密钥（passkey）" className="mt-16"
        note="v3.59：绑定后可用设备自带的指纹/面容/屏幕锁直接登录，免输口令。私钥不出设备、签名绑定本站域名——钓鱼站拿到签名也无法使用">
        {passkeys === null ? (
          <div className="small dim mt-12">加载中…</div>
        ) : (
          <>
            {passkeys.length === 0 ? (
              <Empty text="还没有绑定通行密钥；绑定后可在登录页免口令一键登录" />
            ) : (
              <div className="table-wrap mt-12"><table>
                <thead>
                  <tr><th>名称</th><th>绑定时间</th><th></th></tr>
                </thead>
                <tbody>
                  {passkeys.map((p) => (
                    <tr key={p.id}>
                      <td>{p.name}</td>
                      <td>{fmtTime(p.created_at)}</td>
                      <td>
                        <button className="btn btn-sm" disabled={busy === 'wa-' + p.id}
                          onClick={() => removePasskey(p.id, p.name)}>
                          {busy === 'wa-' + p.id ? '移除中…' : '移除'}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table></div>
            )}
            {passkeySupported() ? (
              <div className="mt-16">
                {waNeedStepUp && (
                  <div className="field">
                    <label>验证器动态码（两步验证账号绑定前需先验一次）</label>
                    <input value={waStepUpCode} onChange={(e) => setWaStepUpCode(e.target.value)}
                      placeholder="6 位动态码" inputMode="numeric" autoComplete="one-time-code" />
                  </div>
                )}
                <div className="row">
                  <input value={passkeyName} onChange={(e) => setPasskeyName(e.target.value)}
                    placeholder="给这把密钥起个名字（如「iPhone 主力机」）" style={{ flex: 1 }} />
                  <button className="btn btn-primary" disabled={busy === 'wa-bind'} onClick={bindPasskey}>
                    {busy === 'wa-bind' ? '请在设备上完成验证…' : '绑定新通行密钥'}
                  </button>
                </div>
              </div>
            ) : (
              <div className="tiny dim mt-8">当前浏览器不支持通行密钥（WebAuthn），可改用 Chrome / Edge / Safari 等现代浏览器。</div>
            )}
            <div className="tiny dim mt-8">
              通行密钥替代口令，但<strong>不豁免</strong>敏感操作的二次验证（导出数据等仍要求新鲜度）；
              启用两步验证的账号，口令登录路径仍按既有规则走。移除会立即生效并通知你本人。
            </div>
          </>
        )}
      </Card>

      <Card title="应急冻结（被盗止损）" className="mt-16"
        note="v3.60：收到「非本人登录」通知、判断账号可能被盗时的一键熔断——冻结后全部登录立即失效、金币消费与服务接单全部拦截">
        {emgOpen ? (
          <>
            <Notice>
              冻结是<strong>保护性、可逆</strong>的操作：错冻结的代价是几分钟的服务中断（三因子解冻），
              不冻结的代价可能是资金与数据损失。为防止浏览器中被劫持的会话触发冻结骚扰，
              请重新输入<strong>注册手机号与登录口令</strong>确认。
            </Notice>
            <div className="field mt-8">
              <label>注册手机号</label>
              <input value={emgPhone} onChange={(e) => setEmgPhone(e.target.value)} placeholder="11 位手机号" />
            </div>
            <div className="field">
              <label>登录口令</label>
              <input type="password" value={emgPass} onChange={(e) => setEmgPass(e.target.value)}
                placeholder="当前登录口令" />
            </div>
            <div className="row">
              <button className="btn btn-primary" style={{ flex: 1 }} disabled={busy === 'emg-freeze' || emgPhone.length < 11 || emgPass.length < 8}
                onClick={doEmergencyFreeze}>
                {busy === 'emg-freeze' ? '处理中…' : '确认应急冻结（立即生效）'}
              </button>
              <button className="btn" disabled={busy === 'emg-freeze'} onClick={() => setEmgOpen(false)}>取消</button>
            </div>
          </>
        ) : (
          <>
            <div className="small muted" style={{ lineHeight: 1.9 }}>
              冻结后：全部设备登录态立即作废（含通行密钥与两步验证会话）、网关拦截一切带身份的请求、
              即时匹配与接单被服务端拒绝。解冻凭手机号、口令与短信验证码三因子，在登录页完成，
              解冻后重新登录即可。冻结与解冻都会写入审计链并通知你本人。
            </div>
            <button className="btn mt-12" disabled={busy === 'emg-freeze'} onClick={() => setEmgOpen(true)}>
              一键应急冻结账号
            </button>
          </>
        )}
      </Card>

      <Card title="安全活动时间线" className="mt-16"
        note="v3.51：发生在你账号上的安全事件——改密、两步验证、设备吊销、注销申请——都在这里可查（数据主体透明权）">
        {secEvents === null ? (
          <div className="small dim mt-12">加载中…</div>
        ) : secEvents.length === 0 ? (
          <Empty text="还没有安全事件记录" />
        ) : (
          <div className="table-wrap mt-12"><table>
            <thead>
              <tr><th>时间</th><th>事件</th><th>详情</th></tr>
            </thead>
            <tbody>
              {secEvents.map((ev) => (
                <tr key={ev.id}>
                  <td className="tiny dim" style={{ whiteSpace: 'nowrap' }}>{fmtTime(ev.created_at)}</td>
                  <td><strong>{securityEventName[ev.action.replace(/\./g, '_')] || ev.action}</strong></td>
                  <td className="tiny dim mono" style={{ wordBreak: 'break-all' }}>{ev.payload || '—'}</td>
                </tr>
              ))}
            </tbody>
          </table></div>
        )}
        <div className="tiny dim mt-8">
          记录来自平台审计哈希链（只读、不可篡改、不可删除）：包含<strong>你本人执行的</strong>与<strong>执行在你账号上的</strong>
          安全动作——例如管理员停用两步验证这类操作也会如实显示。登录成功本身不在此列（详见上方「最近登录网段」）；
          完整数据副本走「个人数据导出」。若看到你不认识的事件，请立即修改密码并退出所有其它设备。
        </div>
      </Card>

      <NotificationPreferences />

      <Card title="个人数据导出" className="mt-16" note="数据可携带：服务端签发一次性凭据，聚合本人账户、订单、会话、预约、评价、收藏与申诉记录">
        <div className="row">
          <div className="small muted" style={{ flex: 1, lineHeight: 1.9 }}>
            导出为 JSON 文件，仅包含与你本人相关的业务数据，<strong>不含密码、密码盐、证件号码、会话音视频内容或任何第三方信息</strong>。
            平台不保存可回放的私密录屏，因此导出中没有媒体文件。
            <div className="field mt-8">
              <label>导出口令（可选，≥ 8 位）</label>
              <input type="password" value={exportPass} onChange={(e) => setExportPass(e.target.value)}
                placeholder="留空则导出明文 JSON；填写则文件以 AES-256-GCM 加密" autoComplete="new-password" />
            </div>
            {mfa?.enabled && (
              <div className="field mt-8">
                {exportStepUp ? (
                  <div className="small">
                    <span className="muted">已通过两步验证（票据 10 分钟内有效）</span>{' '}
                    <button className="btn btn-sm" onClick={() => { setExportStepUp(''); setStepUpCode('') }}>重新验证</button>
                  </div>
                ) : (
                  <>
                    <label>验证器动态码（导出前需二次验证）</label>
                    <input value={stepUpCode} onChange={(e) => setStepUpCode(e.target.value)}
                      placeholder="6 位动态码" inputMode="numeric" autoComplete="one-time-code" />
                  </>
                )}
              </div>
            )}
            <div className="tiny dim">
              每次导出由服务端签发一枚 <strong>10 分钟有效、一次性使用、绑定本人</strong> 的凭据；
              申领与换取都会写入哈希审计链，便于事后追溯。同一账号 24 小时内最多申领 3 次。
              设置口令后，文件离开平台任何环节都不再是明文：口令不存服务器（只存校验值），
              服务端无法在你未提供口令时解出内容；下载时会在本地自动解密一次以核对口令。
            </div>
          </div>
          <button className="btn btn-primary" disabled={busy === 'export'} onClick={exportData}>
            {busy === 'export' ? '正在生成…' : '导出我的数据'}
          </button>
        </div>
        {exported && (
          <div className="tiny mt-16" style={{ lineHeight: 1.9 }}>
            <div>
              最近一次导出：{fmtTime(exported.at)} · 订单 {exported.counts.orders ?? 0} / 流水 {exported.counts.ledger ?? 0}
              {' '}/ 会话 {exported.counts.sessions ?? 0} / 评价 {exported.counts.reviews ?? 0}
              {' '}/ 预约 {exported.counts.bookings ?? 0} / 收藏 {exported.counts.favorites ?? 0} / 申诉 {exported.counts.appeals ?? 0} 条
            </div>
            <div className="dim">
              内容摘要 sha256：<span className="mono">{exported.digest.slice(0, 32)}…</span>
              {' '}· 本窗口内剩余申领次数 {exported.remaining}/{exported.dailyLimit}
            </div>
          </div>
        )}
        <div className="tiny dim mt-16">
          最近预约状态：{bookings.slice(0, 3).map((b) => bookingStateName[b.status] || b.status).join(' · ') || '暂无预约'}
        </div>
      </Card>

      {me && me.role !== 'admin' && (
        <Card title="注销账号（危险区）" className="mt-16"
          note="v3.50：个人信息保护法的删除权 / 注销权——注册进来的路有多宽，离开的路就该有多宽">
          <Notice tone="warn">
            注销后果：<strong>进入冷静期（默认 72 小时）后，账号将被匿名化且不可恢复</strong>。
            昵称与手机号将被清除、两步验证配置作废、全部登录态立即失效；因法律法规要求而保留的交易与审计记录
            将按既定保存期继续留存（记录会被去标识化，不再关联到可识别的身份）。
            冷静期内可重新登录并凭短信验证码<strong>撤销注销</strong>。
          </Notice>
          <div className="row mt-16">
            <div style={{ flex: 1 }}>
              <div className="field">
                <label>输入完整手机号以确认注销</label>
                <input value={closeConfirm} onChange={(e) => setCloseConfirm(e.target.value)}
                  placeholder={me.phone} autoComplete="off" />
              </div>
              {mfa?.enabled && (
                <div className="field mt-8">
                  {closeStepUp ? (
                    <div className="small">
                      <span className="muted">已通过两步验证（票据 10 分钟内有效）</span>{' '}
                      <button className="btn btn-sm" onClick={() => { setCloseStepUp(''); setCloseStepUpCode('') }}>重新验证</button>
                    </div>
                  ) : (
                    <>
                      <label>验证器动态码（注销前需二次验证）</label>
                      <input value={closeStepUpCode} onChange={(e) => setCloseStepUpCode(e.target.value)}
                        placeholder="6 位动态码" inputMode="numeric" autoComplete="one-time-code" />
                    </>
                  )}
                </div>
              )}
              <label className="tiny dim mt-8" style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                <input type="checkbox" checked={closeAgree} onChange={(e) => setCloseAgree(e.target.checked)} />
                我已了解注销后果：冷静期结束将匿名化且不可恢复
              </label>
              <div className="tiny dim mt-8">
                申请受理后本设备立即退出登录；管理员账号不提供自助注销（平台治理密钥不归个人处置）。
                交易账单、会话审计等依法保留的记录由平台按保存期继续管理，不再对外展示。
              </div>
            </div>
            <button className="btn" disabled={busy === 'close' || closeConfirm !== me.phone || !closeAgree}
              onClick={doCloseAccount}>
              {busy === 'close' ? '提交中…' : '申请注销账号'}
            </button>
          </div>
        </Card>
      )}
    </>
  )
}
