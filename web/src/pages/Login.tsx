import { useEffect, useState } from 'react'
import { post, auth, homeFor } from '../api/client'
import type { User } from '../api/client'
import { loginWithPasskey, passkeySupported } from '../api/webauthn'
import { useApp } from '../context'
import { Notice } from '../components/ui'
import KycModal from '../components/KycModal'

export default function Login() {
  const { setUser, navigate, toast } = useApp()
  const [tab, setTab] = useState<'login' | 'register' | 'reset'>('login')
  const [phone, setPhone] = useState('')
  const [password, setPassword] = useState('')
  const [nickname, setNickname] = useState('')
  const [busy, setBusy] = useState(false)
  const [kycOpen, setKycOpen] = useState(false)
  // v3.8 忘记密码：短信验证码两步（申领 → 校验并设新口令）。
  const [resetCode, setResetCode] = useState('')
  const [resetPass, setResetPass] = useState('')
  const [cooldown, setCooldown] = useState(0)
  // v3.12 两步验证：口令正确只换来一枚 5 分钟的一次性 ticket，还要一个动态码。
  // 单输入框同时接受 6 位动态码与恢复码（长度/连字符自动区分），少一个选择就少一次犹豫。
  const [mfaTicket, setMfaTicket] = useState('')
  const [mfaCode, setMfaCode] = useState('')
  // v3.43 MFA 死锁兜底：恢复码用尽 / 验证器丢失时，凭手机验证码重置恢复码。
  const [mfaRecOpen, setMfaRecOpen] = useState(false)
  const [mfaRecCode, setMfaRecCode] = useState('')
  const [mfaRecCodes, setMfaRecCodes] = useState<string[]>([])
  // v3.50 注销冷静期：登录 403 带出 account_closing 标记时，就地展开撤销通道
  // （手机号 + 口令 + 短信验证码三因子）——冷静期是给反悔用的，不是给断联用的。
  const [closingOpen, setClosingOpen] = useState(false)
  const [closeCode, setCloseCode] = useState('')
  // v3.52 登录锁定：登录 429 时就地展开自助解锁面板（三因子提前解锁，
  // 不强制换密）——锁定的代价止于「再验一次身份」。
  const [lockedOpen, setLockedOpen] = useState(false)
  const [unlockCode, setUnlockCode] = useState('')
  // v3.60 应急冻结：登录 403 带 frozen 标记时展开解冻面板（三因子）；
  // 以及「怀疑被盗」时的一键冻结入口（手机号+口令，熔断要快）。
  const [frozenOpen, setFrozenOpen] = useState(false)
  const [freezeOpen, setFreezeOpen] = useState(false)
  const [unfreezeCode, setUnfreezeCode] = useState('')

  // 「获取验证码」按钮的倒计时（服务端另有 60s 冷却与 5 次/日限额，前端只是提示）。
  useEffect(() => {
    if (cooldown <= 0) return
    const t = setTimeout(() => setCooldown(cooldown - 1), 1000)
    return () => clearTimeout(t)
  }, [cooldown])

  async function sendResetCode() {
    try {
      const out = await post<{ sent: boolean; retry_after?: number }>('/api/v1/auth/password-reset/request', { phone })
      if (out.retry_after) {
        setCooldown(out.retry_after)
        toast('稍后再试', `同一手机号 ${out.retry_after} 秒后可重新获取验证码`, 'error')
      } else {
        setCooldown(60)
        toast('验证码已发送', '5 分钟内有效；未收到请检查号码或稍后重试')
      }
    } catch (e) {
      toast('发送失败', (e as Error).message, 'error')
    }
  }

  async function submitReset() {
    setBusy(true)
    try {
      await post('/api/v1/auth/password-reset/confirm', { phone, code: resetCode, new_password: resetPass })
      setPassword(resetPass)
      setResetCode('')
      setResetPass('')
      setTab('login')
      toast('密码已重置', '请使用新密码登录；失败锁定已一并解除')
    } catch (e) {
      toast('重置失败', (e as Error).message, 'error')
    } finally {
      setBusy(false)
    }
  }

  async function finish(token: string, user: User) {
    auth.save(token, user)
    setUser(user)
    if (user.kyc_status !== 'verified') {
      setKycOpen(true)
      toast('请先完成实名认证', '成年人与实名校验通过后才可发起连线', 'ok')
    } else {
      toast('登录成功', '欢迎回来，' + user.nickname + ' · ' + (user.role === 'provider' ? '主播端' : user.role === 'admin' ? '管理端' : '用户端'))
      navigate(homeFor(user))
    }
  }

  async function submit() {
    setBusy(true)
    try {
      const path = tab === 'login' ? '/api/v1/auth/login' : '/api/v1/auth/register'
      const body = tab === 'login' ? { phone, password } : { phone, password, nickname }
      const data = await post<{
        token?: string; user?: User
        mfa_required?: boolean; ticket?: string; mfa_setup_required?: boolean
      }>(path, body)
      // v3.12：已绑定两步验证的账号，这里拿不到 token，只有一枚短时 ticket。
      // 响应里没有 token 是服务端刻意的（否则第二因子可以整段跳过）。
      if (data.mfa_required && data.ticket) {
        setMfaTicket(data.ticket)
        setMfaCode('')
        toast('需要两步验证', '请输入验证器 App 中的 6 位动态码；手机不在身边可用恢复码')
        return
      }
      if (data.mfa_setup_required) {
        // 被强制两步验证的角色：能登录，但业务接口在绑定完成前会被网关拦住。
        toast('该角色要求两步验证', '已登录，请先在「账户安全」完成绑定，否则业务接口会被拒绝', 'error')
      }
      await finish(data.token as string, data.user as User)
    } catch (e) {
      const d = (e as Error & { data?: { account_closing?: boolean }; status?: number }).data || {}
      if (d.account_closing) {
        // v3.50：账号在注销冷静期——给出撤销通道而不是一句冷冰冰的拒绝。
        setClosingOpen(true)
        toast('账号处于注销冷静期', '可凭短信验证码撤销注销并恢复账号；冷静期结束后将匿名化且无法恢复', 'error')
      } else if ((e as Error & { status?: number }).status === 429) {
        // v3.52：登录锁定——就地展开自助解锁通道，正常用户不必干等锁定期。
        setLockedOpen(true)
        toast('账号已临时锁定', '若这是你本人的操作失误，可凭短信验证码提前解锁；无法核实身份的尝试请等待锁定期结束', 'error')
      } else if ((e as Error & { data?: { frozen?: boolean } }).data?.frozen) {
        // v3.60：应急冻结——就地展开三因子解冻面板，解冻后自动重新登录。
        setFrozenOpen(true)
        toast('账号处于应急冻结', '全部登录已失效；确为本人操作可凭短信验证码解冻', 'error')
      } else {
        toast('操作失败', (e as Error).message, 'error')
      }
    } finally {
      setBusy(false)
    }
  }

  // v3.59 通行密钥登录：绑定过 passkey 的账号可免输口令（私钥不出设备，
  // 防实时钓鱼）。绑定操作在「账户中心 → 账户安全」。
  async function submitPasskey() {
    if (phone.length < 11) {
      toast('请先填写手机号', '通行密钥按账号下发质询，需要你的注册手机号', 'error')
      return
    }
    setBusy(true)
    try {
      const data = await loginWithPasskey(phone)
      await finish(data.token, data.user)
    } catch (e) {
      toast('通行密钥登录失败', (e as Error).message, 'error')
    } finally {
      setBusy(false)
    }
  }

  // v3.60 应急冻结（熔断要快）：手机号 + 口令一步完成。冻结是保护性、可逆的
  // 操作——错冻结的代价是服务暂时中断，不冻结的代价是资金与数据损失。
  async function doEmergencyFreeze() {
    if (phone.length < 11 || password.length < 8) {
      toast('请先填写手机号与口令', '应急冻结需要手机号与登录口令双因子确认', 'error')
      return
    }
    if (!window.confirm('确定应急冻结该账号吗？全部登录将立即失效、消费与接单被拦截；解冻需短信验证码三因子验证。')) return
    setBusy(true)
    try {
      await post('/api/v1/auth/emergency/freeze', { phone, password })
      toast('账号已应急冻结', '全部登录态已作废；解冻请用下方解冻面板（手机号 + 口令 + 短信验证码）', 'ok')
      setFreezeOpen(false)
      setFrozenOpen(true)
    } catch (e) {
      toast('冻结失败', (e as Error).message, 'error')
    } finally {
      setBusy(false)
    }
  }

  // v3.60 解冻第一步：手机号 + 口令申领验证码（未冻结时服务端不投递）。
  async function sendUnfreezeCode() {
    try {
      const out = await post<{ sent: boolean; frozen: boolean; retry_after?: number }>(
        '/api/v1/auth/emergency/unfreeze/request', { phone, password })
      if (out.retry_after) {
        setCooldown(out.retry_after)
        toast('稍后再试', `同一手机号 ${out.retry_after} 秒后可重新获取验证码`, 'error')
      } else if (!out.frozen) {
        toast('账号未冻结', '账号当前没有处于应急冻结状态，直接登录即可', 'ok')
      } else {
        setCooldown(60)
        toast('验证码已发送', '5 分钟内有效；输入后即可解除冻结')
      }
    } catch (e) {
      toast('发送失败', (e as Error).message, 'error')
    }
  }

  // v3.60 解冻第二步：三因子确认后自动重新登录（解冻会吊销冻结期间的一切凭证）。
  async function submitUnfreeze() {
    setBusy(true)
    try {
      await post('/api/v1/auth/emergency/unfreeze/confirm', { phone, password, code: unfreezeCode })
      setFrozenOpen(false)
      setUnfreezeCode('')
      toast('应急冻结已解除', '正在为你重新登录；若冻结不是你的操作，请立即修改密码', 'ok')
      await submit()
    } catch (e) {
      toast('解冻失败', (e as Error).message, 'error')
    } finally {
      setBusy(false)
    }
  }

  // v3.50 注销撤销第一步：手机号 + 口令申领短信验证码（与忘记密码同构的防探测口径）。
  async function sendCloseCancelCode() {
    try {
      await post('/api/v1/auth/account-close/code', { phone, password })
      setCooldown(60)
      toast('验证码已发送', '若账号确实处于注销冷静期，验证码已发送；5 分钟内有效')
    } catch (e) {
      toast('发送失败', (e as Error).message, 'error')
    }
  }

  // v3.50 注销撤销第二步：三因子校验通过后账号恢复 active，直接用当前口令重新登录。
  async function submitCloseCancel() {
    setBusy(true)
    try {
      await post('/api/v1/auth/account-close/cancel', { phone, password, code: closeCode })
      setClosingOpen(false)
      setCloseCode('')
      toast('注销已撤销', '账号已恢复正常，正在为你重新登录', 'ok')
      await submit()
    } catch (e) {
      toast('撤销失败', (e as Error).message, 'error')
    } finally {
      setBusy(false)
    }
  }

  // v3.52 解锁第一步：手机号 + 口令申领验证码（未锁定时服务端不投递）。
  async function sendGuardUnlockCode() {
    try {
      const out = await post<{ sent: boolean; locked: boolean; retry_after?: number }>(
        '/api/v1/auth/guard/unlock/request', { phone, password })
      if (out.retry_after) {
        setCooldown(out.retry_after)
        toast('稍后再试', `同一手机号 ${out.retry_after} 秒后可重新获取验证码`, 'error')
      } else if (!out.locked) {
        toast('账号未锁定', '账号当前没有登录锁定，直接登录即可', 'ok')
      } else {
        setCooldown(60)
        toast('验证码已发送', '5 分钟内有效；输入后即可提前解锁，无需等待锁定期结束')
      }
    } catch (e) {
      toast('发送失败', (e as Error).message, 'error')
    }
  }

  // v3.52 解锁第二步：三因子确认后锁定解除（口令不换、凭证不轮换），直接重新登录。
  async function submitGuardUnlock() {
    setBusy(true)
    try {
      await post('/api/v1/auth/guard/unlock/confirm', { phone, password, code: unlockCode })
      setLockedOpen(false)
      setUnlockCode('')
      toast('锁定已解除', '正在为你重新登录', 'ok')
      await submit()
    } catch (e) {
      toast('解锁失败', (e as Error).message, 'error')
    } finally {
      setBusy(false)
    }
  }

  async function submitMFA() {
    setBusy(true)
    try {
      // 恢复码形如 ABCDE-FGHJK（10 位 + 连字符）；6 位纯数字才是动态码。
      const compact = mfaCode.replace(/[^0-9A-Za-z]/g, '')
      const body = compact.length >= 10
        ? { ticket: mfaTicket, recovery_code: mfaCode }
        : { ticket: mfaTicket, code: mfaCode }
      const data = await post<{ token: string; user: User; recovery_used: boolean; recovery_remaining: number }>(
        '/api/v1/auth/mfa/verify', body)
      setMfaTicket('')
      setMfaCode('')
      if (data.recovery_used) {
        toast('已用恢复码登录', `该恢复码已作废，还剩 ${data.recovery_remaining} 个；建议尽快重新生成`)
      }
      await finish(data.token, data.user)
    } catch (e) {
      toast('验证失败', (e as Error).message, 'error')
    } finally {
      setBusy(false)
    }
  }

  // v3.43：MFA 死锁兜底——恢复码用尽 / 验证器设备丢失时的自助恢复。
  // 文案明确「旧恢复码全部作废、mock 通道不代表真实短信」与安全权衡。
  async function sendMFARecCode() {
    try {
      const out = await post<{ sent: boolean; retry_after?: number }>('/api/v1/auth/mfa/recovery-request', { phone })
      if (out.retry_after) {
        setCooldown(out.retry_after)
        toast('稍后再试', `同一手机号 ${out.retry_after} 秒后可重新获取验证码`, 'error')
      } else {
        setCooldown(60)
        toast('验证码已发送', '5 分钟内有效；若账号未开启两步验证，此码不会被受理')
      }
    } catch (e) {
      toast('发送失败', (e as Error).message, 'error')
    }
  }

  async function submitMFARec() {
    setBusy(true)
    try {
      const out = await post<{ reset: boolean; recovery_codes: string[]; next_step: string }>(
        '/api/v1/auth/mfa/recovery-confirm', { phone, code: mfaRecCode })
      setMfaRecCodes(out.recovery_codes || [])
      setMfaRecCode('')
      toast('恢复码已重置', '旧恢复码已全部作废；请立即离线保存新码')
    } catch (e) {
      toast('恢复失败', (e as Error).message, 'error')
    } finally {
      setBusy(false)
    }
  }

  function closeKyc() {
    setKycOpen(false)
    const u = auth.user()
    if (u) navigate(homeFor(u))
  }

  return (
    <div className="login-wrap">
      <div className="login-hero">
        <div className="brand" style={{ padding: 0 }}>
          <div className="brand-mark">连</div>
          <div>
            <div className="brand-name">连线平台</div>
            <div className="brand-sub">合规一对一音视频服务</div>
          </div>
        </div>
        <h1 className="hero-title">专业服务，<br />每一次连线都可审计</h1>
        <p className="hero-desc">
          面向穿搭顾问与情感倾听/关系咨询的一对一实时音视频平台。以专业资质为核心，按服务时长直付结算，
          全量内容抽检与强制合规闸门贯穿每一次会话。
        </p>
        {/* v3.73：APP 下载二维码——主页左侧平台描述下方。图片由网关同源 /qr.png 提供
            （web/public/qr.png），内容指向 nginx 的 /app-download/ 下载页而非直链 APK，
            微信内置浏览器打不开 APK 时仍可引导用户跳系统浏览器。 */}
        <div className="mt-24" style={{ display: 'flex', alignItems: 'center', gap: 16 }}>
          <img src="/qr.png" alt="连线 APP 下载二维码" width="132" height="132"
            style={{ borderRadius: 10, background: '#fff', flex: 'none' }} />
          <div>
            <div style={{ fontWeight: 600 }}>手机扫码下载「连线」APP</div>
            <div className="tiny dim mt-8">Android v1.4.0 · 也可在浏览器打开
              <a href="http://82.156.54.232/app-download/" target="_blank" rel="noopener noreferrer"
                style={{ color: 'var(--brand)', marginLeft: 4 }}>82.156.54.232/app-download</a></div>
            <div className="tiny dim mt-8">安装时如提示「未知来源」请允许本次安装；微信内若无法直接下载，
              请点右上角菜单「在浏览器中打开」。</div>
          </div>
        </div>
        <div className="hero-points">
          <div className="hero-point"><span className="hero-num">1</span><span>实名与成年人准入；服务者资质人工审核，未通过不可上线</span></div>
          <div className="hero-point"><span className="hero-num">2</span><span>建会话前置风控：黑名单、频次、单笔与单日消费上限</span></div>
          <div className="hero-point"><span className="hero-num">3</span><span>全量内容抽检，命中违规立即断流，证据哈希链与操作审计留痕</span></div>
          <div className="hero-point"><span className="hero-num">4</span><span>金币为单用途预付（1 元 = 10 金币，余额可退），不设提现、抽奖、返佣与消费排行</span></div>
          <div className="hero-point"><span className="hero-num">5</span><span>用户端 / 主播端严格分离：仅主播可开播，用户付费邀请后自选是否开启本地摄像头</span></div>
        </div>
        <div className="mt-24">
          <Notice>
            本平台不提供私密陪伴、博彩抽奖、虚拟币提现/转让、邀请返现或可回放的私密录屏功能。详细边界见「合规说明」。
          </Notice>
        </div>
      </div>

      <div className="login-panel">
        <div className="login-box">
          <h2 className="page-title">账号登录</h2>
          <p className="page-desc mb-16">没有账号？切换到「注册」，用手机号验证码完成注册与实名</p>
          {mfaTicket ? (
            <div className="mt-8">
              <div className="mb-16">
                <Notice>
                  口令已验证，但<strong>还没有登录态</strong>：请输入验证器 App 中的 6 位动态码完成第二步。
                  手机不在身边时可直接输入一枚恢复码（形如 <span className="mono">ABCDE-FGHJK</span>，用后作废）。
                </Notice>
              </div>
              <div className="field">
                <label>动态码 / 恢复码</label>
                <input value={mfaCode} onChange={(e) => setMfaCode(e.target.value)}
                  placeholder="6 位数字，或 10 位恢复码"
                  autoFocus inputMode="numeric" autoComplete="one-time-code"
                  onKeyDown={(e) => e.key === 'Enter' && submitMFA()} />
              </div>
              <button className="btn btn-primary btn-block" onClick={submitMFA} disabled={busy || !mfaCode}>
                {busy ? '验证中…' : '验证并登录'}
              </button>
              <button className="btn btn-block mt-8" disabled={busy}
                onClick={() => { setMfaTicket(''); setMfaCode('') }}>
                返回重新输入口令
              </button>
              {mfaRecCodes.length === 0 && (
                <button className="btn btn-block mt-8" onClick={() => setMfaRecOpen(!mfaRecOpen)}>
                  {mfaRecOpen ? '收起恢复面板' : '恢复码用尽 / 验证器丢失？'}
                </button>
              )}
              {mfaRecOpen && mfaRecCodes.length === 0 && (
                <div className="mt-8">
                  <Notice>
                    凭<strong>本账号注册手机号</strong>的短信验证码重置恢复码。旧恢复码将<strong>全部作废</strong>；
                    重置会立即通知本人并写入审计。短信强度低于验证器——恢复成功后请尽快重新绑定验证器。
                  </Notice>
                  <div className="field mt-16">
                    <label>注册手机号</label>
                    <input value={phone} onChange={(e) => setPhone(e.target.value)} placeholder="11 位手机号" />
                  </div>
                  <div className="field">
                    <label>短信验证码</label>
                    <div className="row">
                      <input value={mfaRecCode} onChange={(e) => setMfaRecCode(e.target.value)}
                        placeholder="6 位验证码" style={{ flex: 1 }} inputMode="numeric" />
                      <button className="btn btn-sm" disabled={cooldown > 0 || phone.length < 11} onClick={sendMFARecCode}>
                        {cooldown > 0 ? `${cooldown}s 后重发` : '获取验证码'}
                      </button>
                    </div>
                  </div>
                  <button className="btn btn-primary btn-block" onClick={submitMFARec}
                    disabled={busy || !mfaRecCode || phone.length < 11}>
                    {busy ? '处理中…' : '重置恢复码'}
                  </button>
                </div>
              )}
              {mfaRecCodes.length > 0 && (
                <div className="mt-8">
                  <Notice>
                    <strong>新恢复码只显示这一次</strong>，请立即离线保存（截图不算离线）。
                    旧恢复码已全部作废。用任意一枚新码完成上方登录后，请尽快重新绑定验证器。
                  </Notice>
                  <div className="mono" style={{ lineHeight: 2, marginTop: 8 }}>
                    {mfaRecCodes.map((c) => <div key={c}>{c}</div>)}
                  </div>
                </div>
              )}
              <div className="tiny dim mt-8">
                验证会话 5 分钟内有效，且同一枚动态码只能用一次（防止截获后重放）。
                连续输错 5 次会与口令错误共用同一份计数并临时锁定——这也是为什么错码不能当"再试一次"。
              </div>
            </div>
          ) : (
            <>
          <div className="tabs">
            <div className={'tab ' + (tab === 'login' ? 'active' : '')} onClick={() => setTab('login')}>登录</div>
            <div className={'tab ' + (tab === 'register' ? 'active' : '')} onClick={() => setTab('register')}>注册</div>
            <div className={'tab ' + (tab === 'reset' ? 'active' : '')} onClick={() => setTab('reset')}>忘记密码</div>
          </div>
          {tab === 'register' && (
            <div className="field">
              <label>昵称</label>
              <input value={nickname} onChange={(e) => setNickname(e.target.value)} placeholder="选填" />
            </div>
          )}
          <div className="field">
            <label>手机号</label>
            <input value={phone} onChange={(e) => setPhone(e.target.value)} placeholder="11 位手机号" />
          </div>
          {tab === 'reset' ? (
            <>
              <div className="field">
                <label>短信验证码</label>
                <div className="row">
                  <input value={resetCode} onChange={(e) => setResetCode(e.target.value)}
                    placeholder="6 位验证码" style={{ flex: 1 }} />
                  <button className="btn btn-sm" disabled={cooldown > 0} onClick={sendResetCode}>
                    {cooldown > 0 ? `${cooldown}s 后重发` : '获取验证码'}
                  </button>
                </div>
              </div>
              <div className="field">
                <label>新密码（≥ 8 位）</label>
                <input type="password" value={resetPass} onChange={(e) => setResetPass(e.target.value)}
                  placeholder="纯数字、键盘序列与常见弱词会被拒绝" autoComplete="new-password" />
              </div>
              <button className="btn btn-primary btn-block" onClick={submitReset}
                disabled={busy || !resetCode || !resetPass}>
                {busy ? '处理中…' : '重置密码'}
              </button>
              <div className="tiny dim mt-8">
                验证码 5 分钟内有效、一次性使用，错误 5 次即作废；重置成功后所有失败锁定会一并解除。
                未注册的号码同样显示「已发送」（不泄露账号是否存在）。
              </div>
            </>
          ) : (
            <>
              <div className="field">
                <label>密码</label>
                <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} placeholder="至少 8 位" onKeyDown={(e) => e.key === 'Enter' && submit()} />
              </div>
              <button className="btn btn-primary btn-block" onClick={submit} disabled={busy}>
                {busy ? '处理中…' : tab === 'login' ? '登录' : '注册并完成实名'}
              </button>
              {tab === 'login' && passkeySupported() && (
                <button className="btn btn-block mt-8" onClick={submitPasskey} disabled={busy}>
                  使用通行密钥登录
                </button>
              )}
              {tab === 'login' && !frozenOpen && (
                <button className="btn btn-block mt-8" disabled={busy}
                  onClick={() => setFreezeOpen(!freezeOpen)}>
                  {freezeOpen ? '收起应急冻结' : '怀疑账号被盗？一键应急冻结'}
                </button>
              )}
              {freezeOpen && tab === 'login' && !frozenOpen && (
                <div className="mt-8">
                  <Notice>
                    <strong>应急冻结是最后的熔断手段</strong>：冻结后全部登录立即失效、金币消费与服务接单全部拦截。
                    这是为了在你改回控制权之前止损——解冻凭手机号、口令与短信验证码三因子，几分钟即可完成。
                    冻结需要你在上方输入手机号与<strong>登录口令</strong>（说明：能提交正确口令的人本就已接管账号）。
                  </Notice>
                  <button className="btn btn-primary btn-block mt-8" disabled={busy || phone.length < 11 || password.length < 8}
                    onClick={doEmergencyFreeze}>
                    {busy ? '处理中…' : '确认应急冻结（立即生效）'}
                  </button>
                </div>
              )}
              {frozenOpen && tab === 'login' && (
                <div className="mt-16">
                  <Notice>
                    <strong>该账号处于应急冻结状态</strong>：全部登录已失效、资金与服务操作已拦截。
                    凭手机号、口令与短信验证码三因子解冻（口令不变、其它信息不动）。
                    若冻结不是你的操作，说明有人掌握你的口令——解冻后请<strong>立即修改密码</strong>。
                  </Notice>
                  <div className="field mt-8">
                    <label>短信验证码</label>
                    <div className="row">
                      <input value={unfreezeCode} onChange={(e) => setUnfreezeCode(e.target.value)}
                        placeholder="6 位验证码" style={{ flex: 1 }} inputMode="numeric"
                        autoComplete="one-time-code"
                        onKeyDown={(e) => e.key === 'Enter' && submitUnfreeze()} />
                      <button className="btn btn-sm" disabled={cooldown > 0 || phone.length < 11 || password.length < 8}
                        onClick={sendUnfreezeCode}>
                        {cooldown > 0 ? `${cooldown}s 后重发` : '获取验证码'}
                      </button>
                    </div>
                  </div>
                  <button className="btn btn-primary btn-block" onClick={submitUnfreeze}
                    disabled={busy || !unfreezeCode || !password}>
                    {busy ? '处理中…' : '验证并解除冻结'}
                  </button>
                  <button className="btn btn-block mt-8" disabled={busy} onClick={() => setFrozenOpen(false)}>
                    收起解冻面板
                  </button>
                  <div className="tiny dim mt-8">
                    解冻会写入审计并通知你本人；解冻时冻结期间的一切登录凭证保持作废，需重新登录。
                  </div>
                </div>
              )}
              {closingOpen && tab === 'login' && (
                <div className="mt-16">
                  <Notice>
                    <strong>该账号处于注销冷静期</strong>：凭手机号、登录口令与短信验证码即可撤销注销，
                    账号与数据恢复原状。<strong>冷静期结束后账号将被匿名化，届时无法再撤销。</strong>
                  </Notice>
                  <div className="field mt-8">
                    <label>短信验证码</label>
                    <div className="row">
                      <input value={closeCode} onChange={(e) => setCloseCode(e.target.value)}
                        placeholder="6 位验证码" style={{ flex: 1 }} inputMode="numeric"
                        autoComplete="one-time-code"
                        onKeyDown={(e) => e.key === 'Enter' && submitCloseCancel()} />
                      <button className="btn btn-sm" disabled={cooldown > 0 || phone.length < 11 || password.length < 8}
                        onClick={sendCloseCancelCode}>
                        {cooldown > 0 ? `${cooldown}s 后重发` : '获取验证码'}
                      </button>
                    </div>
                  </div>
                  <button className="btn btn-primary btn-block" onClick={submitCloseCancel}
                    disabled={busy || !closeCode || !password}>
                    {busy ? '处理中…' : '撤销注销并恢复账号'}
                  </button>
                  <button className="btn btn-block mt-8" disabled={busy} onClick={() => setClosingOpen(false)}>
                    收起撤销面板
                  </button>
                  <div className="tiny dim mt-8">
                    申领与撤销都会写入审计；错口令、错验证码与登录失败共用同一份计数与锁定策略。
                  </div>
                </div>
              )}
              {lockedOpen && tab === 'login' && !closingOpen && (
                <div className="mt-16">
                  <Notice>
                    <strong>账号因连续登录失败被临时锁定</strong>：锁定期间即使口令正确也无法登录（防止攻击者用撞到的口令绕过锁定）。
                    若这是你本人的操作失误，可凭手机号、口令与短信验证码<strong>提前解锁</strong>——口令保持不变，其它设备不受影响。
                    无法完成验证请等待锁定期结束后重试。
                  </Notice>
                  <div className="field mt-8">
                    <label>短信验证码</label>
                    <div className="row">
                      <input value={unlockCode} onChange={(e) => setUnlockCode(e.target.value)}
                        placeholder="6 位验证码" style={{ flex: 1 }} inputMode="numeric"
                        autoComplete="one-time-code"
                        onKeyDown={(e) => e.key === 'Enter' && submitGuardUnlock()} />
                      <button className="btn btn-sm" disabled={cooldown > 0 || phone.length < 11 || password.length < 8}
                        onClick={sendGuardUnlockCode}>
                        {cooldown > 0 ? `${cooldown}s 后重发` : '获取验证码'}
                      </button>
                    </div>
                  </div>
                  <button className="btn btn-primary btn-block" onClick={submitGuardUnlock}
                    disabled={busy || !unlockCode || !password}>
                    {busy ? '处理中…' : '验证并提前解锁'}
                  </button>
                  <button className="btn btn-block mt-8" disabled={busy} onClick={() => setLockedOpen(false)}>
                    收起解锁面板
                  </button>
                  <div className="tiny dim mt-8">
                    解锁会写入审计并通知你本人；若锁定不是你造成的（有人试图登录你的账号），解锁面板反而多了一个
                    让你收到提醒的渠道——收到非本人操作的通知请立即修改密码。
                  </div>
                </div>
              )}
            </>
          )}
            </>
          )}
        </div>
      </div>

      <KycModal open={kycOpen} onClose={closeKyc} optional
        onDone={(u) => { setUser(u); navigate(homeFor(u)) }} />
    </div>
  )
}
