import { useCallback, useEffect, useState } from 'react'
import { auth, get, post, fmtTime, homeFor } from './api/client'
import type { User, Notification } from './api/client'
import { AppContext } from './context'
import { Badge, Modal, Empty } from './components/ui'
import Login from './pages/Login'
import Discover from './pages/Discover'
import ProviderProfile from './pages/ProviderProfile'
import Room from './pages/Room'
import Bills from './pages/Bills'
import Wallet from './pages/Wallet'
import Records from './pages/Records'
import UserHome from './pages/UserHome'
import HostConsole from './pages/HostConsole'
import Schedule from './pages/Schedule'
import Account from './pages/Account'
import Tickets from './pages/Tickets'
import Calls from './pages/Calls'
import Instant from './pages/Instant'
import Admin, { Compliance } from './pages/Admin'
import type { AdminView } from './pages/Admin'

interface ToastItem { id: string; title: string; message: string; kind: 'ok' | 'error' }

const titles: Record<string, string> = {
  '/user': '用户端工作台', '/host': '主播端工作台', '/discover': '服务大厅',
  '/schedule': '预约日程', '/account': '账户中心', '/tickets': '举报与申诉',
  '/calls': '呼叫与补偿', '/bills': '订单与账单', '/compliance': '合规说明',
  '/wallet': '我的钱包', '/records': '服务回顾', '/instant': '即时倾诉',
  '/admin': '运营看板', '/admin/reviews': '资质审核', '/admin/patrol': '巡查与处置',
  '/admin/live': '开播巡查', '/admin/fulfillment': '履约质量', '/admin/coins': '金币与连线榜',
  '/admin/coupons': '权益券', '/admin/redline': '红线对照', '/admin/reconcile': '资金对账',
  '/admin/compliance': '合规说明',
}

const commonNav = [
  { path: '/instant', label: '即时倾诉' },
  { path: '/discover', label: '服务大厅' },
  { path: '/schedule', label: '预约日程' },
  { path: '/tickets', label: '举报与申诉' },
  { path: '/calls', label: '呼叫与补偿' },
  { path: '/bills', label: '我的账单' },
  { path: '/wallet', label: '我的钱包' },
  { path: '/records', label: '服务回顾' },
  { path: '/account', label: '账户中心' },
  { path: '/compliance', label: '合规说明' },
]
const navByRole: Record<string, { path: string; label: string }[]> = {
  user: [{ path: '/user', label: '用户端工作台' }, ...commonNav],
  provider: [{ path: '/host', label: '主播端工作台' }, ...commonNav],
  admin: [
    { path: '/admin', label: '运营看板' },
    { path: '/admin/reviews', label: '资质审核' },
    { path: '/admin/patrol', label: '巡查与处置' },
    { path: '/admin/live', label: '开播巡查' },
    { path: '/admin/fulfillment', label: '履约质量' },
    { path: '/admin/coins', label: '金币与榜单' },
    { path: '/admin/coupons', label: '权益券' },
    { path: '/admin/redline', label: '红线对照' },
    { path: '/admin/reconcile', label: '资金对账' },
    { path: '/tickets', label: '申诉复核' },
    { path: '/calls', label: '呼叫与补偿' },
    { path: '/schedule', label: '预约总览' },
    { path: '/account', label: '账户中心' },
    { path: '/compliance', label: '合规说明' },
  ],
}

export default function App() {
  const [user, setUser] = useState<User | null>(() => auth.user())
  const [path, setPath] = useState(() => {
    const raw = window.location.hash.slice(1)
    if (raw) return raw
    const u = auth.user()
    return u ? homeFor(u) : '/login'
  })
  const [toasts, setToasts] = useState<ToastItem[]>([])
  const [tick, setTick] = useState(0)
  const [notifications, setNotifications] = useState<Notification[]>([])
  const [inboxOpen, setInboxOpen] = useState(false)

  useEffect(() => {
    const onHash = () => setPath(window.location.hash.slice(1) || (user ? homeFor(user) : '/login'))
    window.addEventListener('hashchange', onHash)
    return () => window.removeEventListener('hashchange', onHash)
  }, [user])

  const navigate = useCallback((p: string) => {
    if (window.location.hash.slice(1) === p) setPath(p)
    else window.location.hash = '#' + p
    setTick((t) => t + 1)
  }, [])
  const reload = useCallback(() => setTick((t) => t + 1), [])
  const toast = useCallback((title: string, message = '', kind: 'ok' | 'error' = 'ok') => {
    const id = Math.random().toString(36).slice(2)
    setToasts((list) => [...list, { id, title, message, kind }])
    window.setTimeout(() => setToasts((list) => list.filter((x) => x.id !== id)), 4200)
  }, [])

  // 前端路由守卫：角色端页面互不可达；真正的权限仍由网关与服务双重强校验。
  useEffect(() => {
    if (!user) return
    if ((path === '/host' && user.role !== 'provider') || (path === '/user' && user.role !== 'user')) {
      navigate(homeFor(user))
      toast('已按角色跳转', '该工作台不属于当前账号角色', 'error')
    }
  }, [path, user, navigate, toast])

  useEffect(() => {
    if (!user) return
    get<any>('/api/v1/notifications').then((d) => setNotifications(d.items || [])).catch(() => {})
  }, [user?.id, tick])

  const unread = notifications.filter((n) => !n.read).length

  async function openInbox() {
    setInboxOpen(true)
    const ids = notifications.filter((n) => !n.read).map((n) => n.id)
    if (ids.length) {
      await post('/api/v1/notifications/read', { ids }).catch(() => {})
      setNotifications((list) => list.map((n) => ({ ...n, read: true })))
    }
  }

  function logout() {
    auth.clear()
    setUser(null)
    setNotifications([])
    navigate('/login')
  }

  const ctx = { user, setUser, navigate, toast, reload, tick }

  if (!user || path === '/login') {
    return (
      <AppContext.Provider value={ctx}>
        <Login />
        <ToastStack items={toasts} />
      </AppContext.Provider>
    )
  }

  const isRoom = path.startsWith('/room/')
  const sessionId = isRoom ? path.slice('/room/'.length) : ''
  const isProviderPage = path.startsWith('/provider/')
  const providerPageId = isProviderPage ? path.slice('/provider/'.length) : ''
  const adminView: AdminView = path === '/admin/reviews' ? 'reviews'
    : path === '/admin/patrol' ? 'patrol'
      : path === '/admin/live' ? 'live'
        : path === '/admin/fulfillment' ? 'fulfillment'
          : path === '/admin/coins' ? 'coins'
            : path === '/admin/coupons' ? 'coupons'
              : path === '/admin/redline' ? 'redline'
                : path === '/admin/reconcile' ? 'reconcile'
                : path === '/admin/compliance' ? 'compliance' : 'dashboard'
  const pageTitle = isRoom ? '一对一连线' : isProviderPage ? '服务者主页'
    : (titles[path] || titles[homeFor(user)] || '工作台')
  const home = homeFor(user)
  const roleLabel = user.role === 'admin' ? '管理员' : user.role === 'provider' ? '主播端' : '用户端'

  function isActive(p: string) {
    if (p === '/admin') return path === '/admin' || path === '/admin/compliance'
    if (p === home) return path === p || isRoom
    return path === p
  }

  return (
    <AppContext.Provider value={ctx}>
      <div className="shell">
        <aside className="sidebar">
          <div className="brand">
            <div className="brand-mark">连</div>
            <div><div className="brand-name">连线平台</div><div className="brand-sub">合规音视频服务</div></div>
          </div>
          <div className="nav-group">{user.role === 'admin' ? '管理' : roleLabel + ' · 工作台'}</div>
          {(navByRole[user.role] || navByRole.user).map((n) => (
            <div key={n.path} className={'nav-item ' + (isActive(n.path) ? 'active' : '')} onClick={() => navigate(n.path)}>
              <span className="nav-dot" /><span>{n.label}</span>
            </div>
          ))}
          <div className="sidebar-foot">
            角色隔离已启用<br />全量抽检 · 命中即断流<br />预约不预收费 · 可申诉<br />审计链已启用
          </div>
        </aside>

        <div className="main">
          <header className="topbar">
            <div><span className="topbar-title">{pageTitle}</span><span className="topbar-sub">v2.0 · 穿搭顾问 / 情感倾听 · 长连信令 · 危机干预</span></div>
            <div className="topbar-right">
              <button className="btn btn-sm" onClick={openInbox}>站内信 {unread > 0 && <Badge text={String(unread)} tone="badge-danger" />}</button>
              <Badge text={roleLabel} tone={user.role === 'provider' ? 'badge-purple' : 'badge-info'} />
              <span className="small muted">{user.nickname}</span>
              <button className="btn btn-sm btn-ghost" onClick={logout}>退出</button>
            </div>
          </header>

          <main className="content">
            {isRoom ? <Room sessionId={sessionId} />
              : isProviderPage ? <ProviderProfile providerId={providerPageId} />
                : path === '/user' ? <UserHome />
                : path === '/host' ? <HostConsole />
                  : path === '/schedule' ? <Schedule />
                    : path === '/account' ? <Account />
                    : path === '/tickets' ? <Tickets />
                      : path === '/calls' ? <Calls />
                        : path === '/bills' ? <Bills />
                          : path === '/wallet' ? <Wallet />
                            : path === '/records' ? <Records />
                              : path === '/instant' ? <Instant />
                                : path === '/compliance' ? <><div className="page-head"><div><h2 className="page-title">合规说明</h2><p className="page-desc">业务红线、控制点与明确不实现的功能清单</p></div></div><Compliance /></>
                            : path.startsWith('/admin') ? <Admin view={adminView} />
                              : path === '/discover' ? <Discover />
                                : user.role === 'provider' ? <HostConsole /> : user.role === 'user' ? <UserHome /> : <Admin view="dashboard" />}
          </main>
        </div>
      </div>

      {inboxOpen && (
        <Modal title="站内信" onClose={() => setInboxOpen(false)}>
          {notifications.length === 0 ? <Empty text="暂无消息" /> : (
            <>
              <div className="spread mb-8">
                <span className="tiny dim">删除不可撤销；删除安全告警等于主动放弃知情，请谨慎操作</span>
                <button className="btn btn-sm"
                  onClick={async () => {
                    const readIds = notifications.filter((n) => n.read)
                    if (!readIds.length) { toast('没有已读消息', '未读消息不会被清空，删除前请先阅读', 'error'); return }
                    if (!window.confirm(`确定清空 ${readIds.length} 条已读消息吗？删除不可撤销。`)) return
                    const out = await post<{ cleared: number }>('/api/v1/notifications/clear-read', {}).catch(() => null)
                    if (out) {
                      setNotifications((list) => list.filter((n) => !n.read))
                      toast('已清空', `删除了 ${out.cleared} 条已读消息`, 'ok')
                    } else toast('操作失败', '请稍后重试', 'error')
                  }}>清空已读</button>
              </div>
              <div className="table-wrap"><table><thead><tr><th>标题</th><th>内容</th><th>时间</th><th></th></tr></thead>
                <tbody>{notifications.map((n) => (
                  <tr key={n.id}>
                    <td><strong>{n.title}</strong></td><td>{n.body}</td><td>{fmtTime(n.created_at)}</td>
                    <td><button className="btn btn-sm" title="删除这条消息"
                      onClick={async () => {
                        if (!window.confirm('确定删除这条消息吗？删除不可撤销。')) return
                        const okRes = await post<{ deleted: boolean }>(`/api/v1/notifications/${n.id}/delete`, {}).catch(() => null)
                        if (okRes) setNotifications((list) => list.filter((x) => x.id !== n.id))
                        else toast('删除失败', '请稍后重试', 'error')
                      }}>删除</button></td>
                  </tr>
                ))}</tbody></table></div>
            </>
          )}
        </Modal>
      )}
      <ToastStack items={toasts} />
    </AppContext.Provider>
  )
}

function ToastStack({ items }: { items: ToastItem[] }) {
  return (
    <div className="toast-stack">
      {items.map((t) => (
        <div key={t.id} className={'toast ' + (t.kind === 'error' ? 'error' : '')}>
          <div className="toast-title">{t.title}</div>
          {t.message && <div className="muted small">{t.message}</div>}
        </div>
      ))}
    </div>
  )
}
