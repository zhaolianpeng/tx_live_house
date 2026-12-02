export interface User {
  id: string
  phone: string
  nickname: string
  role: 'user' | 'provider' | 'admin'
  kyc_status: string
  adult: boolean
  status: string
  created_at: string
}

export interface Provider {
  id: string
  user_id: string
  display_name: string
  category: string
  bio: string
  credential: string
  review_status: string
  online: boolean
  rating: number
  /** v3.46：计入评分的已审核评价条数（贝叶斯平滑后的展示值需带条数才有可信度）。 */
  rating_count: number
  rate_per_min_fen: number
  total_sessions: number
  created_at: string
}

// 主播端主动开播产生的「可邀请」场次。开播不等于公开推流，房间在接麦时才创建。
export interface Broadcast {
  id: string
  provider_id: string
  user_id: string
  title: string
  category: string
  rate_per_min_fen: number
  state: 'live' | 'busy' | 'closed'
  room_id: string
  session_id: string
  started_at: string
  closed_at: string
  created_at: string
  note: string
  display_name: string
  provider_rating: number
  provider_sessions: number
  provider_review_status: string
  invitable: boolean
  // v3.30 即时接单开关（仅本场次有效）。
  instant_enabled?: boolean
  instant_auto_accept?: boolean
  instant_max_minutes?: number
}

// 用户端向已开播主播发起的付费连麦邀请。
export interface Invitation {
  id: string
  broadcast_id: string
  provider_id: string
  provider_user_id: string
  user_id: string
  minutes: number
  amount_fen: number
  order_id: string
  session_id: string
  state: 'pending' | 'accepted' | 'rejected' | 'cancelled' | 'expired'
  note: string
  created_at: string
  decided_at: string
  expires_at: string
  pay_with?: string
  pay_state?: 'paid' | 'retrying' | 'failed'
  capture_job_id?: string
  // v3.39：请款失败后一键重试的追溯字段。
  retried_at?: string
  retry_of_id?: string
}

export type CameraChoice = 'unset' | 'video' | 'audio' | 'off'

/** 会话内文字消息，blocked 表示已被内容安全规则拦截且未投递。 */
export interface Message {
  id: string
  session_id: string
  from_user_id: string
  from_role: string
  content: string
  state: 'approved' | 'blocked'
  moderation_reason: string
  safety_case_id: string
  /** 危机标记：消息照常投递，但触发了危机工单与援助热线推送。 */
  crisis?: boolean
  crisis_reason?: string
  created_at: string
}

/** 服务评价，pending 表示待管理员审核，approved 才计入评分并对外展示。 */
export interface Review {
  id: string
  session_id: string
  user_id: string
  provider_id: string
  rating: number
  comment: string
  state: 'pending' | 'approved' | 'rejected' | 'withdrawn'
  moderator: string
  moderated_at: string
  created_at: string
  /** v3.46：刷分嫌疑标记（命中信号打标，处置留给人工审核）。 */
  suspect?: boolean
  suspect_reason?: string
}

export interface LiveBroadcastRow {
  broadcast: Broadcast
  invitation_total: number
  invitation_pending: number
}

/** 主播自行发布的可预约时间窗；预约不预收费，不产生资金占用。 */
export interface Availability {
  id: string
  provider_id: string
  provider_user_id: string
  date: string
  start_time: string
  end_time: string
  state: 'open' | 'booked' | 'closed'
  booking_id: string
  created_at: string
}

export interface WardrobeEntry {
  category: string // top / bottom / dress / outerwear / shoes / accessory
  color: string
  fit?: string
  note?: string
}

/** 预约时随单附带的当下状态快照（v2.2，情感类目）。 */
export interface MoodSnapshot {
  mood: number
  stress: number
  note?: string
}

export interface Booking {
  id: string
  user_id: string
  provider_id: string
  provider_user_id: string
  slot_id: string
  date: string
  start_time: string
  end_time: string
  minutes: number
  status: 'requested' | 'confirmed' | 'rejected' | 'cancelled' | 'completed' | 'expired' | 'provider_cancelled' | 'reschedule_proposed'
  note: string
  /** v3.20：服务者侧取消的原因（结构化枚举）与可选补充说明。 */
  cancel_reason?: string
  cancel_note?: string
  cancelled_by?: 'provider' | 'user' | 'system'
  cancelled_at?: string
  /** 取消时刻距时段开始还有多少分钟（负数=已过点），用于区分「提前说」与「临场放鸽子」。 */
  lead_minutes?: number
  /** v3.21：改期提议 —— 服务者提，用户接受/拒绝；提议期间原时段保持占位。 */
  proposed_slot_id?: string
  proposed_date?: string
  proposed_start_time?: string
  proposed_end_time?: string
  proposed_minutes?: number
  proposed_note?: string
  proposed_at?: string
  proposal_expires_at?: string
  resume_status?: string
  /** 预约上下文（v2.2）：styling 类目随单的衣橱快照，服务者确认前可见。 */
  wardrobe_snapshot?: WardrobeEntry[]
  /** 预约上下文（v2.2）：emotion/relation 类目随单的状态快照。 */
  mood_snapshot?: MoodSnapshot
  session_id: string
  decided_at: string
  created_at: string
}

/** 服务者作品集案例（v2.2）：仅文字、去标识化，默认 pending，管理员审核通过后公开。 */
export interface Portfolio {
  id: string
  provider_id: string
  title: string
  summary: string
  tags?: string[]
  state: 'pending' | 'approved' | 'rejected'
  moderation_reason?: string
  moderator?: string
  created_at: string
  updated_at: string
}

export const wardrobeCategoryName: Record<string, string> = {
  top: '上衣', bottom: '裤装/裙装', dress: '连衣裙',
  outerwear: '外套', shoes: '鞋', accessory: '配饰',
}

export const portfolioStateName: Record<string, string> = {
  pending: '待审核', approved: '已公开', rejected: '未通过',
}

export interface Favorite {
  id: string
  user_id: string
  provider_id: string
  created_at: string
}

export interface Appeal {
  id: string
  session_id: string
  case_id: string
  user_id: string
  reason: string
  state: 'pending' | 'upheld' | 'overturned' | 'rejected'
  reviewer: string
  review_note: string
  reviewed_at: string
  created_at: string
  /** v3.47：复核承诺时限（受理 + SLA 小时数）；撤销类结论需两名不同管理员确认。 */
  sla_due_at?: string
  first_reviewer?: string
  first_decision?: string
  first_note?: string
  alerted_at?: string
}

// 与 safety 工单的 confirmed「已确认违规」区分，预约状态用独立映射。
export const bookingStateName: Record<string, string> = {
  requested: '待主播确认', confirmed: '已确认', rejected: '主播已拒绝',
  cancelled: '已撤回', completed: '已完成', expired: '已过期',
  // v3.20：服务者侧取消与用户撤回分开表述 —— 责任归属不同，不能让用户以为是自己撤的
  provider_cancelled: '主播已取消',
  // v3.21：改期提议是「中间态」——原预约仍然有效，不是取消也不是确认
  reschedule_proposed: '待你处理改期',
}
export const cancelReasonName: Record<string, string> = {
  schedule_conflict: '临时行程冲突', illness: '身体不适',
  equipment: '设备或网络故障', other: '其他原因',
}
export const slotStateName: Record<string, string> = {
  open: '可预约', booked: '已被预约', closed: '已下架',
}
export const appealStateName: Record<string, string> = {
  pending: '待复核', upheld: '维持原处置', overturned: '撤销原处置', rejected: '不予受理',
}

export interface Session {
  id: string
  booking_id: string
  broadcast_id: string
  invitation_id: string
  provider_user_id: string
  user_id: string
  provider_id: string
  room_id: string
  order_id: string
  state: string
  started_at: string
  ended_at: string
  billed_minutes: number
  planned_minutes: number
  amount_fen: number
  terminate_reason: string
  safety_case_id: string
  user_camera_opt_in: CameraChoice
  camera_decided_at: string
  created_at: string
}

export interface Order {
  id: string
  session_id: string
  user_id: string
  provider_id: string
  amount_fen: number
  state: string
  channel: string
  paid_at: string
  created_at: string
}

export interface LedgerEntry {
  id: string
  order_id: string
  direction: string
  amount_fen: number
  counterparty: string
  memo: string
  created_at: string
}

export interface SafetyCase {
  id: string
  session_id: string
  source: string
  category: string
  severity: string
  detail: string
  decision: string
  evidence_hash: string
  reviewer: string
  created_at: string
  decided_at: string
}

export interface AuditLog {
  id: string
  actor: string
  action: string
  target: string
  payload: string
  prev_hash: string
  hash: string
  created_at: string
}

// ---------------- v3.51 账号安全活动时间线（数据主体透明权） ----------------
//
// 审计链的本人视图：白名单动作 + 主体过滤，payload 为审计原文
//（手机号已掩码、网段而非完整 IP）。哈希字段不下发——验链是管理端职责。

export interface SecurityEvent {
  id: string
  action: string
  payload: string
  created_at: string
}

export const securityEventName: Record<string, string> = {
  auth_login_new_net: '新网段登录',
  auth_password_change: '修改密码',
  auth_password_reset: '重置密码（忘记密码通道）',
  auth_mfa_enable: '启用两步验证',
  auth_mfa_disable: '停用两步验证',
  auth_mfa_recovery_used: '使用恢复码登录',
  auth_mfa_recovery_reset: '重置恢复码',
  auth_mfa_step_up: '敏感操作二次验证',
  auth_mfa_admin_disable: '两步验证被管理员停用',
  admin_mfa_disable: '两步验证被管理员停用',
  auth_session_revoke: '移除登录设备',
  auth_token_revoke: '退出所有其它设备',
  account_close: '申请注销账号',
  account_close_cancel: '撤销注销',
  account_purged: '账号已注销并匿名化',
  account_export_issue: '申领个人数据导出',
  account_export_download: '下载个人数据副本',
  kyc_submit: '提交实名认证',
  user_role_grant_provider: '升级为主播角色',
}

export interface Notification {
  id: string
  user_id: string
  title: string
  body: string
  channel: string
  read: boolean
  created_at: string
}

/** 按角色分流到各自的工作台。 */
export function homeFor(user: User): string {
  if (user.role === 'admin') return '/admin'
  if (user.role === 'provider') return '/host'
  return '/user'
}

const TOKEN_KEY = 'lp_token'
const USER_KEY = 'lp_user'

export const auth = {
  token: (): string => localStorage.getItem(TOKEN_KEY) || '',
  user: (): User | null => {
    try {
      const raw = localStorage.getItem(USER_KEY)
      return raw ? (JSON.parse(raw) as User) : null
    } catch {
      return null
    }
  },
  save: (token: string, user: User) => {
    localStorage.setItem(TOKEN_KEY, token)
    localStorage.setItem(USER_KEY, JSON.stringify(user))
  },
  clear: () => {
    localStorage.removeItem(TOKEN_KEY)
    localStorage.removeItem(USER_KEY)
  },
}

export async function api<T = any>(path: string, init?: {
  method?: string
  body?: any
  headers?: Record<string, string>
}): Promise<T> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json', ...(init?.headers || {}) }
  const token = auth.token()
  if (token) headers.Authorization = 'Bearer ' + token
  const res = await fetch(path, {
    method: init?.method || 'GET',
    headers,
    body: init?.method && init.method !== 'GET' ? JSON.stringify(init.body ?? {}) : undefined,
  })
  let json: any
  try {
    json = await res.json()
  } catch {
    throw new Error('服务响应异常 (HTTP ' + res.status + ')')
  }
  if (!res.ok || (json.code !== undefined && json.code !== 0)) {
    // v3.50：错误也把 data 带出去——登录 403 的 account_closing 标记、
    // mfa_stepup_required 等引导信息都在 data 里，调用方据此切换界面分支。
    // v3.52：同时带 status——登录 429（锁定）据此就地展开自助解锁面板。
    const err = new Error(json.message || '请求失败 (HTTP ' + res.status + ')') as Error & { data?: any; status?: number }
    err.data = json.data
    err.status = res.status
    throw err
  }
  return json.data as T
}

/** v3.33 衣橱照片上传：FormData 不能手动设 Content-Type，浏览器需要自带 boundary。 */
export async function apiForm<T = any>(path: string, form: FormData): Promise<T> {
  const headers: Record<string, string> = {}
  const token = auth.token()
  if (token) headers.Authorization = 'Bearer ' + token
  const res = await fetch(path, { method: 'POST', headers, body: form })
  let json: any
  try {
    json = await res.json()
  } catch {
    throw new Error('服务响应异常 (HTTP ' + res.status + ')')
  }
  if (!res.ok || (json.code !== undefined && json.code !== 0)) {
    throw new Error(json.message || '上传失败 (HTTP ' + res.status + ')')
  }
  return json.data as T
}

/** 鉴权图片不能用 <img src> 直连（网关头被剥离），取回 blob 再本地生成 objectURL。 */
export async function apiImageURL(path: string): Promise<string> {
  const headers: Record<string, string> = {}
  const token = auth.token()
  if (token) headers.Authorization = 'Bearer ' + token
  const res = await fetch(path, { headers })
  if (!res.ok) throw new Error('图片加载失败 (HTTP ' + res.status + ')')
  return URL.createObjectURL(await res.blob())
}

/**
 * v3.1 幂等键：会花钱的写接口（/sessions、/invitations、/bookings）接受 Idempotency-Key。
 * 键必须在「点击那一刻」生成并在请求失败后保留——用户超时重试时复用同一个键，
 * 服务端才会回放首次响应而不是再下一单；如果用户改了参数（时长/备注不同），
 * 那已经是另一次逻辑请求，必须换新键，否则会拿回旧参数的结果。
 * 调用方按「请求体签名是否变化」决定是否换键，见 Schedule / InviteModal。
 */
let idemSeq = 0
export function idemKey(): string {
  const c: any = (globalThis as any).crypto
  if (c && typeof c.randomUUID === 'function') return c.randomUUID()
  idemSeq += 1
  return 'k-' + Date.now().toString(36) + '-' + idemSeq.toString(36) + '-' +
    Math.random().toString(36).slice(2, 10)
}

/**
 * 按请求体签名复用幂等键：签名不变（同一逻辑请求的重试）返回同一个键，
 * 签名变化（改了参数）自动换新键。
 */
export function idemKeyFor(signature: string, prev: { sig: string; key: string }): { sig: string; key: string } {
  if (prev.sig === signature && prev.key) return prev
  return { sig: signature, key: idemKey() }
}

export const get = <T = any>(path: string, headers?: Record<string, string>) =>
  api<T>(path, { headers })
export const post = <T = any>(path: string, body?: any, headers?: Record<string, string>) =>
  api<T>(path, { method: 'POST', body: body ?? {}, headers })

export function fmtFen(fen: number): string {
  return '¥' + (Number(fen || 0) / 100).toFixed(2)
}

export function fmtTime(s?: string): string {
  if (!s) return '—'
  const d = new Date(s)
  if (isNaN(d.getTime())) return s
  return d.toLocaleString('zh-CN', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' })
}

export const categoryName: Record<string, string> = {
  styling: '穿搭顾问', emotion: '情感倾听', relation: '关系咨询',
  // 兼容历史数据：旧类目名称保留映射，避免存量会话展示成空白。
  language: '语言陪练', tutor: '学业答疑', career: '职业技能',
  fitness: '运动指导', legal: '法律咨询', counsel: '心理咨询',
}

export const stateName: Record<string, string> = {
  created: '待开始', active: '进行中', ended: '已结束', terminated: '已强制断流',
  pending: '待处理', approved: '已通过', verified: '已认证', unverified: '未认证',
  frozen: '已冻结', paid: '已支付', settled: '已结算', refunded: '已退款',
  withdrawn: '已删除',
  auto_terminated: '自动断流', confirmed: '已确认违规', dismissed: '已排除', reserved: '已预约',
  // 角色分离链路
  live: '开播中 · 可邀请', busy: '连线中', closed: '已关播',
  accepted: '已接麦', rejected: '已驳回', cancelled: '已撤回', expired: '已超时',
  // v3.38/v3.39：预授权请款状态，与邀请业务状态分开展示，避免把「未扣款」说成「已退款」。
  retrying: '请款处理中', failed: '请款失败',
  approved_msg: '已投递', blocked: '已拦截',
  requested: '待确认', completed: '已完成',
  upheld: '维持原处置', overturned: '撤销原处置',
  open: '可预约', booked: '已被预约',
}

export function stateBadge(state: string): string {
  if (['approved', 'verified', 'ended', 'settled', 'paid', 'active', 'confirmed', 'live', 'accepted'].includes(state)) return 'badge-ok'
  if (['terminated', 'auto_terminated', 'rejected', 'banned', 'failed'].includes(state)) return 'badge-danger'
  if (['pending', 'frozen', 'created', 'reserved', 'busy', 'expired', 'cancelled', 'retrying'].includes(state)) return 'badge-warn'
  return 'badge-info'
}

export const cameraChoiceName: Record<CameraChoice, string> = {
  unset: '尚未选择',
  video: '摄像头 + 麦克风已开启',
  audio: '仅麦克风（摄像头关闭）',
  off: '本地摄像头保持关闭',
}

// ---------------- 金币钱包（v3.23） ----------------
//
// 1 元 = 10 金币；所有金额展示仍以「分」为准，金币只是支付手段。
// 前端只做换算与展示，不做任何余额加减——余额永远以服务端返回为准。

export const COINS_PER_YUAN = 10
export const FEN_PER_COIN = 100 / COINS_PER_YUAN

export function coinsFromFen(fen: number): number {
  return fen > 0 ? Math.floor(fen / FEN_PER_COIN) : 0
}

export function fmtCoins(coins: number): string {
  return `${(coins || 0).toLocaleString('zh-CN')} 金币`
}

export interface CoinAccount {
  user_id: string
  balance: number
  total_recharged: number
  total_spent: number
  total_refunded: number
  updated_at: string
}

export interface CoinEntry {
  id: string
  user_id: string
  direction: 'in' | 'out'
  coins: number
  balance_after: number
  kind: 'recharge' | 'spend' | 'service_refund' | 'balance_refund' | 'adjust'
  ref: string
  amount_fen: number
  memo: string
  created_at: string
}

export interface CoinPackage {
  id: string
  title: string
  fen: number
  coins: number
  hot: boolean
}

export interface CoinLeaderRow {
  provider_id: string
  connected_users: number
  sessions: number
  coins_consumed: number
  gmv_fen: number
  income_fen: number
  rank: number
}

export const coinKindName: Record<string, string> = {
  recharge: '充值',
  spend: '连线消费',
  service_refund: '退回余额',
  balance_refund: '余额退现',
  adjust: '人工调账',
}

// ---------------- 权益券（v3.24） ----------------
//
// 券是「抽奖」与「邀请返现」的合规替代：面额固定、发放确定性、
// 只能抵扣服务费、不可提现/转让/赠送。前端只做展示，不接受任何面额入参。

export interface Coupon {
  id: string
  user_id: string
  kind: 'welcome' | 'referral' | 'care'
  title: string
  amount_fen: number
  min_fen: number
  status: 'active' | 'used' | 'expired' | 'revoked'
  source_ref: string
  used_order_id?: string
  used_at?: string
  expires_at: string
  created_at: string
}

export const couponKindName: Record<string, string> = {
  welcome: '新客体验券',
  referral: '邀请答谢券',
  care: '服务关怀券',
}

export const couponStatusName: Record<string, string> = {
  active: '可用',
  used: '已使用',
  expired: '已过期',
  revoked: '已收回',
}

export interface ReferralInfo {
  code: string
  invited: number
  rewarded: number
  pending: number
  monthly_issued: number
  monthly_cap: number
  reward_fen: number
  reward_min_fen: number
  reward_condition: string
}

// ---------------- 服务回顾 / 结算单（v3.24） ----------------

export interface ServiceRecord {
  session_id: string
  role: 'user' | 'provider'
  provider_id: string
  state: string
  started_at: string
  ended_at: string
  billed_minutes: number
  planned_minutes: number
  amount_fen: number
  summary_available: boolean
  recording: boolean
  replay_available: boolean
}

export interface SettlementPeriod {
  period: string
  sessions: number
  gross_fen: number
  platform_fee_fen: number
  payout_fen: number
  invoices?: { id: string; title: string; tax_no: string; amount_fen: number; state: string }[]
}

export interface RedlineRow {
  item: string
  handling: string
  replacement: string
  endpoints: string[]
  controls: string[]
  verified: string
}
