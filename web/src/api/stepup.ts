/**
 * v3.44/45 step-up：高危操作前的第二因子新鲜度票据。
 *
 * 已启用两步验证的用户，在执行「一次性拿走大量数据 / 资金流出」类操作
 * （导出个人数据、订单退款、金币余额退现）前，必须先验一次动态码，
 * 换回一枚 10 分钟、绑定本人、不携带业务数据的短时票据（X-MFA-StepUp 头）。
 * 票据有效期内多个高危操作可复用，过期后服务端 403 引导重新验证。
 *
 * 服务端闸门：user-svc（导出申领）、billing-svc（退款 / 退现，
 * MFA 状态由网关经 X-User-MFA 可信头下发）。
 */
import { get, post } from './client'

/** 当前账号是否开启了两步验证（未开启则前端不需要引导，闸门也不生效）。 */
export async function mfaEnabled(): Promise<boolean> {
  const s = await get<{ enabled: boolean }>('/api/v1/auth/mfa').catch(() => null)
  return !!s?.enabled
}

/** 验一次动态码（或恢复码）换短时票据；错码走登录守卫计数，401 时抛错。 */
export async function stepUp(code: string, recoveryCode?: string): Promise<string> {
  const body = recoveryCode ? { recovery_code: recoveryCode } : { code: code.trim() }
  const out = await post<{ ticket: string; expires_in: number }>('/api/v1/auth/mfa/step-up', body)
  return out.ticket
}

/** 服务端 403 文案命中即视为「票据缺失 / 过期 / 换人」，前端据此重新引导输入。 */
export function isStepUpError(msg: string): boolean {
  return msg.includes('step-up') || msg.includes('两步验证')
}

/** 组装带 step-up 票据的请求头（无票据时不返回该键）。 */
export function stepUpHeaders(ticket: string): Record<string, string> {
  return ticket ? { 'X-MFA-StepUp': ticket } : {}
}
