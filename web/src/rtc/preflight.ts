/**
 * 开播前自检（v1.4 / P0）。
 *
 * 目标是在进入一对一线连麦之前，把「设备能不能用、权限给没给、STUN/TURN 能不能拿到候选」
 * 一次性探测出来，避免进入连线后才发现黑屏或跨网不通。
 *
 * 全程不上传任何音视频内容：只读取设备标签、轨道状态与 ICE 候选类型。
 * 探测用的 MediaStream 在结束时立即 stop，不会留在页面里。
 */
export interface PreflightItem {
  key: string
  label: string
  level: 'ok' | 'warn' | 'fail'
  detail: string
}

export interface PreflightReport {
  checkedAt: string
  durationMs: number
  items: PreflightItem[]
  iceServerCount: number
  relayReachable: boolean
  candidateTypes: string[]
  summary: 'ready' | 'degraded' | 'failed'
}

function levelOf(ok: boolean, warn = false): PreflightItem['level'] {
  return ok ? 'ok' : (warn ? 'warn' : 'fail')
}

function candidateType(c: RTCIceCandidate | null): string {
  if (!c) return ''
  // 部分浏览器未实现 .type，退化到 candidate 字符串里的 typ 字段。
  const typed = (c as RTCIceCandidate & { type?: string }).type
  if (typed) return typed
  const m = /\btyp\s+(\w+)/.exec(c.candidate || '')
  return m ? m[1] : 'unknown'
}

async function gatherIce(iceServers: RTCIceServer[], timeoutMs: number): Promise<{
  types: string[]
  relay: boolean
  error: string
}> {
  if (typeof RTCPeerConnection === 'undefined') {
    return { types: [], relay: false, error: '浏览器不支持 RTCPeerConnection' }
  }
  const pc = new RTCPeerConnection({ iceServers })
  const types = new Set<string>()
  let error = ''
  try {
    // 用一路仅接收的 transceiver 触发 ICE 收集；不需要真的采集摄像头。
    pc.addTransceiver('audio', { direction: 'recvonly' })
    const offer = await pc.createOffer()
    await pc.setLocalDescription(offer)
    await new Promise<void>((resolve) => {
      let done = false
      const finish = () => { if (!done) { done = true; resolve() } }
      pc.onicecandidate = (e) => {
        if (!e.candidate) { finish(); return }
        types.add(candidateType(e.candidate))
      }
      pc.onicegatheringstatechange = () => {
        if (pc.iceGatheringState === 'complete') finish()
      }
      window.setTimeout(finish, timeoutMs)
    })
  } catch (e) {
    error = (e as Error).message
  } finally {
    pc.onicecandidate = null
    pc.close()
  }
  const list = [...types].filter((x) => x && x !== 'unknown')
  return { types: list, relay: list.includes('relay'), error }
}

export async function runPreflight(iceServers: RTCIceServer[], opts?: {
  withMedia?: boolean
  iceTimeoutMs?: number
}): Promise<PreflightReport> {
  const started = performance.now()
  const items: PreflightItem[] = []
  const withMedia = opts?.withMedia !== false
  const push = (key: string, label: string, level: PreflightItem['level'], detail: string) =>
    items.push({ key, label, level, detail })

  const hasRTC = typeof RTCPeerConnection !== 'undefined'
  const hasGM = typeof navigator !== 'undefined' && !!navigator.mediaDevices?.getUserMedia
  const hasWS = typeof WebSocket !== 'undefined'
  push('browser', '浏览器能力', levelOf(hasRTC && hasGM && hasWS),
    `RTCPeerConnection ${hasRTC ? '可用' : '缺失'} · getUserMedia ${hasGM ? '可用' : '缺失'} · WebSocket ${hasWS ? '可用' : '缺失'}`)

  if (!hasRTC) {
    return {
      checkedAt: new Date().toISOString(), durationMs: Math.round(performance.now() - started),
      items, iceServerCount: iceServers.length, relayReachable: false,
      candidateTypes: [], summary: 'failed',
    }
  }

  // 设备枚举：只取设备数量与标签，不读取任何媒体内容。
  let audioCount = 0
  let videoCount = 0
  try {
    const devices = await navigator.mediaDevices.enumerateDevices()
    audioCount = devices.filter((d) => d.kind === 'audioinput').length
    videoCount = devices.filter((d) => d.kind === 'videoinput').length
    push('devices', '音视频设备', levelOf(audioCount > 0 && videoCount > 0, audioCount > 0 || videoCount > 0),
      `麦克风 ${audioCount} 个 · 摄像头 ${videoCount} 个`)
  } catch (e) {
    push('devices', '音视频设备', 'warn', '设备枚举失败：' + (e as Error).message)
  }

  // 实际采集测试：拿到轨道后立即停止，不预览、不上传。
  if (withMedia && hasGM) {
    let stream: MediaStream | null = null
    try {
      stream = await navigator.mediaDevices.getUserMedia({ video: true, audio: true })
      const a = stream.getAudioTracks()
      const v = stream.getVideoTracks()
      const ok = a.length > 0 && v.length > 0 && a[0].readyState === 'live'
      push('capture', '设备采集与权限', levelOf(ok, a.length > 0 || v.length > 0),
        `麦克风轨 ${a.length} · 摄像头轨 ${v.length} · 状态 ${a[0]?.readyState || 'none'}`)
    } catch (e) {
      push('capture', '设备采集与权限', 'fail',
        '未获得设备权限：' + ((e as DOMException)?.name || (e as Error).message))
    } finally {
      stream?.getTracks().forEach((t) => t.stop())
    }
  }

  const ice = await gatherIce(iceServers, opts?.iceTimeoutMs ?? 6000)
  const hostOk = ice.types.length > 0
  push('ice', 'ICE 候选收集', levelOf(hostOk && !ice.error, hostOk),
    ice.error || (ice.types.length ? '候选类型：' + ice.types.join(' / ') : '未收集到任何候选'))
  push('turn', 'TURN 中继可达', levelOf(ice.relay, true),
    ice.relay ? '已获得 relay 候选，对称 NAT / 跨运营商可连通'
      : '未获得 relay 候选；当前仅能直连，生产环境必须配置 TURN')

  const failed = items.some((x) => x.level === 'fail')
  const warned = items.some((x) => x.level === 'warn')
  return {
    checkedAt: new Date().toISOString(),
    durationMs: Math.round(performance.now() - started),
    items, iceServerCount: iceServers.length,
    relayReachable: ice.relay, candidateTypes: ice.types,
    summary: failed ? 'failed' : (warned ? 'degraded' : 'ready'),
  }
}
