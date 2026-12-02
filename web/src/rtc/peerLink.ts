import { get, post, auth } from '../api/client'

/**
 * 基于 WebSocket 长连的真实跨端 WebRTC 协商（v1.4 / P0）。
 *
 * - 优先 ws/wss 长连：offer / answer / ICE 实时推送，房间内广播给对端；
 * - 长连断开时自动指数退避重连，重连窗口内用 HTTP 轮询兜底，三次失败后整体降级；
 * - 每条信令仍写入 signaling-svc，晚加入的一端通过 history 补收；
 * - ICE 失败时由发起方发起 iceRestart 重协商；
 * - 主播端（provider）为 initiator，用户端（user）为 responder。
 */
export type PeerState = 'idle' | 'waiting' | 'offering' | 'connecting' | 'connected' | 'error'
export type PeerTransport = 'websocket' | 'http'

export interface RtcStats {
  inboundKbps: number
  packetsLost: number
  lossRate: number
  rttMs: number | null
  width: number | null
  height: number | null
  jitterMs: number
  candidateType: string
}

interface SignalItem {
  id: string
  room_id: string
  from: string
  type: string
  payload: string
  created_at: string
}

export interface PeerLinkOptions {
  roomId: string
  token: string
  selfId: string
  initiator: boolean
  localStream: MediaStream | null
  onRemoteStream: (stream: MediaStream) => void
  onState: (state: PeerState, detail?: string) => void
  onLog: (line: string) => void
  onTransport?: (mode: PeerTransport, detail?: string) => void
  onStats?: (stats: RtcStats) => void
  onSignalSent?: () => void
  /** v2.2：对端屏幕共享流到达 / 结束（stream 为 null 表示停止）。 */
  onScreenStream?: (stream: MediaStream | null) => void
  /** v2.2：白板数据通道消息（笔画 / 清空），双方对等。 */
  onWhiteboard?: (msg: WhiteboardMessage) => void
}

/** 白板消息协议：笔画分段与清空，坐标为 0~1 归一化值。 */
export interface WhiteboardMessage {
  t: 'seg' | 'clear'
  x0?: number
  y0?: number
  x1?: number
  y1?: number
  color?: string
  width?: number
}

const defaultIceServers: RTCIceServer[] = [{ urls: 'stun:stun.l.google.com:19302' }]

export class PeerLink {
  private pc: RTCPeerConnection | null = null
  private ws: WebSocket | null = null
  private pollTimer: number | null = null
  private statsTimer: number | null = null
  private presenceTimer: number | null = null
  private handled = new Set<string>()
  private pendingIce: RTCIceCandidateInit[] = []
  private remoteStream: MediaStream | null = null
  private remoteReady = false
  private answered = false
  private tracksAttached = false
  private stopped = false
  private restarting = false
  private wsRetry = 0
  private wsGiveUp = false
  private httpPolling = false
  private token: string
  private chain: Promise<void> = Promise.resolve()
  private lastBytes = 0
  private lastLost = 0
  private lastPackets = 0
  private lastTs = 0
  // v2.2：屏幕共享与白板数据通道。
  private screenStream: MediaStream | null = null
  private screenStreamId = ''
  private dc: RTCDataChannel | null = null
  private wbQueue: WhiteboardMessage[] = []

  constructor(private readonly o: PeerLinkOptions) {
    this.token = o.token
  }

  async start(): Promise<void> {
    this.stopped = false
    // 房间令牌接口同时下发 ICE 配置（STUN / TURN），并可能轮换短期令牌。
    let iceServers = defaultIceServers
    try {
      const cfg = await post<any>(`/api/v1/rooms/${this.o.roomId}/token`, {})
      if (cfg?.ice_servers?.length) iceServers = cfg.ice_servers
      if (cfg?.token) this.token = cfg.token
    } catch { /* 沿用调用方传入的令牌与默认 STUN */ }

    const pc = new RTCPeerConnection({ iceServers })
    this.pc = pc

    pc.ontrack = (e) => {
      const stream = e.streams[0] || new MediaStream([e.track])
      // v2.2：按 SDP msid 精确区分屏幕共享流 —— 发送端在 meta 信令里带流 ID。
      if (this.screenStreamId && stream.id === this.screenStreamId) {
        this.screenStream = stream
        e.track.onended = () => { this.screenStream = null; this.o.onScreenStream?.(null) }
        this.o.onScreenStream?.(stream)
        this.o.onLog('收到对端屏幕共享轨')
        return
      }
      if (!this.remoteStream) {
        this.remoteStream = stream
      }
      if (!this.remoteReady) {
        this.remoteReady = true
        this.o.onRemoteStream(this.remoteStream)
        this.o.onState('connected', '已收到对端媒体轨')
        this.o.onLog('对端媒体轨到达，跨端链路已连通')
      }
    }
    // v2.2：白板数据通道。发起方创建，应答方在 ondatachannel 接收。
    if (this.o.initiator) {
      try {
        this.dc = pc.createDataChannel('whiteboard', { ordered: true })
        this.wireDataChannel()
      } catch { /* 白板不可用时降级为无白板 */ }
    } else {
      pc.ondatachannel = (e) => {
        if (e.channel.label === 'whiteboard') {
          this.dc = e.channel
          this.wireDataChannel()
        }
      }
    }
    pc.onicecandidate = (e) => {
      if (e.candidate) void this.push('ice', JSON.stringify(e.candidate.toJSON())).catch(() => {})
    }
    pc.onconnectionstatechange = () => {
      if (this.stopped) return
      if (pc.connectionState === 'connected') this.o.onState('connected')
      if (pc.connectionState === 'failed') {
        this.o.onState('error', 'ICE 连接失败，正在重协商')
        this.o.onLog('ICE 连接失败，发起 iceRestart 重协商')
        if (this.o.initiator) void this.restartIce()
      }
      if (pc.connectionState === 'closed') this.o.onState('error', 'PeerConnection closed')
    }

    if (this.o.initiator) {
      this.attachLocalTracks()
      this.ensureRecvOnly()
      try {
        const offer = await pc.createOffer()
        await pc.setLocalDescription(offer)
        await this.push('offer', JSON.stringify(offer))
        this.o.onState('offering', '已发布 offer，等待用户端应答')
        this.o.onLog('已发布 SDP offer 到 signaling-svc')
      } catch (e) {
        this.o.onState('error', (e as Error).message)
        return
      }
    } else {
      this.o.onState('waiting', '等待主播端 offer')
      this.o.onLog('等待主播端发起 SDP offer')
    }

    this.startStats()
    this.openWS()
    // 长连不可用时（例如非 HTTP/1.1 升级链路）立即启用轮询，保证协商不中断。
    window.setTimeout(() => {
      if (!this.stopped && this.ws?.readyState !== WebSocket.OPEN) this.startHttpPoll()
    }, 1200)
  }

  // ---------------- 本地媒体轨 ----------------

  /**
   * 把本端已获授权的媒体轨挂到 PeerConnection。
   * 用户端选择「保持关闭」时 localStream 为 null，此时不采集、不发送任何媒体，
   * 只保留接收方向的 transceiver —— 这条约束由服务端 camera 闸门 + 本方法共同保证。
   */
  private attachLocalTracks(): void {
    const pc = this.pc
    const stream = this.o.localStream
    if (!pc || !stream || this.tracksAttached) return
    for (const track of stream.getTracks()) {
      if (pc.getSenders().some((sender) => sender.track === track)) continue
      pc.addTrack(track, stream)
    }
    this.tracksAttached = true
  }

  /**
   * 发起方在 offer 中声明接收方向，保证对端即便暂不开摄像头，
   * 后续重新协商或开启设备时也能把媒体送回来。
   */
  private ensureRecvOnly(): void {
    const pc = this.pc
    if (!pc) return
    for (const kind of ['audio', 'video'] as const) {
      const exists = pc.getTransceivers().some((t) =>
        t.receiver.track?.kind === kind || t.sender.track?.kind === kind)
      if (!exists) pc.addTransceiver(kind, { direction: 'recvonly' })
    }
  }

  // ---------------- 长连 ----------------

  private openWS(): void {
    if (this.stopped || this.wsGiveUp) return
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:'
    const url = `${proto}//${location.host}/api/v1/rooms/${this.o.roomId}/ws` +
      `?token=${encodeURIComponent(auth.token())}&room_token=${encodeURIComponent(this.token)}`
    let ws: WebSocket
    try {
      ws = new WebSocket(url)
    } catch {
      this.fallback('浏览器不支持 WebSocket，已切换到 HTTP 轮询')
      return
    }
    this.ws = ws
    const timer = window.setTimeout(() => {
      if (ws.readyState !== WebSocket.OPEN) {
        try { ws.close() } catch { /* ignore */ }
      }
    }, 5000)
    ws.onopen = () => {
      window.clearTimeout(timer)
      this.wsRetry = 0
      this.o.onTransport?.('websocket', '信令实时推送已建立')
      this.o.onLog('WebSocket 长连已建立，信令改为实时推送')
      this.stopHttpPoll()
      this.sendPresence()
      this.presenceTimer = window.setInterval(() => this.sendPresence(), 20000)
    }
    ws.onmessage = (e) => {
      try { this.onWSMessage(JSON.parse(String(e.data))) } catch { /* 忽略非法帧 */ }
    }
    ws.onerror = () => { /* 由 onclose 统一处理重连 */ }
    ws.onclose = () => {
      window.clearTimeout(timer)
      if (this.ws === ws) this.ws = null
      if (this.presenceTimer !== null) {
        window.clearInterval(this.presenceTimer)
        this.presenceTimer = null
      }
      if (this.stopped || this.wsGiveUp) return
      if (this.wsRetry < 3) {
        const delay = 800 * Math.pow(2, this.wsRetry++)
        this.o.onLog(`长连断开，${delay}ms 后重连（第 ${this.wsRetry} 次）`)
        this.startHttpPoll()
        window.setTimeout(() => this.openWS(), delay)
      } else {
        this.fallback('长连重连失败，已切换到 HTTP 轮询')
      }
    }
  }

  private onWSMessage(msg: any): void {
    switch (msg?.type) {
      case 'hello':
        if (msg.ice_servers?.length && this.pc) {
          try { this.pc.setConfiguration({ iceServers: msg.ice_servers }) } catch { /* 已连接则忽略 */ }
        }
        break
      case 'history':
        for (const sig of msg.items || []) this.enqueue(sig as SignalItem)
        break
      case 'signal':
        if (msg.signal) this.enqueue(msg.signal as SignalItem)
        break
      case 'peer_join':
        this.o.onLog('对端已通过长连加入房间')
        break
      case 'peer_leave':
        this.o.onLog('对端长连已断开')
        break
      case 'room_closed':
        this.o.onLog('房间已被关闭，停止协商')
        this.stop()
        break
      default:
        break
    }
  }

  private sendPresence(): void {
    if (this.ws?.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify({ type: 'presence' }))
    }
  }

  private fallback(detail: string): void {
    this.wsGiveUp = true
    try { this.ws?.close() } catch { /* ignore */ }
    this.ws = null
    this.o.onTransport?.('http', detail)
    this.o.onLog(detail)
    this.startHttpPoll()
  }

  // ---------------- HTTP 降级 ----------------

  private startHttpPoll(): void {
    if (this.stopped || this.httpPolling) return
    this.httpPolling = true
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) this.o.onTransport?.('http', 'HTTP 轮询兜底')
    void this.poll()
    this.pollTimer = window.setInterval(() => void this.poll(), 1200)
  }

  private stopHttpPoll(): void {
    if (this.pollTimer !== null) {
      window.clearInterval(this.pollTimer)
      this.pollTimer = null
    }
    this.httpPolling = false
  }

  private async poll(): Promise<void> {
    if (this.stopped || !this.pc || !this.httpPolling) return
    try {
      const res = await get<{ items: SignalItem[]; room_closed: boolean }>(
        `/api/v1/rooms/${this.o.roomId}/signals?exclude_from=${encodeURIComponent(this.o.selfId)}`,
        { 'X-Room-Token': this.token },
      )
      if (res.room_closed) {
        this.o.onLog('房间已被关闭，停止协商')
        this.stop()
        return
      }
      for (const sig of res.items || []) this.enqueue(sig)
    } catch (e) {
      this.o.onLog('信令轮询失败：' + (e as Error).message)
    }
  }

  private async push(type: string, payload: string): Promise<void> {
    if (this.stopped) return
    if (this.ws?.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify({ type: 'signal', kind: type, payload }))
      this.o.onSignalSent?.()
      return
    }
    await post(`/api/v1/rooms/${this.o.roomId}/signal`, {
      from: this.o.selfId, type, payload,
    }, { 'X-Room-Token': this.token })
    this.o.onSignalSent?.()
  }

  /** 串行处理信令，避免 offer / answer / ICE 并发写入 PeerConnection。 */
  private enqueue(sig: SignalItem): void {
    if (this.handled.has(sig.id) || sig.from === this.o.selfId) return
    this.handled.add(sig.id)
    this.chain = this.chain.then(() => this.handle(sig)).catch((e) => {
      this.o.onLog('处理 ' + sig.type + ' 失败：' + (e as Error).message)
    })
  }

  private async handle(sig: SignalItem): Promise<void> {
    const pc = this.pc
    if (!pc || this.stopped) return
    if (sig.type === 'offer' && !this.o.initiator) {
      this.o.onLog(this.answered ? '收到 ICE 重启 offer，重新协商' : '收到主播端 offer，开始协商')
      await pc.setRemoteDescription(JSON.parse(sig.payload))
      this.attachLocalTracks()
      await this.flushIce()
      const answer = await pc.createAnswer()
      await pc.setLocalDescription(answer)
      await this.push('answer', JSON.stringify(answer))
      this.answered = true
      this.o.onState('connecting', '已回复 answer，等待 ICE 连通')
      this.o.onLog('已发布 SDP answer 到 signaling-svc')
    } else if (sig.type === 'answer' && this.o.initiator) {
      if (pc.signalingState !== 'have-local-offer') return
      this.o.onLog('收到用户端 answer')
      await pc.setRemoteDescription(JSON.parse(sig.payload))
      await this.flushIce()
      this.o.onState('connecting', '等待 ICE 连通')
    } else if (sig.type === 'ice') {
      const candidate: RTCIceCandidateInit = JSON.parse(sig.payload)
      if (pc.remoteDescription) {
        await pc.addIceCandidate(candidate).catch(() => {})
      } else {
        this.pendingIce.push(candidate)
      }
    } else if (sig.type === 'renegotiate') {
      // v2.2：meta 信令。screen-start/screen-stop 标记屏幕流 ID；request-offer
      // 表示应答方新增了轨，由发起方出新 offer 完成重协商。
      let meta: any = {}
      try { meta = JSON.parse(sig.payload) } catch { /* ignore */ }
      if (meta.action === 'screen-start' && typeof meta.streamId === 'string') {
        this.screenStreamId = meta.streamId
        this.o.onLog('对端即将开始屏幕共享（流 ' + meta.streamId.slice(0, 8) + '）')
      } else if (meta.action === 'screen-stop') {
        this.screenStreamId = ''
        this.screenStream = null
        this.o.onScreenStream?.(null)
        this.o.onLog('对端已停止屏幕共享')
      } else if (meta.action === 'request-offer' && this.o.initiator) {
        await this.renegotiate()
      }
    }
  }

  private async flushIce(): Promise<void> {
    const pc = this.pc
    if (!pc) return
    const list = this.pendingIce
    this.pendingIce = []
    for (const c of list) await pc.addIceCandidate(c).catch(() => {})
  }

  private async restartIce(): Promise<void> {
    const pc = this.pc
    if (!pc || this.stopped || this.restarting) return
    this.restarting = true
    try {
      const offer = await pc.createOffer({ iceRestart: true })
      await pc.setLocalDescription(offer)
      await this.push('offer', JSON.stringify(offer))
      this.o.onState('connecting', 'ICE 重启协商中')
      this.o.onLog('已发起 iceRestart offer')
    } catch (e) {
      this.o.onLog('ICE 重启失败：' + (e as Error).message)
    } finally {
      this.restarting = false
    }
  }

  // ---------------- 屏幕共享（v2.2） ----------------

  /**
   * 开始共享本端屏幕：getDisplayMedia → meta 信令声明流 ID → addTrack → 重协商。
   * meta 先于 offer 发出，接收端凭 SDP msid 精确把新轨识别为屏幕流。
   */
  async shareScreen(): Promise<void> {
    const pc = this.pc
    if (!pc || this.stopped) throw new Error('跨端链路未建立，无法共享屏幕')
    if (this.screenStream) throw new Error('屏幕共享已在进行中')
    const disp = await navigator.mediaDevices.getDisplayMedia({ video: true, audio: false })
    this.screenStream = disp
    this.screenStreamId = disp.id
    await this.push('renegotiate', JSON.stringify({ action: 'screen-start', streamId: disp.id }))
    for (const track of disp.getVideoTracks()) {
      track.onended = () => { void this.stopScreen() }
      this.screenTrackIds.add(track.id)
      if (!pc.getSenders().some((sender) => sender.track === track)) pc.addTrack(track, disp)
    }
    this.o.onLog('屏幕共享轨已挂载，触发重协商')
    await this.renegotiate()
  }

  /** 停止屏幕共享：meta 声明结束 → 移除发送轨 → 重协商。 */
  async stopScreen(): Promise<void> {
    const pc = this.pc
    this.screenStream?.getTracks().forEach((t) => t.stop())
    this.screenStream = null
    this.o.onScreenStream?.(null)
    if (!pc || this.stopped) return
    await this.push('renegotiate', JSON.stringify({ action: 'screen-stop', streamId: this.screenStreamId }))
    this.screenStreamId = ''
    for (const sender of pc.getSenders()) {
      if (sender.track && this.isScreenTrackId(sender.track.id)) {
        try { pc.removeTrack(sender) } catch { /* 已移除 */ }
      }
    }
    this.o.onLog('已停止屏幕共享，触发重协商')
    await this.renegotiate()
  }

  private screenTrackIds = new Set<string>()

  private isScreenTrackId(id: string): boolean {
    return this.screenTrackIds.has(id)
  }

  /**
   * 重协商：发起方直接出新 offer；应答方发 renegotiate 请求，
   * 由发起方出新 offer（应答方新增的轨会在 answer 里带回）。
   */
  private async renegotiate(): Promise<void> {
    const pc = this.pc
    if (!pc || this.stopped) return
    if (this.o.initiator) {
      try {
        const offer = await pc.createOffer()
        await pc.setLocalDescription(offer)
        await this.push('offer', JSON.stringify(offer))
        this.o.onLog('已发布重协商 offer（含屏幕共享变更）')
      } catch (e) {
        this.o.onLog('重协商失败：' + (e as Error).message)
      }
    } else {
      await this.push('renegotiate', JSON.stringify({ action: 'request-offer' }))
      this.o.onLog('已请求对端重新协商（含本端新增轨）')
    }
  }

  // ---------------- 白板数据通道（v2.2） ----------------

  private wireDataChannel(): void {
    if (!this.dc) return
    this.dc.onopen = () => {
      this.o.onLog('白板数据通道已打开')
      for (const msg of this.wbQueue) this.dc?.send(JSON.stringify(msg))
      this.wbQueue = []
    }
    this.dc.onmessage = (e) => {
      try { this.o.onWhiteboard?.(JSON.parse(String(e.data))) } catch { /* 忽略非法帧 */ }
    }
    this.dc.onclose = () => { this.o.onLog('白板数据通道已关闭') }
  }

  /** 发送白板笔画 / 清空指令；通道未就绪时排队，open 后统一 flush。 */
  sendWhiteboard(msg: WhiteboardMessage): void {
    const raw = JSON.stringify(msg)
    if (this.dc && this.dc.readyState === 'open') {
      try { this.dc.send(raw) } catch { /* ignore */ }
    } else if (this.wbQueue.length < 200) {
      this.wbQueue.push(msg)
    }
  }

  // ---------------- 通话质量采样 ----------------

  private startStats(): void {
    if (!this.o.onStats) return
    this.statsTimer = window.setInterval(() => void this.sampleStats(), 2000)
  }

  private async sampleStats(): Promise<void> {
    const pc = this.pc
    if (!pc || this.stopped || !this.o.onStats) return
    try {
      const report = await pc.getStats()
      let bytes = 0, lost = 0, packets = 0, jitter = 0, rtt: number | null = null
      let width: number | null = null, height: number | null = null, candidateType = ''
      report.forEach((s: any) => {
        if (s.type === 'inbound-rtp') {
          bytes += Number(s.bytesReceived || 0)
          lost += Number(s.packetsLost || 0)
          packets += Number(s.packetsReceived || 0)
          jitter = Math.max(jitter, Number(s.jitter || 0))
          if (s.kind === 'video' && s.frameWidth) {
            width = Number(s.frameWidth)
            height = Number(s.frameHeight || 0)
          }
        }
        if (s.type === 'candidate-pair' && s.state === 'succeeded' && s.nominated && s.currentRoundTripTime != null) {
          rtt = Number(s.currentRoundTripTime) * 1000
        }
        if (s.type === 'local-candidate' && s.candidateType) candidateType = String(s.candidateType)
      })
      const now = Date.now()
      const dt = this.lastTs ? Math.max((now - this.lastTs) / 1000, 0.001) : 1
      const kbps = this.lastTs ? Math.max(0, ((bytes - this.lastBytes) * 8) / 1000 / dt) : 0
      const dLost = Math.max(0, lost - this.lastLost)
      const dPackets = Math.max(0, packets - this.lastPackets)
      const lossRate = dPackets + dLost > 0 ? dLost / (dPackets + dLost) : 0
      this.lastBytes = bytes
      this.lastLost = lost
      this.lastPackets = packets
      this.lastTs = now
      this.o.onStats({
        inboundKbps: Math.round(kbps), packetsLost: Math.round(lost),
        lossRate: Math.round(lossRate * 1000) / 10,
        rttMs: rtt === null ? null : Math.round(rtt),
        width, height, jitterMs: Math.round(jitter * 1000), candidateType,
      })
    } catch { /* getStats 不可用时静默 */ }
  }

  stop(): void {
    this.stopped = true
    this.stopHttpPoll()
    if (this.statsTimer !== null) { window.clearInterval(this.statsTimer); this.statsTimer = null }
    if (this.presenceTimer !== null) { window.clearInterval(this.presenceTimer); this.presenceTimer = null }
    try { this.dc?.close() } catch { /* ignore */ }
    this.dc = null
    this.wbQueue = []
    this.screenStream?.getTracks().forEach((t) => t.stop())
    this.screenStream = null
    this.screenStreamId = ''
    this.screenTrackIds.clear()
    try { this.ws?.close() } catch { /* ignore */ }
    this.ws = null
    this.pc?.close()
    this.pc = null
    this.remoteStream = null
    this.remoteReady = false
    this.answered = false
    this.tracksAttached = false
    this.pendingIce = []
    this.handled.clear()
    this.chain = Promise.resolve()
  }
}
