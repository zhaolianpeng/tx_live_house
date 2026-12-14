import { useEffect, useRef, useState } from 'react'
import { get, post, fmtFen, fmtTime, stateName, stateBadge, cameraChoiceName } from '../api/client'
import type { Session, CameraChoice, Message, Review } from '../api/client'
import { useApp } from '../context'
import { PageHead, Notice, Badge, Card, Modal, Empty } from '../components/ui'
import { PeerLink } from '../rtc/peerLink'
import type { PeerState, PeerTransport, RtcStats } from '../rtc/peerLink'
import MediaToolkit from '../components/MediaToolkit'
import Whiteboard from '../components/Whiteboard'
import CallPanel from '../components/CallPanel'
import SessionDocs from '../components/SessionDocs'
import WardrobePanel from '../components/WardrobePanel'
import MoodPanel from '../components/MoodPanel'

const reportCategories = ['涉黄低俗', '赌博引流', '暴恐内容', '违法涉政', '辱骂攻击', '隐私泄露', '未成年人出镜', '诈骗诱导', '其他违规']

const peerLabel: Record<PeerState, string> = {
  idle: '未建立', waiting: '等待对端 offer', offering: '已发布 offer',
  connecting: 'ICE 协商中', connected: '跨端已连通', error: '连接失败',
}

interface PeerInfo { user_id: string; online: boolean; last_seen: string }

export default function Room({ sessionId }: { sessionId: string }) {
  const { user, navigate, toast } = useApp()
  const [session, setSession] = useState<Session | null>(null)
  const [roomToken, setRoomToken] = useState('')
  const [elapsed, setElapsed] = useState(0)
  const [busy, setBusy] = useState(false)
  const [mediaOn, setMediaOn] = useState(false)
  const [peerState, setPeerState] = useState<PeerState>('idle')
  const [peerActive, setPeerActive] = useState(false)
  const [peerDetail, setPeerDetail] = useState('')
  const [peerLogs, setPeerLogs] = useState<string[]>([])
  const [remoteOn, setRemoteOn] = useState(false)
  const [peers, setPeers] = useState<PeerInfo[]>([])
  const [signalCount, setSignalCount] = useState(0)
  const [cameraChoice, setCameraChoice] = useState<CameraChoice>('unset')
  const [chooserOpen, setChooserOpen] = useState(false)
  const [cameraBusy, setCameraBusy] = useState(false)
  const [messages, setMessages] = useState<Message[]>([])
  const [draft, setDraft] = useState('')
  const [sending, setSending] = useState(false)
  const [myReviews, setMyReviews] = useState<Review[]>([])
  const [reviewOpen, setReviewOpen] = useState(false)
  const [rating, setRating] = useState(5)
  const [comment, setComment] = useState('')
  const [reportOpen, setReportOpen] = useState(false)
  const [report, setReport] = useState({ category: '辱骂攻击', detail: '' })
  const [iceServers, setIceServers] = useState<RTCIceServer[]>([])
  const [transport, setTransport] = useState<PeerTransport | null>(null)
  const [transportDetail, setTransportDetail] = useState('')
  const [rtcStats, setRtcStats] = useState<RtcStats | null>(null)
  const [consented, setConsented] = useState(false)
  const [consentOpen, setConsentOpen] = useState(false)
  const [providerCategory, setProviderCategory] = useState('')
  const [screenStream, setScreenStream] = useState<MediaStream | null>(null)
  const [sharing, setSharing] = useState(false)
  const screenVideoRef = useRef<HTMLVideoElement | null>(null)

  // v2.2：对端屏幕流到达 / 结束时刷新播放器。
  useEffect(() => {
    if (screenVideoRef.current) screenVideoRef.current.srcObject = screenStream
  }, [screenStream])

  // ---------------- 屏幕共享（v2.2） ----------------

  async function toggleShare(): Promise<void> {
    if (sharing) {
      try { await peerRef.current?.stopScreen() } catch (e) { toast('停止失败', (e as Error).message, 'error') }
      setSharing(false)
      return
    }
    if (!peerRef.current || peerState !== 'connected') {
      toast('暂不可共享', '跨端链路连通后才能共享屏幕', 'error')
      return
    }
    try {
      await peerRef.current.shareScreen()
      setSharing(true)
      log('本端开始屏幕共享')
    } catch (e) {
      toast('共享失败', (e as Error).message, 'error')
    }
  }

  const videoRef = useRef<HTMLVideoElement | null>(null)
  const remoteVideoRef = useRef<HTMLVideoElement | null>(null)
  const streamRef = useRef<MediaStream | null>(null)
  const loopbackPcRef = useRef<RTCPeerConnection[]>([])
  const peerRef = useRef<PeerLink | null>(null)
  const tokenRef = useRef('')
  const chatEndRef = useRef<HTMLDivElement | null>(null)

  function log(line: string) {
    setPeerLogs((list) => [...list.slice(-14), new Date().toLocaleTimeString('zh-CN', { hour12: false }) + '  ' + line])
  }

  async function load() {
    try {
      const s = await get<Session>('/api/v1/sessions/' + sessionId)
      setSession(s)
      if (user?.role === 'user') setCameraChoice(s.user_camera_opt_in || 'unset')
      // 类目决定垂类提示（试穿边界 / 危机支持），只在会话加载时取一次。
      if (s.provider_id) {
        get<any>('/api/v1/providers/' + s.provider_id)
          .then((p) => setProviderCategory(p.category || '')).catch(() => {})
      }
    } catch (e) {
      toast('会话加载失败', (e as Error).message, 'error')
    }
  }

  async function loadMessages() {
    try {
      const d = await get<any>('/api/v1/sessions/' + sessionId + '/messages')
      setMessages(d.items || [])
    } catch { /* 会话不存在或无权访问时静默 */ }
  }

  useEffect(() => {
    load()
    const t = window.setInterval(load, 3000)
    return () => { window.clearInterval(t); releaseMedia() }
  }, [sessionId])

  useEffect(() => {
    get<any>('/api/v1/reviews/mine').then((d) => setMyReviews(d.items || [])).catch(() => {})
  }, [sessionId])

  useEffect(() => {
    get<any>('/api/v1/sessions/' + sessionId + '/consent')
      .then((d) => setConsented(!!d.signed)).catch(() => {})
  }, [sessionId])

  useEffect(() => {
    const t = window.setInterval(() => { if (session?.state === 'active') loadMessages() }, 2500)
    return () => window.clearInterval(t)
  }, [sessionId, session?.state])

  useEffect(() => { chatEndRef.current?.scrollIntoView({ block: 'nearest' }) }, [messages.length])

  useEffect(() => {
    if (!session?.room_id || tokenRef.current) return
    post<any>('/api/v1/rooms/' + session.room_id + '/token', {})
      .then((d) => {
        tokenRef.current = d.token || ''
        setRoomToken(tokenRef.current)
        if (d.ice_servers?.length) setIceServers(d.ice_servers as RTCIceServer[])
        if (d.transport) setTransportDetail('服务端推荐：' + d.transport)
      })
      .catch(() => {})
  }, [session?.room_id])

  useEffect(() => {
    if (!session || session.state !== 'active' || !session.started_at) return
    const tick = () => setElapsed(Math.floor((Date.now() - new Date(session.started_at).getTime()) / 1000))
    tick()
    const t = window.setInterval(tick, 1000)
    return () => window.clearInterval(t)
  }, [session?.state, session?.started_at])

  // 在线心跳：供对端显示「主播/用户是否已进入连线」。
  useEffect(() => {
    if (!session?.room_id || session.state !== 'active') return
    const beat = () => {
      void post(`/api/v1/rooms/${session.room_id}/presence`, {}).catch(() => {})
      void get<any>(`/api/v1/rooms/${session.room_id}/peers`)
        .then((d) => setPeers(d.items || [])).catch(() => {})
    }
    beat()
    const t = window.setInterval(beat, 8000)
    return () => window.clearInterval(t)
  }, [session?.room_id, session?.state])

  async function ensureToken(): Promise<string> {
    if (!session?.room_id) return ''
    if (tokenRef.current) return tokenRef.current
    const d = await post<any>('/api/v1/rooms/' + session.room_id + '/token', {})
    tokenRef.current = d.token || ''
    setRoomToken(tokenRef.current)
    if (d.ice_servers?.length) setIceServers(d.ice_servers as RTCIceServer[])
    return tokenRef.current
  }

  async function pushSignal(type: string, payload: string, token: string) {
    if (!session?.room_id) return
    await post('/api/v1/rooms/' + session.room_id + '/signal', {
      from: user?.id || 'local', type, payload,
    }, { 'X-Room-Token': token })
    setSignalCount((n) => n + 1)
  }

  // ---------------- 本地媒体 ----------------

  async function acquireLocalStream(mode: 'video' | 'audio'): Promise<MediaStream | null> {
    if (streamRef.current) return streamRef.current
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ video: mode === 'video', audio: true })
      streamRef.current = stream
      if (videoRef.current) videoRef.current.srcObject = stream
      setMediaOn(true)
      return stream
    } catch {
      toast('无法开启设备', '请检查浏览器权限，或在非 HTTPS 环境下使用 localhost', 'error')
      return null
    }
  }

  /** 本机环回自检：双 PeerConnection 验证 SDP/ICE，不参与跨端协商。 */
  async function startLoopback() {
    const stream = streamRef.current
    if (!stream) { toast('请先开启本地媒体', '环回自检需要一路本地媒体轨', 'error'); return }
    const token = await ensureToken()
    if (!token || !session?.room_id) { toast('房间令牌不可用', '', 'error'); return }
    try {
      const pc1 = new RTCPeerConnection({ iceServers: [] })
      const pc2 = new RTCPeerConnection({ iceServers: [] })
      loopbackPcRef.current.forEach((pc) => pc.close())
      loopbackPcRef.current = [pc1, pc2]
      pc1.onicecandidate = (e) => { if (e.candidate) void pc2.addIceCandidate(e.candidate).catch(() => {}) }
      pc2.onicecandidate = (e) => { if (e.candidate) void pc1.addIceCandidate(e.candidate).catch(() => {}) }
      pc2.ontrack = (e) => {
        if (remoteVideoRef.current) remoteVideoRef.current.srcObject = e.streams[0]
        setRemoteOn(true)
        log('本机环回收发成功')
      }
      stream.getTracks().forEach((track) => pc1.addTrack(track, stream))
      const offer = await pc1.createOffer()
      await pc1.setLocalDescription(offer)
      await pushSignal('selfcheck-offer', JSON.stringify(offer), token)
      await pc2.setRemoteDescription(offer)
      const answer = await pc2.createAnswer()
      await pc2.setLocalDescription(answer)
      await pushSignal('selfcheck-answer', JSON.stringify(answer), token)
      await pc1.setRemoteDescription(answer)
      toast('环回自检已启动', 'SDP/ICE 已写入 signaling-svc（selfcheck 类型，不干扰跨端协商）')
    } catch (e) {
      toast('环回自检失败', (e as Error).message, 'error')
    }
  }

  /** 真实跨端协商：每台设备只建一个 PeerConnection，信令经服务端中转。
   *  choiceOverride 用于「刚改了摄像头选择」的场景：此时 cameraChoice 这个
   *  state 尚未生效，读到的是旧值，会把刚关掉的摄像头重新打开。 */
  async function startPeer(choiceOverride?: CameraChoice) {
    if (!session?.room_id || !user?.id) return
    const choice = choiceOverride ?? cameraChoice
    if (user.role === 'user' && choice === 'unset') {
      toast('请先选择摄像头', '连麦后需先明确是否开启本地摄像头', 'error')
      return
    }
    const token = await ensureToken()
    if (!token) { toast('房间令牌不可用', '无法建立跨端链路', 'error'); return }
    if (user.role === 'user' && (choice === 'video' || choice === 'audio')) {
      await acquireLocalStream(choice)
    }
    if (user.role !== 'user' && !streamRef.current) {
      await acquireLocalStream('video')
    }
    peerRef.current?.stop()
    setRemoteOn(false)
    setPeerState('idle')
    if (remoteVideoRef.current) remoteVideoRef.current.srcObject = null
    const link = new PeerLink({
      roomId: session.room_id, token, selfId: user.id,
      initiator: user.role !== 'user', localStream: streamRef.current,
      onRemoteStream: (s) => {
        if (remoteVideoRef.current) remoteVideoRef.current.srcObject = s
        setRemoteOn(true)
      },
      onState: (s, detail) => { setPeerState(s); setPeerDetail(detail || '') },
      onLog: log,
      onTransport: (mode, detail) => {
        setTransport(mode)
        setTransportDetail(detail || (mode === 'websocket' ? '信令实时推送已建立' : 'HTTP 轮询兜底'))
      },
      onStats: (s) => setRtcStats(s),
      onSignalSent: () => setSignalCount((n) => n + 1),
      onScreenStream: (s) => setScreenStream(s),
      onWhiteboard: (msg) => {
        window.dispatchEvent(new CustomEvent('wb-remote', { detail: msg }))
      },
    })
    peerRef.current = link
    setPeerActive(true)
    log(user.role === 'user' ? '用户端作为应答方加入跨端协商' : '主播端作为发起方加入跨端协商')
    await link.start()
  }

  function stopPeer() {
    peerRef.current?.stop()
    peerRef.current = null
    setPeerActive(false)
    setPeerState('idle')
    setPeerDetail('')
    setRemoteOn(false)
    if (remoteVideoRef.current) remoteVideoRef.current.srcObject = null
    log('已断开跨端链路')
  }

  function releaseMedia() {
    peerRef.current?.stop()
    peerRef.current = null
    setPeerActive(false)
    streamRef.current?.getTracks().forEach((t) => t.stop())
    streamRef.current = null
    loopbackPcRef.current.forEach((pc) => pc.close())
    loopbackPcRef.current = []
    if (videoRef.current) videoRef.current.srcObject = null
    if (remoteVideoRef.current) remoteVideoRef.current.srcObject = null
  }

  function stopMedia() {
    releaseMedia()
    setMediaOn(false)
    setPeerState('idle')
    setRemoteOn(false)
  }

  // 用户端的显式选择：先写服务端（进入审计链），成功后才按选择申请设备权限。
  async function chooseCamera(choice: Exclude<CameraChoice, 'unset'>) {
    setCameraBusy(true)
    try {
      const wasPeer = peerRef.current !== null
      const s = await post<Session>(`/api/v1/sessions/${sessionId}/camera`, { choice })
      setSession(s)
      setCameraChoice(s.user_camera_opt_in)
      setChooserOpen(false)
      stopMedia()
      if (choice === 'video' || choice === 'audio') await acquireLocalStream(choice)
      if (wasPeer) await startPeer(choice)
      toast('已记录你的摄像头选择', cameraChoiceName[choice])
    } catch (e) {
      toast('设置失败', (e as Error).message, 'error')
    } finally {
      setCameraBusy(false)
    }
  }

  // ---------------- 会话消息 ----------------

  async function sendMessage() {
    const content = draft.trim()
    if (!content || sending) return
    setSending(true)
    try {
      const d = await post<any>(`/api/v1/sessions/${sessionId}/messages`, { content })
      setDraft('')
      if (d.blocked) {
        toast('消息未投递', d.hint || '已被内容安全策略拦截', 'error')
      } else if (d.crisis) {
        toast('你并不孤单', '已检测到危机信号：心理援助热线 12356（24 小时），紧急情况请拨打 110/120。消息已送达，平台已开启人工关怀。', 'error')
      }
      await loadMessages()
    } catch (e) {
      toast('发送失败', (e as Error).message, 'error')
    } finally {
      setSending(false)
    }
  }

  // ---------------- 会话动作 ----------------

  async function action(kind: 'start' | 'end') {
    if (kind === 'start' && !consented) {
      setConsentOpen(true)
      toast('请先签署知情同意书', '服务端会在开始连线前强制校验本人签署记录', 'error')
      return
    }
    setBusy(true)
    try {
      const s = await post<Session>(`/api/v1/sessions/${sessionId}/${kind}`, {})
      setSession(s)
      toast(kind === 'start' ? '连线已开始' : '服务已结束',
        kind === 'end' ? '按实际时长结算，未消耗金额原路退回' : '计时开始，内容安全抽检已生效')
      if (kind === 'end') stopMedia()
      if (kind === 'start') await loadMessages()
    } catch (e) {
      toast('操作失败', (e as Error).message, 'error')
      await load()
    } finally {
      setBusy(false)
    }
  }

  async function submitReport() {
    if (!session) return
    try {
      await post('/api/v1/safety/cases', { session_id: session.id, category: report.category, detail: report.detail })
      setReportOpen(false)
      toast('举报已提交', '工单将进入人工审核队列')
    } catch (e) {
      toast('提交失败', (e as Error).message, 'error')
    }
  }

  async function submitReview() {
    try {
      const d = await post<any>('/api/v1/reviews', { session_id: sessionId, rating, comment: comment.trim() })
      setReviewOpen(false)
      setComment('')
      get<any>('/api/v1/reviews/mine').then((x) => setMyReviews(x.items || [])).catch(() => {})
      toast(d.state === 'rejected' ? '评价未通过前置规则' : '评价已提交', d.hint || '', d.state === 'rejected' ? 'error' : 'ok')
    } catch (e) {
      toast('提交失败', (e as Error).message, 'error')
    }
  }

  if (!session) return <><PageHead title="连线会话" /><Card title=""><Empty text="正在加载会话…" /></Card></>

  const terminated = session.state === 'terminated'
  const ended = session.state === 'ended'
  const active = session.state === 'active'
  const isUser = user?.role === 'user'
  const isProvider = user?.role === 'provider'
  const needChoice = isUser && active && (cameraChoice === 'unset' || chooserOpen)
  const reviewed = myReviews.some((r) => r.session_id === sessionId)
  const mm = String(Math.floor(elapsed / 60)).padStart(2, '0')
  const ss = String(elapsed % 60).padStart(2, '0')
  const peerOnline = peers.filter((p) => p.user_id !== user?.id && p.online).length > 0

  return (
    <>
      <PageHead title="一对一连线" desc={'会话 ' + session.id}
        action={<button className="btn" onClick={() => navigate(isProvider ? '/host' : isUser ? '/user' : '/discover')}>返回工作台</button>} />

      {providerCategory === 'styling' && (
        <Notice tone="warn">
          <strong>穿搭顾问服务边界：</strong>试穿 / 展示仅限<strong>外穿服饰</strong>。
          画面仅实时用于搭配建议，平台不录制、不存档；引导贴身衣物、内衣、泳装展示或裸露的请求将被内容安全策略拦截并留痕。
        </Notice>
      )}
      {(providerCategory === 'emotion' || providerCategory === 'relation') && (
        <Notice tone="warn">
          <strong>情感服务说明（非医疗）：</strong>倾听与建议类服务不构成医疗诊断或心理治疗。如你正经历强烈痛苦或出现自伤念头，
          请立即拨打心理援助热线 <strong>12356</strong>（24 小时），紧急情况拨打 110 / 120；平台检测到危机信号时会自动推送援助渠道并开启人工关怀。
        </Notice>
      )}

      {terminated ? (
        <Notice tone="danger">
          <strong>该会话已被内容安全策略强制终止。</strong> {session.terminate_reason}。
          房间已关闭、媒体链路已释放、订单已原路退款，证据与审计记录已留存。如有异议可在审核工作台发起申诉复核。
        </Notice>
      ) : (
        <Notice>
          本次连线的画面、语音与<strong>文字消息</strong>均处于内容安全范围内。检测到涉黄低俗、赌博引流等高风险内容将立即拦截或断流。
          平台不录制、不提供可回放的私密视频；仅保留违规相关的最小必要证据片段与哈希摘要。
          {isUser && ' 作为用户端，本端摄像头默认为关闭，是否开启由你本人决定。'}
          {isProvider && ' 作为主播端，你只能控制自己的媒体设备，无法代用户开启摄像头。'}
        </Notice>
      )}

      {needChoice && (
        <Card title="连麦已建立 · 请选择是否开启本地摄像头" className="mt-16 camera-chooser"
          note="这是你的显式选择，将写入会话与审计链；不选择则本端不采集任何音视频">
          <div className="camera-options">
            <button className="camera-option" disabled={cameraBusy} onClick={() => chooseCamera('video')}>
              <span className="camera-icon">▣</span><strong>开启摄像头 + 麦克风</strong>
              <span className="tiny dim">双向音视频，画面进入全量抽检</span>
            </button>
            <button className="camera-option" disabled={cameraBusy} onClick={() => chooseCamera('audio')}>
              <span className="camera-icon">◉</span><strong>仅开启麦克风</strong>
              <span className="tiny dim">保持摄像头关闭，仅语音交流</span>
            </button>
            <button className="camera-option" disabled={cameraBusy} onClick={() => chooseCamera('off')}>
              <span className="camera-icon">○</span><strong>保持关闭</strong>
              <span className="tiny dim">不采集本端画面与声音，仅接收主播画面</span>
            </button>
          </div>
          {chooserOpen && <button className="btn btn-sm mt-16" onClick={() => setChooserOpen(false)}>取消更改</button>}
        </Card>
      )}

      {ended && isUser && (
        <Card title="本次服务评价" className="mt-16" note="评价经管理员审核通过后才计入服务者评分">
          {reviewed ? <div className="small dim">你已评价过本次服务，感谢反馈。</div> : (
            <div className="row">
              <span className="small muted">服务已结束，可对本次服务打分并留言。</span>
              <button className="btn btn-primary btn-sm" onClick={() => setReviewOpen(true)}>去评价</button>
            </div>
          )}
        </Card>
      )}

      <div className="grid grid-2 mt-16">
        <div>
          <div className="video-stage">
            <div className="stage-tag row">
              <Badge text={stateName[session.state] || session.state} tone={stateBadge(session.state)} />
              <Badge text={peerLabel[peerState]}
                tone={peerState === 'connected' ? 'badge-ok' : peerState === 'error' ? 'badge-danger' : peerState === 'idle' ? '' : 'badge-warn'} />
              {active && <Badge text={peerOnline ? '对端在线' : '等待对端'} tone={peerOnline ? 'badge-ok' : 'badge-warn'} />}
            </div>
            {mediaOn ? <video ref={videoRef} autoPlay muted playsInline /> : (
              <div className="stage-placeholder">
                <div className="stage-orb">◎</div>
                <div>{isUser && cameraChoice === 'unset' ? '等待你选择是否开启本地摄像头' : '本地音视频预览未开启'}</div>
                <div className="tiny mt-8">
                  {isUser ? '未做出选择前，本端不会申请摄像头或麦克风权限' : '跨端连麦会经 signaling-svc 与对端协商 SDP / ICE'}
                </div>
              </div>
            )}
            {remoteOn && (
              <div className="remote-preview">
                <video ref={remoteVideoRef} autoPlay muted playsInline />
                <span>对端画面</span>
              </div>
            )}
            {screenStream && (
              <div className="screen-preview">
                <video ref={screenVideoRef} autoPlay muted playsInline />
                <span>对端屏幕共享</span>
              </div>
            )}
            {active && <div className="stage-timer">{mm}:{ss}</div>}
          </div>

          <div className="row mt-16">
            {isUser ? (
              <>
                {active && cameraChoice !== 'unset' && cameraChoice !== 'off' && (
                  <button className="btn" disabled={cameraBusy} onClick={() => chooseCamera('off')}>关闭本地摄像头</button>
                )}
                {active && cameraChoice !== 'unset' && !chooserOpen && (
                  <button className="btn" onClick={() => setChooserOpen(true)}>更改摄像头选择</button>
                )}
              </>
            ) : (
              <button className="btn" onClick={mediaOn ? stopMedia : () => void acquireLocalStream('video')} disabled={terminated || ended}>
                {mediaOn ? '关闭本端媒体' : '开启本端音视频'}
              </button>
            )}
            {active && !peerActive && <button className="btn btn-primary" onClick={() => void startPeer()}>建立跨端连麦</button>}
            {active && peerActive && <button className="btn" onClick={stopPeer}>断开跨端连麦</button>}
            {active && peerActive && (
              <button className={'btn ' + (sharing ? 'btn-danger' : '')} onClick={() => void toggleShare()}>
                {sharing ? '停止屏幕共享' : '共享屏幕'}
              </button>
            )}
            {active && mediaOn && <button className="btn btn-sm" onClick={() => void startLoopback()}>环回自检</button>}
            {session.state === 'created' && <button className="btn btn-primary" onClick={() => action('start')} disabled={busy}>开始连线</button>}
            {active && <button className="btn btn-danger" onClick={() => action('end')} disabled={busy}>结束并结算</button>}
            <button className="btn" onClick={() => setReportOpen(true)}>举报违规</button>
          </div>
          {isUser && (
            <div className="camera-status mt-8">
              用户端摄像头：<Badge text={cameraChoiceName[cameraChoice]}
                tone={cameraChoice === 'off' || cameraChoice === 'unset' ? 'badge-warn' : 'badge-ok'} />
              <span className="tiny dim"> 由服务端校验并写入审计链，主播端无法代为开启</span>
            </div>
          )}
          {peerDetail && <div className="tiny dim mt-8">协商状态：{peerDetail}</div>}

          <Card title="WebRTC 协商日志" className="mt-16" note="WebSocket 长连优先实时推送，断线自动重连并以 HTTP 轮询兜底">
            {peerLogs.length === 0 ? <div className="empty tiny">尚未开始协商</div> : (
              <div className="rtc-log">{peerLogs.map((l, i) => <div key={i}>{l}</div>)}</div>
            )}
          </Card>

          <MediaToolkit iceServers={iceServers} transport={transport}
            transportDetail={transportDetail} stats={rtcStats} peerActive={peerActive} onLog={log} />

          {active && (
            <Whiteboard connected={peerState === 'connected'}
              send={(msg) => peerRef.current?.sendWhiteboard(msg)} />
          )}
        </div>

        <div>
          <Card title="会话信息">
            <div className="table-wrap"><table><tbody>
              <tr><td>状态</td><td><Badge text={stateName[session.state] || session.state} tone={stateBadge(session.state)} /></td></tr>
              <tr><td>服务者</td><td className="mono">{session.provider_id}</td></tr>
              <tr><td>房间</td><td className="mono">{session.room_id}</td></tr>
              <tr><td>订单</td><td className="mono">{session.order_id}</td></tr>
              <tr><td>房间令牌</td><td className="mono">{roomToken ? roomToken.slice(0, 16) + '…' : '签发中'}</td></tr>
              <tr><td>跨端链路</td><td><Badge text={peerLabel[peerState]} tone={peerState === 'connected' ? 'badge-ok' : ''} /></td></tr>
              {isUser && <tr><td>用户端摄像头</td><td><Badge text={cameraChoiceName[cameraChoice]} tone={cameraChoice === 'unset' || cameraChoice === 'off' ? 'badge-warn' : 'badge-ok'} /></td></tr>}
              {session.invitation_id && <tr><td>付费邀请</td><td className="mono">{session.invitation_id}</td></tr>}
              {session.broadcast_id && <tr><td>开播场次</td><td className="mono">{session.broadcast_id}</td></tr>}
              <tr><td>信令写入</td><td>{signalCount} 条</td></tr>
              <tr><td>预授权 / 时长</td><td>{fmtFen(session.amount_fen)} / {session.planned_minutes} 分钟</td></tr>
              <tr><td>创建时间</td><td>{fmtTime(session.created_at)}</td></tr>
              {(ended || terminated) && <tr><td>实际计费</td><td>{session.billed_minutes} 分钟 / {fmtFen(session.amount_fen)}</td></tr>}
            </tbody></table></div>
          </Card>

          <Card title="会话消息" className="mt-16" note="所有文字先过内容安全规则，命中即拦截并生成复核工单">
            <div className="chat-window">
              {messages.length === 0 ? <div className="empty tiny">暂无消息</div> : messages.map((m) => {
                const mine = m.from_user_id === user?.id
                return (
                  <div key={m.id} className={'chat-row ' + (mine ? 'mine' : '')}>
                    <div className={'chat-bubble ' + (m.state === 'blocked' ? 'blocked' : '') + (m.crisis ? ' crisis' : '')}>
                      <div className="chat-meta tiny dim">{mine ? '我' : m.from_role === 'provider' ? '顾问' : '用户'} · {fmtTime(m.created_at)}</div>
                      <div>{m.content}</div>
                      {m.state === 'blocked' && <div className="tiny chat-blocked">⛔ {m.moderation_reason || '已被拦截，未投递'}</div>}
                      {m.crisis && (
                        <div className="chat-crisis tiny">
                          <div>🆘 危机信号已识别，平台已开启人工关怀</div>
                          <div>心理援助热线 <strong>12356</strong>（24 小时）· 紧急情况 <strong>110 / 120</strong></div>
                        </div>
                      )}
                    </div>
                  </div>
                )
              })}
              <div ref={chatEndRef} />
            </div>
            <div className="chat-input row mt-8">
              <input value={draft} disabled={!active || sending}
                onChange={(e) => setDraft(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && void sendMessage()}
                placeholder={active ? '输入消息，Enter 发送（500 字以内）' : '连麦开始后可发送消息'} />
              <button className="btn btn-primary btn-sm" disabled={!active || sending || !draft.trim()} onClick={() => void sendMessage()}>发送</button>
            </div>
          </Card>

          <Card title="合规链路" className="mt-16">
            <div className="small muted" style={{ lineHeight: 2 }}>
              <div>① 实名与成年人准入 <Badge text="已校验" tone="badge-ok" /></div>
              <div>② 服务者资质审核 <Badge text="已通过" tone="badge-ok" /></div>
              <div>③ 前置风控（黑名单/频次/消费上限） <Badge text="已通过" tone="badge-ok" /></div>
              <div>④ 人民币直付订单 <Badge text="无虚拟币" tone="badge-info" /></div>
              <div>⑤ 画面/语音/文字全量检查 <Badge text="full_scan" tone={terminated ? 'badge-danger' : 'badge-ok'} /></div>
              <div>⑥ 证据哈希链与操作审计 <Badge text="可校验" tone="badge-ok" /></div>
              <div>⑦ 知情同意书（开始前置） <Badge text={consented ? '已签署' : '待签署'} tone={consented ? 'badge-ok' : 'badge-warn'} /></div>
            </div>
          </Card>

          <CallPanel sessionId={sessionId} isProvider={isProvider} isUser={isUser}
            sessionState={session.state} consented={consented}
            onSessionStarted={() => { void load(); void loadMessages() }}
            onNeedConsent={() => setConsentOpen(true)} onLog={log} />

          <SessionDocs sessionId={sessionId} isProvider={isProvider} isUser={isUser}
            sessionState={session.state} consented={consented}
            onSigned={() => setConsented(true)}
            consentOpen={consentOpen} setConsentOpen={setConsentOpen} />

          {providerCategory === 'styling' && (
            <WardrobePanel sessionId={sessionId} isUser={isUser} sessionActive={active} />
          )}
          {(providerCategory === 'emotion' || providerCategory === 'relation') && (
            <MoodPanel sessionId={sessionId} isUser={isUser} sessionState={session.state}
              providerCategory={providerCategory} />
          )}
        </div>
      </div>

      {reportOpen && (
        <Modal title="举报违规内容" onClose={() => setReportOpen(false)}
          footer={<><button className="btn" onClick={() => setReportOpen(false)}>取消</button><button className="btn btn-primary" onClick={submitReport}>提交举报</button></>}>
          <div className="field">
            <label>违规类别</label>
            <select value={report.category} onChange={(e) => setReport({ ...report, category: e.target.value })}>
              {reportCategories.map((c) => <option key={c}>{c}</option>)}
            </select>
          </div>
          <div className="field">
            <label>情况说明</label>
            <textarea rows={3} value={report.detail} onChange={(e) => setReport({ ...report, detail: e.target.value })} placeholder="请描述具体情况，便于人工复核" />
          </div>
          <Notice tone="warn">举报将生成人工审核工单；确认违规后将强制断流并对相关账号进行风险升级。</Notice>
        </Modal>
      )}

      {reviewOpen && (
        <Modal title="评价本次服务" onClose={() => setReviewOpen(false)}
          footer={<><button className="btn" onClick={() => setReviewOpen(false)}>取消</button><button className="btn btn-primary" onClick={submitReview}>提交评价</button></>}>
          <div className="field">
            <label>服务评分</label>
            <div className="star-row">
              {[1, 2, 3, 4, 5].map((n) => (
                <button key={n} className={'star ' + (n <= rating ? 'on' : '')} onClick={() => setRating(n)} type="button">★</button>
              ))}
              <span className="small dim">{rating} / 5</span>
            </div>
          </div>
          <div className="field">
            <label>评价内容（选填，300 字以内）</label>
            <textarea rows={3} value={comment} onChange={(e) => setComment(e.target.value)} placeholder="例如：讲解清晰，问题都得到了解答" />
          </div>
          <Notice tone="warn">评价文本会先过内容安全规则，通过后进入管理员审核队列；审核通过才会计入服务者评分并对外展示。</Notice>
        </Modal>
      )}
    </>
  )
}
