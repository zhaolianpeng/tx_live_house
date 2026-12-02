# 合规一对一音视频连线平台 · 总体功能架构

> 版本 v1.3 · 2026-11-10（新增预约与可服务时段、服务大厅搜索排序收藏、账户中心与数据导出、举报进度与申诉复核）
> v1.2：真实跨端 WebRTC 协商、文字消息与内容安全、服务评价闭环、主播入驻闭环、开播巡查强制关播。
> v1.1：用户端 / 主播端角色分离与付费邀请连麦链路。
> 本设计**不复刻**参考 PDF 中记载的涉案平台业务。参考文档仅用于识别技术组件与业务风险，其违法要素已在 `docs/compliance.md` 中逐项剔除。

---

## 1. 产品定义

**定位**：面向「一对一穿搭顾问（外穿服饰搭配与试穿反馈）」与「一对一情感倾听 / 关系咨询（非医疗定位）」的实时音视频服务平台。服务者以**专业资质**为核心，用户按**服务时长**购买一次服务，平台不设用户提现、不设打赏、不设抽奖、不设多级返佣；v3.23 起提供**单用途预付金币**（1 元 = 10 金币，仅用于一对一连线，不可提现/转让，未消费余额可原路退现）——见 §4.44。

**三条硬约束**

1. 任何一对一连线默认进入内容安全抽检范围，命中违规策略立即强制断流并留证。
2. 所有资金流走「用户 → 持牌支付机构 → 平台订单 → 服务者分账」的直付链路，平台不形成可自由兑换的资金池。
3. 全链路可审计：管理员操作、风控决策、内容处置、结算流水均为 append-only 日志并带哈希链校验。
4. 角色隔离由服务端强制：仅主播端可开播；用户端付费邀请、主播端接麦后才建立媒体房间；用户端是否开启本地摄像头必须由本人显式授权。

---

## 2. 功能架构分层

```
┌─────────────────────────────────────────────────────────────┐
│ 接入层   用户端工作台 / 主播端工作台 / 管理后台 / Android WebView│
├─────────────────────────────────────────────────────────────┤
│ 网关层   API Gateway :18080                                 │
│          路由 / JWT 鉴权 / 角色闸门 / 限流 / CORS / RequestID  │
├─────────────────────────────────────────────────────────────┤
│ 业务层                                                       │
│  用户域   user-svc       实名 · 年龄 · 账号状态                │
│  供给域   provider-svc   资质 · 类目 · 排班 · 评分             │
│  交易域   session-svc    开播/邀请/接麦 · 预约 · 房间 · 计时    │
│          billing-svc    订单 · 账单 · 退款 · 对账 · 分账       │
│  实时域   signaling-svc  WebRTC 信令 · 房间 Token · 心跳       │
│  安全域   safety-svc     抽检 · 机审回调 · 人审 · 断流 · 留证  │
│          risk-svc       规则引擎 · 黑名单 · 风控评分 · 审计链  │
│  支撑域   notify-svc     站内信 · 短信/邮件模板 · 事件订阅     │
│          admin-svc      审核工作台 · 巡查 · 看板 · 处置 BFF    │
├─────────────────────────────────────────────────────────────┤
│ 基础设施 MySQL · Redis · Kafka · 对象存储(证据) · 配置中心      │
│           SRS/LiveKit(媒体) · 持牌支付 · 实名认证/内容安全厂商  │
└─────────────────────────────────────────────────────────────┘
```

---

## 3. 微服务清单

| 服务 | 端口 | 职责 | 自有数据 | 依赖 |
|---|---|---|---|---|
| gateway | 18080 | 统一入口、反向代理、鉴权、**写操作角色闸门 `requiredRole`**、限流、静态资源 | 路由表、限流桶 | user-svc(公钥校验) |
| user-svc | 18101 | 注册登录、JWT、实名 KYC、成年人校验、封禁、**口令策略与登录守卫、凭证吊销（token 版本）、两步验证 TOTP、异地登录告警、在线设备列表与精确吊销、摘要重封批处理** | users, kyc_records, login_attempts, sms_codes, guard_alerts, login_nets, login_sessions | risk-svc, notify-svc |
| provider-svc | 18102 | 服务者入驻、资质审核、服务类目、排班、评分 | providers, credentials | user-svc, admin-svc |
| session-svc | 18103 | **开播/付费邀请/接麦/拒麦状态机**、用户端摄像头显式授权、预约、房间、计时计费、会话状态机、强制结束 | sessions, bookings, **broadcasts, invitations** | billing, signaling, safety, risk, provider |
| signaling-svc | 18104 | 房间 Token、SDP/ICE 信令中转、心跳、成员管理 | rooms, signals | session-svc |
| safety-svc | 18105 | 抽检策略、机审回调、人审工单、断流、证据链 | cases, evidence | session-svc, risk-svc, notify-svc |
| billing-svc | 18106 | 订单、冻结/结算、退款、分账、账单、对账 | orders, ledger, payouts | user-svc, provider-svc |
| risk-svc | 18107 | 规则引擎、设备/行为评分、黑名单、审计哈希链 | rules, events, audit_log | — |
| notify-svc | 18108 | 消息模板、发送通道适配、outbox | notifications | — |
| admin-svc | 18109 | 管理端 BFF：看板、资质审核、内容处置、封禁、登录防护转发、**摘要重封批处理转发 + 重封进度只读视图（v3.16）** | — | 聚合全部服务 |

**拆分原则**：按业务边界（域）而非技术层拆分；每个服务独占数据，跨服务只通过 HTTP API / 事件访问；网关不做业务编排，编排收敛到 session-svc（交易链路）与 admin-svc（管理链路）。

---

## 4. 核心链路

### 4.1 一对一连线（含强制合规闸门）

```
用户 → gateway → session-svc 创建预约
   ├→ risk-svc  前置风控（黑名单 / 未成年人 / 异常频次）→ 拒绝则中止
   ├→ billing-svc 创建订单并冻结金额（人民币直付，或用单用途预付金币扣减——见 §4.44）
   ├→ provider-svc 校验资质有效 + 排班可用
   ├→ signaling-svc 申请短期房间 Token（绑定 uid+room，5 分钟有效）
   └→ safety-svc 注册抽检任务（默认开启，命中即断流）
用户/服务者 ↔ WebRTC 媒体通道（生产接 SRS/LiveKit + TURN）
   └→ 心跳计时 → 结束后 session-svc 结算 → billing-svc 分账 → notify-svc 通知
异常路径：机审回调 / 人工巡查命中
   → safety-svc 生成工单 + 证据哈希
   → session-svc 强制断流、房间置为 terminated
   → risk-svc 记审计链、按规则封禁账号
   → admin-svc 工作台待复核
```

### 4.2 资金链路

```
用户支付(微信/支付宝/银联，持牌机构)
  → 机构服务端回调 POST /internal/payments/callback
     验签 → 时间窗 → nonce 去重 → 金额核对 → trade_no 幂等（详见 §4.21）
  → billing-svc：订单 frozen → paid，落一条 direction=in 流水，写审计
  → 会话完成 → 按实际分钟结算 → 平台服务费 + 服务者分账
  → 服务者提现仅可由平台对公结算发起（无用户侧提现、无 C2C 转账、无 1:N 兑换）
```

三条支付入口的分工见 §4.21：验签回调是**生产唯一**的「支付成功」来源；
`/internal/orders/{id}/pay` 需内部令牌，仅供演示链路推进状态；
`/api/v1/orders/{id}/pay` 是演示直付，限本人订单、渠道标记 `mock:`，
`APP_ENV=production` 或 `ALLOW_MOCK_PAY=false` 时直接 403。
「先把订单标成已付」这件事在前端链路里已经不可达。

资金链路的**出站方向**（结算、退款）自 v2.9 起不再直接调用 billing，而是落
`money_jobs` 幂等任务后异步投递，失败自动退避重试，超限转 `dead` 留待对账——详见 §4.22。

### 4.3 角色分离链路（v1.1）

```
[主播端 role=provider]
  POST /broadcasts  ── 网关 requiredRole=provider ──┐
                                                    ├─ session-svc requireRole(provider)
  ① 查询 provider-svc：该账号名下是否存在 approved 资质档案（防止冒用他人资质）
  ② risk-svc 前置风控：账号状态 / 实名 / 成年人 / 黑名单
  ③ 创建 Broadcast(state=live)，无 RoomID、无 SessionID、不公开推流
  ④ 写审计链 + 通知主播

[用户端 role=user]
  GET /broadcasts（仅列出 state=live 的可邀请场次）
  POST /invitations ── 网关 requiredRole=user ──┐
                                                ├─ session-svc requireRole(user)
  ① 场次必须为 live、同用户不得重复 pending 邀请
  ② risk-svc 前置风控（含单笔 / 单日消费上限）
  ③ billing-svc 创建人民币直付订单并支付（frozen → paid）
  ④ 创建 Invitation(state=pending, TTL 10min) + 通知主播
  ✗ 用户调用 /broadcasts、/broadcasts/{id}/close、
    /invitations/{id}/accept|reject → 网关直接 403

[主播端接麦]
  POST /invitations/{id}/accept（校验邀请归属本人、未超时、场次仍为 live）
  → 创建 Session(broadcast_id, invitation_id, provider_user_id, user_camera_opt_in=unset)
  → signaling-svc 申请房间（此时才创建媒体房间）
  → safety-svc 强制登记 full_scan 抽检任务
  → Broadcast.state=busy；Invitation.state=accepted；通知用户
  拒麦 / 撤回 / 超时 → billing-svc 原路退款，Invitation 终态

[连麦开始后 · 用户端]
  POST /sessions/{id}/camera {choice: video|audio|off}（仅 role=user、仅本人会话、仅 state=active）
  → 写入 Session.user_camera_opt_in + camera_decided_at + 审计链
  → 前端按 choice 申请 getUserMedia；选择 off 时不申请任何设备权限
  → 主播端无法代用户设置，调用返回 403

正常结束 / 强制断流 → Broadcast 从 busy 恢复 live，可再次受邀
```

**双重强校验**：网关 `requiredRole(method, path)` 与 `session-svc.requireRole()` 各自独立判定；绕过网关直连业务端口同样被拒。前端隐藏按钮只是可用性设计，不构成权限边界。

### 4.4 真实跨端 WebRTC 协商（v1.2）

每台设备只建一个 `RTCPeerConnection`（`web/src/rtc/peerLink.ts`），取代 v1.0 的本机双 PC 环回：

```
主播端 initiator=true                    用户端 initiator=false
  createOffer → setLocalDescription       轮询 /signals?type=offer
  POST /rooms/{id}/signal (offer)   ──►   setRemoteDescription(offer)
                                          createAnswer → setLocalDescription
  ◄──  POST /rooms/{id}/signal (answer)   POST /rooms/{id}/signal (answer)
  双端 onicecandidate → POST /signal (candidate) → 对端 addIceCandidate
  双端 ontrack → 渲染对端画面；onconnectionstatechange → 状态回显
```

- 信令均以 `X-Room-Token` 保护；**`from` 由网关注入的可信身份覆盖**，客户端不可伪造冒充对端。
- 拉取支持 `after` 增量、`exclude_from=selfId` 排除自身、`type` 过滤；同一房间两端复用同一短期令牌，一端刷新不会把另一端踢下线。
- `POST /rooms/{id}/presence` 写在线心跳（复用 signals 存储，`type=presence`），`GET /rooms/{id}/peers` 给出成员 30 秒窗口在线状态。
- 环回自检保留为独立按钮（`selfcheck-*` 信令类型），不干扰跨端协商。
- 限制：HTTP 轮询中转、仅 STUN、无 TURN/SFU；对称 NAT 与跨公网需接入 SRS / LiveKit。

### 4.5 内容安全扩展：文字消息与服务评价（v1.2）

```
文字消息  POST /sessions/{id}/messages
  → 会话成员 + state=active + 1~500 字校验
  → shared.ModerateText() 前置规则（涉黄/赌博/资金违规/站外引流等）
  → 命中：Message.state=blocked、原文仅发送者可见、对端显示占位文案
          + safety-svc 生成 medium 工单（只留 sha256 摘要，不留可回放内容）+ 审计链
  → 未命中：state=approved，双端可见

服务评价  POST /reviews（仅 role=user，仅本人 ended 会话，一会话一次）
  → 评分 1~5、文本 ≤300 字；文本命中规则直接 rejected（不进审核队列）
  → 否则 pending → 管理员 POST /reviews/{id}/moderate
  → approved 才计入 provider.rating（只按已通过评价求均值）并对匿名目录可见
  → 重复审核返回 409，避免评分被反复重算
```

`shared.ModerateText()` 是本地规则表占位实现，生产必须替换为内容安全厂商 SDK + 策略中心。

### 4.6 主播入驻闭环与开播巡查（v1.2）

```
入驻：用户 POST /providers（合规类目 + 资质材料）→ provider(profile, pending)
      → 管理员 POST /admin/reviews/{id} approve
      → provider-svc 调 user-svc 内部接口把账号 role 升级为 provider
      → notify-svc 提示「重新登录换取新 JWT」→ 进入主播端工作台开播

巡查：GET /admin/live → admin-svc 并发聚合
        session-svc /internal/live（场次 / 邀请 / 进行中连线）
        provider-svc /reviews/pending（待审评价）
        safety-svc /internal/dashboard（安全指标）
      强制关播 POST /admin/broadcasts/{id}/force-close
        → session-svc 若 busy 则同步 terminate 会话（断流 + 退款 + 证据）
        → Broadcast.state=closed、清空 room_id/session_id
        → 通知主播 + 写审计链
```

### 4.7 预约与可服务时段（v1.3）

```
主播端：POST /availabilities（provider_id 必须是本人 approved 资质）
        → 校验日期/时钟、15~120 分钟、未来 30 天内且至少 10 分钟后、同档案时段不重叠
        → Availability(state=open)
用户端：GET /availabilities（仅返回未来 open 时段）→ POST /bookings（说明过 ModerateText）
        → Booking(state=requested) + Slot(state=booked) + 站内信通知双方
        → 注意：此处不调用 billing-svc、不生成订单、不冻结金额
主播端：/confirm → confirmed ｜ /reject → rejected 并释放时段
用户端：/cancel（requested 或 confirmed）→ cancelled 并释放时段
服务者端：/provider-cancel（requested 或 confirmed）→ provider_cancelled 并释放时段（v3.20）
        —— 与用户撤回分开记状态：谁取消的是这条链路里最有信息量的字段
改期（v3.21）：服务者 /reschedule（requested|confirmed|reschedule_proposed）→ reschedule_proposed
        —— **原时段与新时段同时占位**；用户 /reschedule/accept → 时段迁移、原时段释放、状态回 resume_status
          用户 /reschedule/decline 或 24h 失效 → 释放新时段、原预约不变
        /remind（仅 confirmed）→ 只发站内信，不触发任何资金动作
主播端：/complete（仅 confirmed）→ completed 并关闭时段
惰性过期：超过时段结束 10 分钟仍未推进 → expired + 释放时段
```

**资金边界是整个设计的硬约束**：`Availability` / `Booking` 不含金额字段、不关联 `orders`。真正的付费仍只发生在「主播开播 → 用户付费邀请 → 主播接麦」链路，因此预约不会形成预付款资金池。已确认预约且主播已开播时，前端从预约页复用 `InviteModal` 走原有的直付订单流程。

### 4.8 服务大厅搜索、排序与私有收藏（v1.3）

`provider-svc.list()` 只返回 `review_status=approved` 的档案，支持 `q` / `category` / `min_rating` / `sort`（rating / price_asc / price_desc / sessions）。`q` 仅匹配展示名称、专业简介与合规类目，不引入外貌、性别等导向字段。

`Favorite` 是用户私有数据：`UNIQUE(user_id, provider_id)` 保证幂等，仅可收藏已审核档案，移除时校验归属；**不参与任何公开排序、推荐或展示逻辑**，避免用收藏数构造热度榜单。前端 `Discover.tsx` 用 300ms 防抖触发查询，星标状态从 `/favorites` 单独加载。

### 4.9 账户中心与数据可携带（v1.3）

`Account.tsx` 并发读取 `/users/me`、`/bills`、`/sessions`、`/reviews/mine`、`/bookings?scope=mine`、`/favorites`、`/appeals`、`/providers`，所有端点在服务端按 `X-User-ID` 做归属过滤。导出为本地 JSON，字段仅含本人账户、订单、会话、评价、预约、收藏与申诉；**不含密码/盐、实名证件号、音视频内容或任何第三方信息**。平台本就不保存可回放私密录屏，因此导出中没有媒体文件。

### 4.10 举报进度与申诉人工复核（v1.3）

```
举报：POST /safety/cases → SafetyCase(reporter_id=uid)
      → GET /safety/cases?scope=mine（仅本人，按 reporter_id 过滤）
申诉：POST /appeals（session_id / case_id / reason）
      → safety-svc 调 session-svc /internal/sessions/{id} 核验会话归属
      → 非参与者 403 ｜ 说明长度/内容安全不通过 400 ｜ 重复 pending 409
      → Appeal(state=pending) + 审计链 + 站内信
复核：POST /appeals/{id}/decision（仅 admin，网关 + 服务双重校验）
      → uphold / overturn / dismiss → upheld / overturned / rejected
      → 重复复核 409 ｜ 复核动作写审计链并通知申诉人
      → safety-svc /internal/dashboard 聚合 appeal_pending / appeal_total 供管理看板展示
```

### 4.11 WebSocket 长连信令（v1.4 / P0）

```
浏览器 WebSocket 握手无法带自定义头
  → 网关 serveAPI 检测 IsWSUpgrade，仅放行 /api/v1/rooms/*/ws
  → serveWebSocket 从 query 读 token / room_token：
       JWT 验签 + 房间令牌必填 + 限流 + 剥离客户端可伪造的身份头
       注入 X-User-ID / X-User-Role / X-Room-Token
       删除 query 中的 token / room_token（不下发上游访问日志）
  → ReverseProxy 处理 101 Switching Protocols（Go 1.24 原生支持 upgrade）
  → signaling-svc.serveWS 校验房间成员与令牌 → shared.UpgradeWS hijack
  → hello(ice_servers) → history(全量历史信令) → peer_join 广播
  → signal 帧：服务端以可信身份覆盖 from → 落盘 signals 表 → ack → 广播给对端
  → presence 帧：广播在线心跳；25s 服务端 ping；90s 读超时；close 返回 io.EOF
```

`shared/ws.go` 是零第三方依赖的 RFC6455 实现：文本帧 / 分片 / ping-pong / close，客户端帧强制掩码、服务端帧不掩码、单消息上限 1 MiB。前端 `PeerLink` 优先长连，失败时指数退避重连（3 次），重连窗口内 HTTP 轮询兜底，三次失败后整体降级；ICE `failed` 时由发起方 `iceRestart` 重协商；`getStats()` 每 2 秒采样下行码率、丢包、RTT、分辨率、候选类型。

### 4.12 TURN / 通话自检 / QoS（v1.4 / P0）

```
signaling-svc.issueToken → ice_servers = [STUN_URL, TURN_URL(+username/credential)]
                          transport = websocket, ws_path = /api/v1/rooms/{id}/ws
WS hello                 → 再次下发 ice_servers，已连接的 PeerConnection 用 setConfiguration 更新
APP_ENV=production      → ValidateProductionConfig 强制要求 TURN_URL，缺失拒绝启动
deploy/docker-compose   → coturn/coturn 服务 + deploy/turn/turnserver.conf（3478 / relay 端口段）
前端 preflight.ts       → 设备枚举 / getUserMedia 探测（立即 stop）/ ICE 候选收集
                          → 判定 relay 候选是否可达，输出 ready / degraded / failed
```

演示编排用固定长时凭证；生产必须换成 TURN REST API 短期凭证 + `turns:443` TLS，并按地域部署多中继。自检全程不上传任何音视频内容。

### 4.13 呼叫 / 未接 / 爽约与定时补偿（v1.4 / P0）

```
主播 POST /sessions/{id}/call（仅 provider，会话 state=created）
  → CallRecord(state=ringing, ring_seconds 5~120, expires_at)
  → 用户 POST /call/answer（仅 user，且已签署当前版本知情同意书）
       → CallRecord=answered + Session=active，计时开始
  → 用户 /call/decline 或主播 /call/cancel → 原路退款 + 补偿记录 + 通知双方 + 审计
后台 StartSweeper（默认 10s，幂等）：
  expireRingingCalls  → 超时 ringing 置 missed，refund 补偿、原路退款、通知、审计
  expireBookings       → 超过时段结束后 10 分钟的预约释放时段
  detectNoShowBookings → confirmed 预约过宽限期且未建会话 → no_show
                          释放时段 + priority_rebooking（refund_fen=0）
  completeAnsweredCalls→ 会话 ended / terminated 的 answered 呼叫收尾为 completed
另：用户可主动 POST /bookings/{id}/no-show 反馈爽约（只发站内信与权益登记）
```

补偿只有 `refund`（原路退回已支付订单）与 `priority_rebooking`（未收费预约的非资金权益）两类；**不设余额、代金券、积分、虚拟币或赔付入账**，DDL 中 `compensations.refund_fen` 对后者恒为 0。所有补偿动作写审计链并向双方发站内信。

### 4.14 知情同意 / 课前资料 / 服务小结（v1.4 / P0）

```
GET  /consents/policy → version + 全文 + content_hash（SHA-256 链摘要）
POST /sessions/{id}/consent（仅 user，agreed=true，版本匹配，会话 state=created）
     → Consent 记录 + 审计链；重复签署幂等
服务端强制闸门：Session.start 与 Call.answer 均调用 hasConsent()
     → 未签署一律 403，会话状态不变
课前资料：POST /sessions/{id}/materials（会话双方，标题 60 字 / 正文 1000 字）
     → shared.ModerateText；blocked 原文仅作者与管理员可见，对端显示占位文案
服务小结：POST /sessions/{id}/summary（仅 provider，会话 ended / terminated）
     → 覆盖写（一个会话只留一份），同样过内容安全；双方可见
```

三者只存文本与哈希摘要，不做文件托管、不录制也不提供可回放的私密视频。

### 4.15 垂类化：穿搭顾问与情感倾听（v2.0）

```
服务类目（provider-svc /api/v1/categories，受控清单）：
  styling 穿搭顾问 —— 外穿服饰搭配与试穿反馈，需形象/搭配从业证明
  emotion 情感倾听 —— 倾诉陪伴与情绪支持（非医疗），需倾听培训/心理学背景
  relation 关系咨询 —— 恋爱/婚姻/家庭关系建议（非医疗），需婚姻家庭咨询师等资质
  每个类目自带 scope 服务边界说明；入驻申请按清单校验，companion 等一律 400

内容安全（shared/moderation.go）三张表，方向各不相同：
  HighRiskPatterns（拦截）：原违规词 + 试穿边界词（内衣/贴身/泳装类画面引导）
                            + 情感虚假承诺（保证挽回/代聊代操作）
  CrisisPatterns（干预）：自杀/轻生/自残/安眠药等 —— 不拦截、不断流
  危机链路：postMessage 命中 → 消息 approved + crisis 标记照常投递
    → POST safety /internal/safety/crisis（Source=crisis，decision=pending，
      不触发 enforce 自动断流，原文只存哈希摘要）
    → 双方站内信：用户收 12356 热线 / 110 / 120 指引；
      顾问收「优先陪伴、不做刺激性回应、不给医疗建议」指引
    → session dashboard 暴露 crisis_flagged 指标，人工跟到底

知情同意书 v2（v2.0-2026-11）：服务性质按垂类重写，新增
  非医疗声明（第 2 条）、危机干预与 12356（第 3 条）、
  试穿边界与外穿服饰限定（第 4 条），签署闸门不变（start / call.answer 强制）

前端：大厅/登录/入驻/管理端文案与类目筛选垂类化；Room 按会话服务者类目
  显示试穿边界或情感服务说明；消息气泡 crisis 标记渲染 12356 热线横幅，
  发送命中时 toast 直接给出热线与「已开启人工关怀」提示。
```

设计要点：危机词与违规词**严格分离**——危机表达不能被高风险规则拦截（有单测覆盖），
否则等于把求救信息静音；试穿边界词取「画面引导短语」而非单词，
避免误伤「把外套脱了换这件」等正常搭配对话（放行有单测覆盖）。

### 4.16 垂类深化：衣橱档案与情绪自评（v2.1）

```
穿搭垂类（styling）—— 衣橱档案 + 搭配清单：
  POST /sessions/{id}/wardrobe（仅 user；网关 requiredRole + 服务层归属双重校验）
    payload: { scene, style, items:[{category,color,fit,note}] }
    受控类目：top/bottom/dress/outerwear/shoes/accessory（无贴身类目）
    → 全部文本字段过 ModerateText，命中整体拒绝不落库
    → 覆盖写：一个会话只保留最新一份（Kind=wardrobe 的 SessionMaterial）
  GET /sessions/{id}/wardrobe → 双方可读，返回结构化清单与类目中文名

情感垂类（emotion/relation）—— 服务前后情绪自评：
  POST /sessions/{id}/mood（仅 user）
    { phase: pre|post, mood:1-5, stress:1-5, note? }
    pre 限会话 created；post 限 ended/terminated；同阶段覆盖写
    → pre 且 mood≤2 返回含 12356 的关怀提示（不告警不断流）
    → 备注过内容安全，命中即拒绝
  GET /sessions/{id}/mood → 双方可读 + 量表说明（非诊断声明）
  GET /sessions/{id}/summary → mood_check 聚合 pre/post 与 mood_delta/stress_delta
```

前端：Room 按服务者类目挂载 `WardrobePanel`（用户表单 / 顾问结构化视图）
或 `MoodPanel`（前后自评、前后对比、低分关怀横幅）。

### 4.17 垂类收口：屏幕共享 / 白板 / 作品集 / 预约上下文（v2.2）

```
连线内 P2P 扩展（纯前端，不经服务端、不留存内容）：
  PeerLink.shareScreen()/stopScreen()
    getDisplayMedia → meta 信令 renegotiate{action:screen-start, streamId}
    → addTrack + 重协商；接收端按 SDP msid === 声明的 streamId 精确识别屏幕流
    → 应答方新轨经 request-offer meta 由发起方出新 offer（recvonly m-line 预留）
  DataChannel 'whiteboard' → sendWhiteboard()/onWhiteboard
    帧格式 {t:'seg'|'clear', x0,y0,x1,y1,color,width}（坐标 0~1 归一化）

作品集（provider-svc，仅文字 + 去标识化 + 双重审核）：
  POST /portfolios（仅 provider，须挂本人 approved 档案，上限 20 条）
    标题≤40 字 / 描述≤600 字 / 标签≤5 个各≤12 字
    → ModerateText 命中 400；去标识化粗检（手机号形态 / 微信号引导词）400
    → 默认 pending，写 risk 审计
  GET /portfolios/mine | POST /portfolios/{id}/remove（归属校验）
  GET /providers/{id}/portfolio → 仅 approved 对外公开
  internal：GET /internal/portfolios/pending、POST /internal/portfolios/{id}/review
  admin-svc：GET /admin/portfolios（队列）、POST /admin/portfolios/{id}/review（转发 + 审计）
  网关：POST /portfolios* → provider 角色闸门；internal 端点不经网关暴露

预约随单上下文（session-svc）：
  POST /bookings 扩展 wardrobe_snapshot（≤10 件，复用受控类目 + 内容安全）
  与 mood_snapshot（mood/stress 1~5、备注≤60 字过内容安全）
  → Booking 落库后经 scope=incoming 对服务者可见（确认前查看）
  → 通知文案提示"随单提交了衣橱快照 N 件 / 当下状态快照"
```

前端：`ProviderProfile`（公开主页：资质 / 评分 / 服务边界 / 已审案例与评价）、
HostConsole 作品集管理、Schedule 预约弹窗按类目挂衣橱 / 状态快照表单与上下文查看、
Discover 卡片直达主页。

### 4.18 TURN REST API 短期凭证与多地域 TLS 中继（v2.3 / v2.4）

```
coturn（deploy/turn/turnserver.conf 明文版；turnserver-tls.conf TLS 版）：
  lt-cred-mech + use-auth-secret + static-auth-secret=<与 TURN_SECRET 一致>
  TLS 版：listening-port=3478 + tls-listening-port=5349，cert/pkey 挂载自
  deploy/turn/certs（本地用 scripts/gen-turn-cert.sh 生成自签证书）
  compose：TURN_CONF 切换配置，映射 3478/5349，挂载证书目录只读

signaling-svc（shared.TurnCredentials）：
  每次房间令牌签发（issueToken / WS hello 的 ice_servers）：
    username   = 过期 Unix 秒（turnTTL，默认 15m，TURN_TTL 可调）
    credential = base64(HMAC-SHA1(TURN_SECRET, username))
    credentialType = password
  TURN_SECRET 为空时回退 TURN_USERNAME/TURN_CREDENTIAL（仅演示）
  TURN_URLS（逗号/分号/空白分隔，turn: 与 turns: 可混排）> 单 TURN_URL
  → 每条中继一条 iceServers 条目（浏览器按序尝试 = 地域故障切换），
    多条中继共享同一枚短期凭证（coturn REST 凭证与地址无关）

启动守卫：
  APP_ENV=production → TURN_URLS/TURN_URL + TURN_SECRET 必填，
    且必须包含至少一条 turns: TLS 中继；固定口令 / 纯明文模式拒绝启动
```

泄漏任何一枚凭证只在 TTL 内有效；与房间令牌（5 分钟轮换）解耦，
连线中途无需重协商 ICE 即可覆盖常规通话时长。

### 4.19 内容安全厂商适配层（v2.6）

```
shared.ModerateText(text) —— 唯一入口，所有文字（消息 / 评价 / 预约说明 /
  衣橱备注 / 状态备注 / 课前资料 / 服务小结 / 作品集 / 申诉）都走这条链：

  ① 危机短路：CrisisText 命中 → 直接 allowed=true（零外部依赖）
       └ 结构上保证：厂商宕机、厂商误判、本地词表都拦不掉求助表达
         命中后由会话层生成 Source=crisis 工单 + 12356 热线 + 人工介入
  ② 本地规则：HighRiskPatterns 字面 Contains（离线可用、命中即拒绝）
  ③ 厂商二次判定（MODERATION_PROVIDER=http）：
       POST {MODERATION_ENDPOINT}
       body {"text": "...", "scene": "session_message"}
       头   X-Moderation-Signature: sha256=hex(HMAC-SHA256(secret, body))
       响应 {"allowed": bool, "reason": "...", "labels": [...]}
       超时 MODERATION_TIMEOUT（默认 1500ms）；响应限读 64KB

故障策略 MODERATION_FAIL_MODE：
  closed（默认）→ 非 200 / 超时 / 非法 JSON / 缺端点 一律拒绝投递
  open          → 放行本地已通过的内容（仅内部演示，生产守卫拒绝）

可观测：房间令牌响应带 moderation:{provider, fail_mode}，
  冒烟据此断言「实际生效的通道与策略」，而不是靠读代码推断

启动守卫：
  APP_ENV=production → MODERATION_PROVIDER 必须为 http，
    且 ENDPOINT / SECRET 必填、FAIL_MODE 必须为 closed
    （纯本地规则表不得上生产）
```

调用链路仍是同步的（消息投递前完成判定），因此超时预算必须显著小于
消息 RTT 预算；`closed` 语义下故障表现为「消息发不出去」而非「静默放过」，
这是有意的合规取舍。

### 4.20 个人数据导出：服务端凭据（v2.7）

```
① POST /api/v1/account/export          申领凭据（无 body）
     频次闸门：同 uid 在 EXPORT_DAILY_LIMIT 窗口（24h）内已申领数 ≥ 上限 → 429
     建工单 export_tickets{tid, uid, expires_at, used_at, request_ip}
     返回 token = tid.exp.sig
        sig = base64url(HMAC-SHA256(EXPORT_SECRET, "export|tid|uid|exp"))
     → 审计 account.export.issue

② GET /api/v1/account/export/{token}   换取副本（一次性）
     VerifyExportTicket(token, 当前登录 uid)
       ├ 格式/有效期            → 401
       ├ 签名（含 uid）         → 401（换人使用直接失效，不靠查表兜底）
       └ 查表：归属 / 未使用     → 403 / 409
     Mutate(标记 used_at)  ← 原子抢占，保证并发下只成功一次
     聚合（见下），失败则把 used_at 清回 → 502「凭据未消耗」
     回写 counts（只计数不留内容）→ 审计 account.export.download

聚合恒以「本人视角」：
  shared.GetAs(ctx, service, path, uid, role="user", out)
     request header：X-Internal-Token + X-Gateway:1 + X-User-ID + X-User-Role
     ↑ 与网关注入等价；X-Gateway/X-User-* 在网关入口已被剥离，外部无法伪造
     ↑ role 必须是 user：sessions / bills / bookings 的列表接口对 admin
       返回全平台数据，透传会让「个人副本」变成「平台数据导出」

  八域：profile(本地 ExportView) / orders / ledger / sessions /
        reviews / bookings / favorites / appeals
  ledger 需二次裁剪：复式记账表是全量结构，按本人 orders 的 id 过滤
```

响应带 `integrity.digest = sha256(规范化 data JSON)`，用户可离线重算校验副本未被改动；
`counts` 让审计只记「导出了多少」而不必留存内容。

### 4.21 支付机构回调验签（v2.8）

```
唯一合法「支付成功」来源：
  POST /internal/payments/callback        （不经网关，/internal/* 不对外转发）
    X-Pay-Timestamp  Unix 秒
    X-Pay-Nonce      一次性随机串
    X-Pay-Signature  sha256=hex(HMAC-SHA256(PAY_SECRET, ts + "." + nonce + "." + body))
    body  {order_id, trade_no, amount_fen, status, channel, paid_at}

校验阶梯（任一不过即不落账，且不改订单状态）：
  ① 字段完整             → 400
  ② 签名（常时间比较）    → 401
  ③ 时间窗 ±PAY_CALLBACK_WINDOW（默认 5m）→ 401    挡旧报文重放
  ④ status 必须 paid      → 400                   不静默 200，否则机构不再重试
  ⑤ nonce 去重            → 409   进程内互斥串行化「查+写」，跨实例靠 pay_nonces 主键
  ⑥ 订单存在              → 404
  ⑦ amount_fen 与订单一致 → 400   挡「1 分钱买 120 元服务」，并写审计
  ⑧ trade_no 幂等：
       paid/settled + 同 trade_no → 200 {idempotent:true}，不重复记账
       paid/settled + 异 trade_no → 409（一单多付）
       refunded / 其他            → 409

落账：frozen → paid，写 trade_no / channel / paid_at，记一条 direction=in 流水，
      审计 order.pay.callback（trade_no + amount + channel）

三条支付入口的分工：
  /internal/payments/callback   验签，生产唯一入口（外部机构服务器调用）
  /internal/orders/{id}/pay     要求内部令牌，演示链路里 session-svc 推进状态用
  /api/v1/orders/{id}/pay       演示直付：限本人订单、标记 mock: 渠道、
                                ALLOW_MOCK_PAY=false 或 APP_ENV=production 时 403
```

生产守卫：`APP_ENV=production` 要求 `PAY_SECRET` 非空且 `ALLOW_MOCK_PAY=false`
（直接读环境变量判断，不用 `MockPayAllowed()` —— 它在生产恒 false，会让守卫永远通过）。

### 4.22 资金出站的可靠投递（v2.9）

```
问题（v2.8 之前）：
  session-svc ──_ = shared.Post(...)──▶ billing-svc   // 返回值被丢弃
    billing 抖动一次 →
      结算失败：用户已扣款、订单停在 paid、服务者拿不到分账
      退款失败：站内信说「已原路退回」，实际没退
    且会话/邀请/呼叫状态已推进 → sweep 不再扫到 → 永久丢失

现在：先落任务，再投递
  ① 登记  money_jobs{id = hash(kind|order_id), state=pending, next_at=now}
        Create() 语义 = 「不存在则插入，存在则原样返回」
          进程内：同一确定性主键天然唯一
          跨实例：INSERT IGNORE 依赖 kv_store 主键 (tbl_name,id)
        ⇒ 同一订单的同一动作只可能有一条任务；重复登记不覆盖已有进度
  ② 认领  Mutate：state=pending 且 now ≥ next_at → attempts++, next_at = now + MONEY_LEASE_SECONDS
        ⇒ 同一时刻只有一个执行者能投递；进程崩溃则租约到期由下一轮 sweep 接手
  ③ 投递  settle → POST /internal/orders/{id}/settle
          refund → POST /internal/orders/{id}/refund
  ④ 收敛  成功 → done + delivered_at + 审计 {kind}.delivered
          可重试失败（5xx / 网络 / 408 / 425 / 429）→ 退避 5s→15s→45s→2m15s→6m45s→20m15s
          永久失败（4xx）或 attempts ≥ MONEY_MAX_ATTEMPTS（默认 6）→ dead + {kind}.dead

为什么不会重复退钱：
  投递语义是 at-least-once —— 「已扣款、未记账」之间崩溃会重投一次。
  因此 billing 侧必须幂等：
    refunded + 再次 refund → 200 {idempotent:true}（不重复记账）
    settled  + 再次 settle → 200 {idempotent:true}（不重复加账，CAS 保证只落一次）
    settled  + refund      → 409（钱已分账给服务者，只能走线下对账）
  两者配合 ⇒ 至少一次投递 + 至多一次记账 = 恰好一次效果。

可观测：
  GET /internal/money-jobs（要求内部令牌）→ items + pending/done/dead 计数
    dead 必须能被看见，否则「钱没退」等于没告警
  补偿记录 refund_state（pending/done/dead）随 /api/v1/compensations 返回，
    用户看到「退款处理中 / 已到账 / 需人工处理」，站内信按真实结果措辞
  sweep 概览（/internal/calls/sweep）附带 money_pending / money_dead

明确不做：任务表不存卡号、不存支付凭证，只留订单号、金额与失败原因。

### 4.23 单写者不变量：时段占位与振铃呼叫（v3.0）

```
问题：靠进程内 mutex 保护的「检查再写」在多实例下不成立
  预约：读 state=open → Put(预约) → 改 state=booked
    两个请求都读到 open ⇒ 两人都预约成功，前一个的预约成孤儿
  呼叫：遍历本会话呼叫，发现 ringing 就拒绝
    两个实例各自读到「没有 ringing」⇒ 各插一条，用户被呼两次

线上化（把不变量落到存储层）

① 时段占位  claimSlot
     Mutate(slot)：仅当 state=open 且 booking_id 为空 且 时段未开始
                    → state=booked, booking_id=<新预约>
     成功后才 Put(booking)；Put 后回读校验，未落库则立刻释放占位并 500
     ⇒ 跨实例只可能有一方占位成功（SQL 下 FOR UPDATE 行锁）

② 振铃互斥  call_gates
     主键 gate:<session_id>，Create 的「不存在才插入」即互斥锁
     持有时长 = 振铃时限（租约）；释放 = 清 call_id + expires_at 设为当前
     ⇒ 跨实例只可能有一条 ringing；持有者崩溃后租约到期可被下一次呼叫接管

对账回收（跨实体无事务的补偿）
  reclaimOrphanSlots  slot.booked 或 booking_id 非空，且
                        · 占位号为空
                        · 预约不存在（占位后未落库 / 崩溃）
                        · 预约已终态（cancelled/rejected/expired/no_show）
                        · state=open 但占位号残留
                      → 释放为 open + 审计 slot.reclaim
                      主播主动 closed 的时段绝不自动复活
  reclaimCallGates    凭证的 call_id 已不在 ringing（含呼叫记录不存在）
                      → 让出凭证 + 审计 call_gate.reclaim

语义边界（诚实说明）
  这不是事务，是「CAS + 补偿」：崩溃窗口内的半成品靠对账修复，
  保证「不会双写 / 不会永久占位」，但不保证「要么全成要么全不成」。
  金融级一致性仍需同库事务或 Saga 编排（见 README 限制 #2）。

### 4.24 写接口幂等键（v3.1）

```
问题：客户端超时重试 = 真的多做一次，且是花钱的事
  POST /api/v1/sessions      建会话 + 建订单 + 推进支付
  POST /api/v1/invitations   建邀请 + 建订单 + 付款
  POST /api/v1/bookings      占时段 + 建预约
  用户看到一次「网络错误，正在重试」，后台已付了两笔 / 占了两个时段

做法：Idempotency-Key 请求头（同一次逻辑请求的多次传输复用同一个键）
  主键  idem_<hex(sha256(uid|method|path|key))[:24]>
        **包含 uid**：幂等键属于「某个用户的某次逻辑请求」，不是全局命名空间，
        否则 A 用户的键会命中 B 用户的响应（跨用户串数据）

  抢主键用 Create（不存在才插入）
   ├ 抢到      → 真实执行，落库「状态码 + 响应体」，正常返回
   ├ 已完成    → 原样回放上次响应 + Idempotent-Replay: true
   ├ 处理中    → 409（并发重试不许变成两次执行）
   └ 处理中超时 → CAS 接管重跑（IDEMPOTENCY_STALE_SECONDS，默认 60s）

不缓存的情况（宁可退化为非幂等，也不把错误固化成结果）
  · status ≥ 500        → 删除记录，客户端重试可真正重跑
  · 响应体 > 256KB      → 删除记录（大对象不入存储）
  · 无 Idempotency-Key  → 完全直通，行为与接入前一致（可渐进接入）
  · 键 > 128 字节       → 400
  · 请求无身份          → 不做幂等（避免建出不可归属的记录）

语义边界（诚实说明）
  幂等键防的是「同一逻辑请求被传输多次」，不防「客户端生成了两个不同的键」。
  记录当前不自动过期，需按 idx_user / idx_closed 定期归档 idem_keys。
```

### 4.25 内容安全的抗变体绕过与词表灰度（v3.2）

```
问题：字面匹配 + 词表编译进二进制
  匹配：strings.Contains(原文, 关键词)
    「裸聊」✓    「裸 聊」✗    「裸\u200b聊」✗    「裸　聊」✗
    「賭博」✗    「加 薇 信」✗    「涩情」✗
  ⇒ 一条规则能被一个空格绕过，而「默认全量抽检、命中即断流」正是本平台的
    合规立论；危机词同样靠字面匹配，漏识别 = 求助消息不触发关怀链路。
  运营：加词要发版；新词只能「直接上线拦截」，误杀率无观测手段。

① 归一化（只服务匹配，不影响留证与展示）
     NormalizeForMatch(text)
       全角 ASCII → 半角；全角空格按空白丢弃
       丢弃零宽/格式符（U+200B..200F、U+FEFF、U+00AD、U+2060、U+2028/2029…）
       丢弃全部标点/符号/emoji（分隔符注入是最廉价绕过手法）
       小写统一
       繁体与常见谐音近形折叠：賭→赌、澀→涩、涩→色、簧→黄、薇/威/唯→微、搏→博
       词组折叠：视讯/视屏→视频（逐字折叠补不了「繁体同义不同字」）
     ⇒ 危机识别与 block 判定共用同一条归一化，避免「拦得住违规、认不出求助」

② 词表外置（MODERATION_LEXICON → JSON）
     条目字段  keyword / category / mode(block|shadow) / scene /
               variants（同规则其它写法）/ deny_follow（命中后接这些字就不算命中）
     语义      整体替换内置词表（不做合并）——运营必须能从文件反推线上在拦什么
     热加载    POST /api/v1/safety/moderation/lexicon/reload → 原子替换 + 写审计
     校验      缺 version / entries 为空 / 关键词归一化后为空 / mode 非法 /
               危机词用 shadow / 重复词条 → 一律拒绝
     失败策略  **拒绝加载，保留上一份可用词表**（空词表 = 静默关闭审核，
               这是最危险的默认值；错误挂在状态里由管理端暴露）

③ shadow 灰度（新词先观察再拦）
     命中 shadow → 放行 + 计数 + 记录指纹（不写审计链，避免淹掉处置动作）
     指纹 = sha256(原文)[:12]，**不留原文**（原文在会话/评价里，按 id 关联复核）
     上报     POST /internal/moderation/shadow-hit → risk 服务聚合
     为什么  审核点分散在 session / provider / safety 三个服务，只报本进程计数
              会让运营误判「这个新词几乎不命中」，误杀率根本估不出来

语义边界（诚实说明）
  归一化只能覆盖有限折叠表：拼音首字母/全拼、数字符号编码、字形拆分、
  同音词穷举仍会漏——深水区需要厂商模型或语义相似度，不能靠正则兜住。
  多实例下各实例各自读挂载文件，reload 需逐实例触发（尚无配置中心推送）。
```

### 4.26 密码摘要：argon2id 与存量透明迁移（v3.3）

```
问题：迭代 SHA-256 + 独立盐列
  HashPassword(pw, salt) = sha256 迭代 5000 轮 → 64 位十六进制
  ⇒ 无算法标识：库里只有一串 hex，换算法要么改表、要么写迁移脚本猜格式
  ⇒ 无内存硬性：GPU 每秒数十亿次尝试，拖库后离线爆破几乎零成本
  ⇒ 参数不可调：强度写死在代码里，加参数就要发版

① 自描述摘要（salt 与参数都进串，校验只读一列）
     $argon2id$v=19$m=65536,t=3,p=2$<salt-b64>$<hash-b64>
     解密段：算法 / 版本 / m(内存 KiB) / t(轮数) / p(并行度) / salt / hash
     PasswordSchemeOf(hash) → argon2id | sha256-iterated | empty | unknown
     PasswordNeedsRehash(hash) → 旧格式或参数更弱时 true（**只升不降**）

② 按前缀分派 + 惰性迁移（不做批量刷库）
     VerifyPassword(pw, salt, stored)
       $argon2id$… → 解析参数 → argon2.IDKey → ConstantTimeCompare
       64 位 hex  → 旧算法 → 比对 → 额外跑一次 argon2（耗时对齐）
       user.login 校验通过且 NeedsRehash → 用本次明文重算 → Mutate 回写
                                          → 审计 auth.password.rehash
     为什么是登录时：只有密码刚校验通过时才有明文可用；其余时刻无从重算。
     未登录过的账号继续用旧格式可校验，不会把人锁在门外。

③ 三条容易漏的安全细节
     等时占位   账号不存在 / 摘要写坏 / 格式非法 → 仍跑一次 argon2 后返回 false
                否则「没注册」比「密码错」快两个数量级 = 手机号是否注册的查询机
     并发闸门   PASSWORD_ARGON2_MAX_CONCURRENCY（默认 4）
                每次校验占 m KiB，不限并发则一波登录洪水就把进程 OOM
     参数夹紧   m/t/p 来自不可信来源（库里可能被篡改或写坏）
                decode 阶段先校验区间再分配内存，m=4294967295 直接拒绝

④ 生产守卫
     m < 19456 或 t < 2（OWASP 最低配置）→ APP_ENV=production 拒绝启动
     「省 CPU」不能拿抗爆破强度去换；默认 65536/3/2 单次约 40~80ms

语义边界（诚实说明）
  仍为明文列：password_hash 未做 KMS 信封加密，拖库即拿到全部摘要。
  无全量重算：调参后靠逐账号惰性迁移，缺批处理与双参数并行期。
  无按账号锁定：只有网关令牌桶，缺登录失败次数阶梯、验证码与 MFA。
```

### 4.27 登录失败限制与撞库防护（v3.4）

```
问题：网关限速只按「IP + 服务」
  令牌桶 rate=60/s burst=120，挡住的是单机洪水。
  撞库不是洪水：字典是「手机号 → 常见口令」，每个号试几十次就够，
  分布式 IP 让它看起来完全不像攻击。而 login 此前对同一手机号没有任何次数概念。

① 计数维度：按手机号（不是按用户 ID，也不是只按 IP）
     按手机号  直接掐住「针对某个账号的撞库」，换 IP / 换设备 / 换时间都绕不过
     不按 UID  **账号不存在也要计数** —— 否则「这个号会不会被锁」就是存在性探针，
               攻击者拿阈值次数就能批量筛出平台上有哪些注册手机号
     不只看 IP 共享出口（公司/校园/运营商 NAT）会让正常用户连坐

② 策略（LOGIN_FAIL_LIMIT / LOGIN_FAIL_WINDOW / LOGIN_LOCK_SECONDS）
     窗口内失败达阈值 → 锁定；达阈值那一次直接 429 + Retry-After
     阈值内只回 401，不透露「还剩几次」（否则等于给攻击者一个倒计时器）
     **锁定期间正确口令也拒绝** —— 否则一次正确口令就能绕过锁定，
       而撞库字典里本来就可能包含正确口令
     成功登录即清零（Delete 记录），不留历史包袱
     窗口外的旧失败不计入（上个月的 4 次失败不该让今天错一次就锁）

③ 存储与隐私（表 login_attempts）
     id          lg_<sha256(phone)[:16]>，可反查解锁、不可逆
     phone_mask  139****0001，只给运营定位用
     last_ip     只存网段（IPv4 /16、IPv6 /32），够回答「是不是同一批来源」
     ⇒ 这张表不成为第二份明文手机号 / 网络日志副本

④ 计数正确性
     Mutate 存在则加、不存在则 Create 后再 Mutate，两次路径都走同一段计算，
     并发首错不会丢计数（单测：10 并发 + 第 11 次必须锁）
     锁定期内仍跑一次 argon2 等时占位，避免「已锁定」比正常校验更快

⑤ 人工通道（可用性兜底）
     GET  /api/v1/admin/login-guard          锁定数 / 跟踪数 / 策略 / 最近锁定（脱敏）
     POST /api/v1/admin/login-guard/unlock   按 phone 或 id 解锁，写审计 admin.login.unlock
     为什么必须有：硬锁本身是可用性攻击面——有人可以故意拿错口令把别人的号锁住。
     查无记录的解锁请求也留痕（「管理员以为锁了、其实是密码错了」需要被看见）。

语义边界（诚实说明）
  硬锁 = 攻击者可以用「锁别人的号」做拒绝服务；生产应叠加验证码 / 设备指纹 /
  IP 维度限速，并给合法用户一条短信验证码恢复通道，而不是只靠等 15 分钟。
  计数在存储层，但当前没有按账号的告警（同一网段批量锁定应视为撞库信号）。
```

### 4.28 个人数据导出的口令保护（v3.5）

```
问题：导出副本会离开服务器，而它装着手机号、出生日期与全部消费记录
  v2.7 把导出服务端化了，但换回来的仍是一份明文 JSON——
  本地磁盘、网盘同步、邮件附件，每一处都是拖库级的泄露面，
  平台对文件离开服务器之后的去向零控制。

① 信封格式（SealExport / OpenExportEnvelope，shared/exportseal.go）
  key        = PBKDF2-HMAC-SHA256(口令, salt[16B], 600k 轮, 32B)
  ciphertext = AES-256-GCM(key, nonce[12B], plaintext, aad="liveplatform-export")
  信封自描述：{format, v, encryption, aad, kdf{algorithm,iterations,salt_length,key_length},
              salt, nonce, ciphertext, plaintext_sha256} —— 任何标准工具照着参数就能解
  GCM 认证标签覆盖 nonce 与 AAD ⇒ 换 nonce / 改密文 / 截断 / 篡改摘要全部解不开
  同一口令两次加密盐与 nonce 均不同（防确定性加密，防「同口令互认」）

② 为什么导出用 PBKDF2，登录摘要用 argon2id
  登录是「在线、服务端控制」场景：可负担 argon2id 的内存硬性（GPU 抗性优先）
  导出是「离线、用户侧解密」场景：信封必须能被用户自己的工具打开——
    浏览器 WebCrypto、Python hashlib 都原生支持 PBKDF2，但都不原生支持 argon2id
  ⇒ 抗爆破强度上 PBKDF2-HMAC-SHA256 600k 轮即 OWASP 推荐档；可解性是硬约束

③ 工单侧（不存口令本身）
  export_tickets 新列：encrypted TINYINT(1) / pass_check VARCHAR(64)
  pass_check = base64url(HMAC-SHA256(EXPORT_SECRET, "export-pass|"+口令)[:16])
  ⇒ 校验值不是口令的存储形态：拖库者无 EXPORT_SECRET 无法离线爆破
  ⇒ EXPORT_SECRET 轮换即在途凭据全部失效（口令保护随凭据生命周期终止）

④ 语义边界（四条刻意设计）
  加密与否在申领时刻固定 —— 若换取时才决定，泄露的凭据永远能换到明文副本
  口令校验在消耗一次性凭据之前 —— 输错口令不吃 24h/3 次的申领配额
    （先消耗后校验、GCM 失败再回滚，存在并发竞口；先验校验值则无窗口）
  信封只附整段明文的 sha256（解密完整性校验），绝不附单个敏感字段的摘要
    —— 手机号空间 10^10 可枚举，附字段摘要等于把该字段送出去
  短口令在申领时即 400（<8 位）—— 这份文件会离开服务器，短口令形同虚设

⑤ 前端（web/src/pages/Account.tsx）
  申领卡片新增口令输入框（留空 = 明文导出，自主选择，路径行为不变）
  换取时带 X-Export-Passphrase，加密副本下载为 *.encrypted.json
  下载后立即用 WebCrypto 就地解密预览（importKey(PBKDF2) → deriveBits →
    AES-GCM decrypt(additionalData=aad)），失败即提示口令错误
  WebView 明文 HTTP 非 Secure Context、无 crypto.subtle 时优雅降级为提示
```

### 4.29 注册口令强度：弱口令库与模式拒绝（v3.6）

```
问题：抗爆破与撞库锁定的收益，会被「用户自己设置了 12345678」吃掉
  v3.3 argon2id 解决「拖库后难爆破」；v3.4 失败锁定解决「在线难试探」；
  但注册此前只校验长度 ≥ 8 —— 12345678 / password123 / woaini520 / 1qaz2wsx
  全部畅通无阻，而这些正是字典攻击的第一页。

① 五类检查（shared/passpolicy.go，CheckPasswordStrength，纯函数）
  常见弱口令库   整串命中，先归一化（全角→半角、小写、去空白）
                 ＡＡ123456 与 " aa 123456 " 都逃不掉
  纯数字         8~11 位数字的全部组合都在字典里
  键盘顺手序列   升序/降序/重复数字 ≥ 6 位（123456 / 876543 / 111111），
                 连续重复字符 ≥ 6 个（aaaaaa）
  常见弱词根     口令去掉数字与符号后包含 password / admin / woaini 等词根
                 → Password@12345、MyAdmin2026!、IloveYou@88 都落网
  手机号相关     含注册手机号，或数字部分是手机号的 ≥ 6 位片段
                 → 拿到手机号就等于拿到口令

② 三条边界（刻意为之）
  只在注册入口生效，登录不校验 —— 拒绝登录会立即锁死所有存量弱口令用户；
    存量风险由 argon2id 抗爆破 + v3.4 撞库锁定兜底
  拒绝原因告知本人但不回显口令原文 —— 注册是自助操作，
    「这个口令太常见」是标准 UX；回显则可能被日志/中间代理截走
  种子演示账号在启动时内部写入，不经注册入口 —— Admin@12345 若走注册
    会被弱词根规则拒绝，这正确（文档密码只是演示）

③ 阈值的取舍（防误伤）
  键盘序列与重复字符的阈值都是 6：Word@12345（5 位数字）、Wrong@11111
  （5 位重复）是冒烟/演示链路的真实形态，不能误伤
  手机号片段 ≥ 6 位才触发：5 位以内数字与手机号的碰撞太随机
  PASSWORD_REJECT_WEAK=off 可整体关闭（灰度/排障），默认开启

语义边界（诚实说明）
  内置库约百条整串 + 弱词根 + 模式规则，挡的是「字典第一页」；
  未接百万级泄露口令库与 zxcvbn 一类熵值/相似度评估（外置化是后续项）。
  当前唯一设置口令的入口是注册——改密/找回端点尚缺，
  存量弱口令用户没有自助升级路径（这也是口令策略的下一个缺口）。
```

### 4.30 修改密码：存量弱口令的自助升级（v3.7）

```
问题：v3.6 把弱口令挡在注册门外，但存量弱口令用户不能没有自救通道
  此前设置口令的唯一入口是注册——老用户想把 12345678 换掉，
  唯一的办法是重开一个账号。

① 契约：POST /api/v1/auth/change-password {old_password, new_password}
  需要登录态（网关 publicPath 白名单不含它，未登录 401）
  成功 → 200 {changed, scheme, token}（新 token 供本设备切换登录态）

② 旧口令校验与登录同源（关键设计）
  改密是「证明知道当前口令」的操作 —— 旧口令校验就是一个口令预言机，
  必须复用 v3.4 登录守卫：错误同样按手机号计数、达阈值 429、
  锁定期内拒绝改密（否则拿错误口令就能借改密通道绕锁）
  通过证明后清零计数（与登录成功同语义）
  单测证明同源：错满 5 次后改密与登录同时 429

③ 新口令过 v3.6 五类弱口令检查
  给存量用户留的窗户不能再开回弱口令；
  开关关闭时仍强制长度 ≥ 8（长度下限与弱口令开关无关）
  新旧相同 → 400（无意义提交）

④ 成功路径的副作用
  摘要重写为当前 argon2id + 盐列清空 —— 顺带完成该账号的算法迁移
    （与 v3.3 的登录时惰性迁移互补：改密比登录更早到达）
  写审计 auth.password.change（payload 只有 "self-service"，无摘要无口令片段）
  给本人发站内信「若非本人操作请立即联系平台」—— 异地改密告警的雏形

语义边界（诚实说明）
  JWT 无吊销机制：其它设备已签发的 token 在 24h 内仍有效，
  本设备靠响应里的新 token 切换，其余靠自然过期（主动吊销需 token 版本号）。
  忘记密码的重置流程仍未实现：当前只有「知道旧口令」的主动改密，
  重置需要短信验证码通道（与登录锁定的恢复通道同源，一起补）。
```

### 4.31 忘记密码重置与短信验证码通道（v3.8）

```
问题：v3.7 只解决「知道旧口令」的人——忘了口令的人仍然无路可走；
     被恶意锁定的合法用户（有人故意用错口令把别人的号锁住）同样没有恢复通道。
     两件事共用一个前提：能证明「这个手机号现在在我手上」。

① 两步契约（均匿名可达，网关 publicPath 白名单加两条）
  POST /api/v1/auth/password-reset/request {phone}   申领 6 位验证码
  POST /api/v1/auth/password-reset/confirm {phone, code, new_password}
  confirm 成功 → 200 {reset, scheme, token}

② 账号存在性不可探测（三条一起做才成立）
  申领恒 200 且 sent=true —— 未注册号同样建记录、跑同样的冷却与日限额计算
    （与 v3.4 同一条教训：「这个号能不能收到验证码」本身就是存在性探针）
  未注册号不真的投递短信（成本与骚扰），但响应形态与已注册号完全一致
  投递走异步 + 响应先写 —— 响应耗时也不因账号是否存在而不同
  confirm 的四种失败（无记录 / 过期 / 已用 / 码错）同状态同文案

③ 验证码侧防枚举
  只存 HMAC 校验值（SMS_SECRET，缺省回退 JWT_SECRET；密钥轮换即旧码全失效），
    不存明文——拖库者拿不到可用验证码
  单条码 5 次失败即作废（6 位码只有 10^6 种，5 分钟窗口不限次数就够枚举）
  重发 60s 冷却 + 24h 内 5 次上限：成本与「刷短信」一起控住
  校验失败不消耗验证码 —— 弱口令被拒后可用同一码换强口令重试

④ 成功后的副作用
  摘要重写为 argon2id + 盐列清空（顺带完成算法迁移）
  清零 v3.4 登录失败计数 —— 这是「被恶意锁定」的正规恢复通道
    （否则硬锁本身就是可用性攻击面：攻击者能靠错口令把别人锁死）
  写审计 auth.password.reset + 给本人发站内信「若非本人操作请立即联系平台」
  返回新 token 供本设备切换

⑤ 通道适配（shared/sms.go）
  SMS_PROVIDER=log  —— 只写服务日志（验证码会落盘并被采集），本地开发/冒烟用
  SMS_PROVIDER=http —— POST {phone, code, scene} + X-SMS-Signature
                        （sha256=HMAC-SHA256(SMS_SECRET, body)）
  生产守卫：APP_ENV=production 强制 http + ENDPOINT + SECRET，log 直接拒绝启动

语义边界（诚实说明）
  接具体服务商还需模板报备、发送回执与失败重试、运营商限频联动；
  验证码没有与 IP / 设备绑定（分布式刷「申领」只受日限额约束）。
  本地冒烟通过读 .run/log/user-svc.log 取码，因此 v3.8 的验证码链路也被真实跑通。
```

### 4.32 网段级撞库告警（v3.9）

```
问题：v3.4 按手机号计数能掐死「针对单个账号的撞库」，盲区是**批量**——
     拿一万个手机号各试 4 次（不到阈值），或每个号试到刚好被锁就换下一个。
     单看每个账号都「只是失败了几次」，放在网段维度看就是一次撞库。
     而运营此前只能事后翻看板，没有任何主动信号。

① 触发时机
  failLogin 里只有「本次请求刚刚触发锁定」时才调用 maybeAlertSubnet
  （普通失败不聚合：一个号打一万次只会产生一次锁定，不该反复结算）

② 判据：同网段的「被锁定账号数」
  遍历 login_attempts，筛 last_ip == 本网段 且 locked_until > now，
  按 phone_mask 去重计数 —— 记录本身按手机号派生，天然去重
  达阈值（LOGIN_ALERT_SUBNET_LOCKS，默认 5，夹紧 2~100）即告警

  为什么用锁定数而不是失败数：
    正常用户偶尔输错不会把多个账号锁掉；撞库脚本每试满一个号
    就留下一条锁定记录 —— 信噪比高得多，不会因为一次促销活动
    的全站登录失败把告警打满
  为什么按网段而不是完整 IP：
    攻击者换 IP 但常在同一个 /16（云主机、代理池段）；完整 IP 既不聚合，
    也更容易把看板变成定位到人的网络日志（v3.4 已只保留网段）
  为什么未知网段不聚合：
    ipMask == "" / "unknown" 直接返回，避免把没有可信来源的失败
    混成一条假告警（网关缺失 X-Forwarded-For 时不至于误报）

③ 去重：主键带窗口桶
  id = ga_<sha256("guard-alert|" + net + "|" + windowStart)[:16]>
  windowStart = now.Truncate(LOGIN_ALERT_WINDOW)
  Create 返回 created=false 即「同网段同窗口已告警过」→ 直接返回
  （否则一个脚本能刷出上万条告警，把真正要看的那条埋掉）

④ 告警内容与副作用
  记录：net / locks / phones（脱敏样本，最多 10 个）/ window_start / notified
  审计：auth.login.guard.alert，payload 只有
        "net=203.0.x.x locks=5 window=10m0s threshold=5"（无完整 IP、无明文号）
  通知：遍历 users，role=="admin" 且未封禁 → 站内信
        「网段 X 在 10m 内锁定了 N 个账号（样本：…），请核查是否为撞库」
  回写：notified = 成功投递人数（投递失败只 log 不阻断，避免通知故障反噬认证链路）

⑤ 管理端可见
  GET /admin/login-guard 增加 alerts（最近 5 条，按 created_at 倒序）
  与 policy.alert_subnet_locks / alert_window（口径对运营可见）
  前端「登录防护（撞库限制）」卡片新增「疑似撞库来源」区块：
  网段 / 锁定账号数 / 脱敏样本 / 已通知人数 / 时间

语义边界（诚实说明）
  只通知不封禁：是否封网段需人工判断 —— 整栋写字楼或运营商 CGNAT
  后面的正常用户会被一起误封，这类决策不能自动做。
  跨实例聚合基于各实例可见的锁定记录（SQL 下即同一张表，内存态下各自独立）。
  通知通道只有站内信，未接短信 / 电话 / IM 值班提醒。
```

### 4.33 token 版本号与凭证吊销（v3.10）

```
问题：v3.3~v3.9 把「口令换掉」做成了闭环，但 JWT 是无状态的——
     改密 / 重置之后旧 token 仍能用满 24 小时。攻击路径：
     偷 token → 用户发现异常 → 重置口令 → 攻击者照样在线到明天。
     恢复通道做完了却没有吊销，等于只关了一半的门。

① 数据模型
  users.token_ver BIGINT NOT NULL DEFAULT 0（只增不减）
  Claims.Ver int64 `json:"ver,omitempty"`：签发时取用户当前版本
  老 token 没有该字段 → 解析为 0，与存量账号初始版本一致
  → 升级这一版不会把全体用户踢下线（这是刻意选择）

② 版本 +1 的四个安全事件
  修改密码 POST /auth/change-password（与摘要重写同一个 Mutate 内完成）
  忘记密码重置 POST /auth/password-reset/confirm
  退出所有设备 POST /auth/logout-all（v3.10 新增，返回本设备新 token）
  管理员封禁 POST /users/{id}/ban（此前封禁只挡下一次登录，
    已登录的 token 能用到明天——顺带修掉）

③ 校验点：网关（唯一凭证校验点）
  serveAPI：ParseToken 后比对 claims.Ver 与用户当前版本，落后即 401
  serveWebSocket：长连同样校验（否则改密后攻击者还能重连信令）
  拒绝文案不解释内部机制：「登录状态已失效（口令已变更或已退出登录），请重新登录」

④ 版本怎么拿：缓存 + 推送（这是本版唯一的架构代价）
  网关是唯一校验点，但版本存在 user-svc：每请求回源等于给认证链路加一次 RPC
  → TOKEN_VER_CACHE_TTL（默认 5s）缓存 uid → ver
  → user-svc 吊销后主动 POST /internal/auth/token-version 推新版本（要求内部令牌）
     推送到达即生效，TTL 只是推送丢失时的兜底
  只判「落后」：claims.Ver < cur → 401；超前只可能来自缓存滞后（签名不可伪造），
     放行并记日志，避免刚换 token 的用户被自己的旧缓存挡住
  推送只增不减：迟到的旧推送不能把已吊销的 token 重新激活

⑤ 失败策略（认证链路的可用性 vs 严格性）
  回源失败但有缓存 → 退回旧值（一次抖动不该让在线用户集体 401）
  回源失败且无缓存 → fail-closed 503（TOKEN_VER_FAIL_OPEN=1 才放行）
    生产守卫拒绝 fail-open：否则 user-svc 抖一下就是吊销绕过窗口
  注意 503 与 401 的区别是刻意的：前者让客户端重试，后者要求重新登录

⑥ 前端
  账户页新增「登录设备管理 / 退出所有其它设备」
  成功后用响应里的新 token 覆盖本地登录态（本机不掉线）

语义边界（诚实说明）
  网关因此依赖 user-svc 的版本接口：缓存 5s + 推送，推送丢失时最坏延迟一个 TTL。
  生产应改为本地缓存 + 配置中心广播，或把校验下沉到 sidecar / 共享缓存。
  没有「当前在线设备列表」，因此「退出所有设备」是全集操作，不能精确踢某一台；
  MFA、异地登录告警仍未实现。
```

---

### 4.34 口令摘要的落库信封加密（v3.11）

```
问题：v3.3 的 argon2id 决定「拿到摘要之后要算多久」，不决定「攻击者有没有拿到」。
      password_hash 一直是明文列：一次 SQL 注入、一份误传备份、一个只读从库
     → 攻击者立刻握有全部用户摘要，argon2id 只是让他之后慢慢算。
      v3.3~v3.10 把在线撞库、离线爆破、旧凭证吊销都做厚了，
      唯独漏了「拖库这一刻」。

① 存储形态
  password_hash 列存：secrets:v1:<key id>:<base64(nonce || ciphertext)>
    算法 AES-256-GCM，nonce 12 字节随机（每条记录不同）
    AAD = "pwd|" + <user id>
  没有 secrets:v1: 前缀的记录 → 按明文处理（升级不停机、存量兼容）
  列宽 VARCHAR(255) → VARCHAR(512)（信封前缀 + nonce + 密文 + base64 1.37x 膨胀）

② 为什么 AAD 必须绑定用户 id
  不绑 AAD 时，「把 A 用户的密文整段搬到 B 用户那一行」是一次静默降级：
    B 用自己的口令登录 → 解密成功（密钥对）→ 拿 A 的摘要比对 → 永远不通过
    但攻击者已在做另一件事：先把自己知道口令的账号摘要密文搬过去，
    再走一遍「忘记密码」以外的一切需要口令的路径 —— 等于换掉了目标账号的凭证。
  AAD 绑 uid 后，跨行搬运在解密阶段直接失败 → 计入 unseal 失败并写审计，
  而不是「比对不通过」这种和用户输错口令混在一起的现象。

③ 密钥环 + key id（轮换不停机）
  SECRET_BOX_KEYS=kid1:b64(32B),kid2:b64(32B),...
  SECRET_BOX_KEY_ID=kid2（指向活跃项，写路径用它加密）
  轮换步骤：把新密钥追加进环 → 切 KEY_ID → 存量记录在**登录成功那一刻惰性重封**
  旧密钥必须留在环里直到 stale 归零（删早了会让那批账号登录失败）
  解封失败且 key id 不在环里 → 报出「缺失的 key id」而不是笼统的解密失败
    （否则运维只知道"有人登不上"，不知道是忘了哪把钥匙）

④ 可观测性（内部端点）
  GET /internal/auth/password-sealing（要求内部令牌）
    { enabled, key_id, total, sealed, plain, stale }
     total  用户数
     sealed 当前活跃 key 的密文条数
     plain  仍是明文的条数（升级后应单调降到 0）
     stale  仍在用旧 key id 的密文条数（轮换后应单调降到 0）
  为什么这个端点必须内部：它就是「库里有多少账号还没加密」的进度条，
  对外可见等于告诉攻击者"还有多少机会"。

⑤ 失败策略
  未配置 SECRET_BOX_KEYS → 整组关闭，SealSecret 直通返回明文
    （否则本地开发与全部现有单测立刻全挂；开发密钥由 scripts/start.sh 注入）
  APP_ENV=production → 守卫强制要求非空密钥，缺了不启动
    （防"上线忘了配、以为已经加密了"）
  写路径封不上 → 500，绝不把明文写进去
    （否则一台配错的实例就能让"加密已开启"的承诺悄悄失效）
  解封失败 → 仍跑一次等时占位再返回 401
    （不能让"这条记录解不开"变成一个和"口令错"时序不同的信号）

语义边界（诚实说明）
  这层防的是：拖库、备份泄露、从库直读、误发的数据快照。
  不防进程被拿下 —— 密钥与解密后的摘要同时在进程内存里；
  那种场景需要 HSM / 独立密钥服务 + 内存加固，属于下一层。
  也没有「全量重封批处理」：初始迁移靠逐账号惰性重封，
  一个长期不登录的账号会一直停在旧 key（stale 只能观测，不能主动清零）。
```

### 4.35 两步验证（TOTP）（v3.12）

```
问题：v3.3~v3.11 十二版都在回答同一个问题的不同侧面 ——「攻击者怎么拿到口令」。
      argon2id 拉长离线爆破、登录守卫拦在线撞库、v3.9 报网段告警、v3.10 吊销旧凭证、
      v3.11 让拖库拿到的是密文。但**没有一层回答「拿到之后呢」**：
      口令一旦泄露（钓鱼、撞库成功、被看见、被复用），攻击者就以用户身份
      走完全部业务流程 —— 包括改密、导出个人数据、发起退款。
      换句话说 v3.11 守住了「库」，守不住「号」。v3.12 把「知道什么」与
      「有什么」拆成两道门。

① 算法与参数（RFC 6238 / RFC 4226）
  TOTP-SHA1 / 6 位 / 30 秒步长 —— 都是 RFC 默认值。
    为什么不用 SHA-256：验证器 App 的默认配置就是 SHA1/6/30，改成 SHA256
    会让「Google Authenticator 扫出来的码永远不对」，而 SHA1 在 TOTP 的用法下
    没有实质弱点（HMAC-SHA1 的抗碰撞不构成瓶颈，密钥 160 位）。
  密钥：20 字节 CSPRNG → base32（无填充）32 字符。
  动态截断：offset = h[19] & 0x0f，取 h[offset:offset+4]，& 0x7fffffff，mod 10^6。
  校验窗口 skew 夹紧到 [0,1]（±30 秒，容忍时钟漂移一步）。
    skew 不放宽到 2 以上：每放宽一步等于把「猜中概率」乘一份，
    这不是可用性参数，是安全参数。
  解码密钥时容忍空格 / 连字符 / 小写 / base32 填充，但 <10 字节的密钥直接拒绝
    —— 用户手抄密钥时少抄一段，宁可报错也不能生成一个弱密钥。

② 两阶段登录（口令通过 ≠ 登录成功）
  POST /auth/login
    口令错 → 原样 401（v3.4 守卫计数不变）
    口令对 + 未启用 MFA → 直接发 token，响应附带 mfa_setup_required
      （角色在 MFA_REQUIRED_ROLES 内时为 true，前端据此提示去绑定）
    口令对 + 已启用 MFA → **不发 token**，返回：
      { mfa_required: true, ticket: <5 分钟一次性票据>, expires_in: 300 }
  POST /auth/mfa/verify
    { ticket, code } 或 { ticket, recovery_code } → 正式 token
  ticket 形态：base64(uid|exp) + "." + HMAC-SHA256(JWTSecret, "mfa-ticket|"+payload)
    只装 uid 和过期时刻，不含角色/权限（它不是凭证，是"口令已验证"的收据）
    "mfa-ticket|" 前缀做**域分离**：和访问 token 共用 JWT 密钥但不能互换，
      且两段式结构过不了 ParseToken 的三段式检查
    ticket 本身不可重放：换 token 仍需动态码，而动态码受 ③ 约束

③ 重放防护：命中的 step 必须严格递增
  服务端记 MFAStep = 上次成功消费的时间步。
  6 位码只有 10^6 种，一个码在 ±30 秒窗口内若能重复使用，
    就等于给穷举多开了一倍的口子（截获一个码可以反复试）。
  判断放在 Mutate 内部而不是"先读后写"：两个并发请求拿同一个码时，
    只有第一个能推进 step（跨实例靠 SQLTable 的行锁）。
  重放**不计入登录失败**：这通常不是攻击，而是「刚绑定完就换设备登录」——
    确认绑定用掉的那个码已经写进 MFAStep，紧接着登录必然撞上。
    把它算成错码会让正常用户在 30 秒内连输两次就被提示"动态码不正确"。
    但仍然给一句能解释现象的文案：「该动态码已被使用，请等待验证器刷新后输入新码」
    —— 否则用户只会反复重试同一个码。

④ 恢复码（没有它，MFA 上线即事故）
  10 个，形如 ABCDE-FGHJK，字母表去掉 0/O/1/I/L（手抄歧义）。
  只存 HMAC 校验值（绑定 MFA_RECOVERY_SECRET，缺省回退 JWT 密钥），
    明文只在 enable 响应里出现一次，前端要求勾选「我已离线保存」才可关闭。
  用掉即删（在同一个 Mutate 内摘掉那一项），并发用同一枚只有一次能成功。
  剩余数随 GET /auth/mfa 下发，≤2 时提示「建议重新绑定以生成新恢复码」。
  为什么不在"停用"里复用恢复码校验成功后顺手补发：停用是安全降级，
    那一刻补发的新码没有经过用户确认保存，等于把凭证丢进未读通知里。

⑤ 密钥加密与域分离（复用 v3.11 的信封）
  MFASecret / MFAPending 落库前套 AES-256-GCM 信封，AAD = "mfa|<uid>"。
  为什么必须加密：不加密的话，"加了两步验证"反而在库里多存了一份
    **可以直接生成动态码**的明文材料 —— 拖库者拿到 MFASecret 就能离线造码，
    第二因子在真实威胁模型（拖库）下直接归零。
  域分离：mfa|<uid> 与 pwd|<uid> 不同 AAD，用口令摘要的 AAD 解不开 MFA 密钥
    （有测试钉住），即使两列同处一表也不能互换。
  SECRET_BOX_KEYS 未配置时整组关闭（本地开发直通），生产守卫强制；
    封不上即 500，绝不把明文密钥写进去。

⑥ 状态迁移与强制策略
  setup   只写 MFAPending（重复 setup 覆盖上一条：用户重装 App / 换手机要能重来）
          已启用时 409 —— 否则一句话就能换绑，等于绕过"停用要三要素"
  enable  **必须用一次正确动态码确认**才置 MFAEnabled，同时生成恢复码
          否则「二维码扫不进 / 手机时钟差 40 秒」的用户被自己锁在门外，
          而且那时他还没有恢复码 —— 永久锁号。
          绑定时错码**不计**登录锁定（他还不是"已启用的用户"，输错是配置问题）
          成功后直接换发带 MFA 标记的 token（刚用动态码证明了持机，不必再登一次）
  verify  见 ②③
  disable 三要素：登录态 + 当前口令 + 一个有效动态码或恢复码
          否则"token 被盗"就等于"攻击者可以自己关掉两步验证"，
          那么两步验证在凭证泄露场景下的收益为零。
          停用后 token_ver +1（所有旧 login 立即失效）+ 审计 + 站内信
  GET /auth/mfa  { enabled, recovery_remaining, required, digits, period, algorithm, hint }
          不含密钥、不含恢复码，也不含任何可用于推演的材料

⑦ 网关闸门（策略可执行才不会退化成建议）
  MFA_REQUIRED_ROLES 命中的角色，必须手持 claims.mfa=true 的 token。
  只放行绑定所需的最小集合（mfaEnrollPath）：
    POST /auth/mfa/setup|enable|disable|verify、GET /auth/mfa、
    GET /users/me、POST /auth/logout-all
  闸门顺序：**版本校验之后、角色闸门之前**。
    反了会让已吊销 token 拿到 403「请先绑定两步验证」，客户端会把它
    当成"补个码就行"而不去重新登录 —— 症状和真实原因差了三层。
  APP_ENV=production 守卫强制 MFA_REQUIRED_ROLES 含 admin：
    高权限账号没有第二因子，等于整条审计链只需要一个口令就能改写。

语义边界（诚实说明）
  TOTP 防的是「口令泄露」与「口令复用」，不防实时钓鱼（对手可代理转发动态码）。
  那种场景需要 WebAuthn / Passkey（绑定源站），是下一层。
  也不是"设备可信"：没有设备指纹（v3.14 的设备列表来自 UA 精简解析，
  同一浏览器清 cookie 重登会出现新行），被偷的 token 仍只能靠
  改密 / 退出所有设备整体吊销（v3.10），或对可疑设备逐一踢出（v3.14）。
  恢复码用完不自动补发，需要停用后重新绑定 —— 刻意如此，见 ④。
  审计只记 auth.mfa.enable / disable / pass / recovery_used 四类事件，
  不记动态码、不记密钥、不记恢复码原文。
```

### 4.36 异地登录告警（v3.13）

```
问题：v3.9 的网段告警面向运营（「有没有人在批量撞库」），但还有一个更贴近用户的盲区——
     口令泄露之后，攻击者留下的第一个可见痕迹是**一次异地登录**，
     而「一个新网段登录成功」这件事此前完全静默：改密会发站内信（v3.7）、
     两步验证的启用停用也会发（v3.12），唯独登录本身不发。
     用户能自己发现「号在别人手里」的最早时刻，平台却没有任何信号。

① 与 v3.9 的分界（判据与对象都不同）
  v3.9：网段 × 窗口内被锁定的不同账号数 → 通知**管理员**（回答「有没有人在批量撞库」）
  v3.13：账号 × 首次出现的网段 → 通知**本人**（回答「我的号是不是在别处被用了」）
  两者共享同一隐私口径：只记网段，不记完整 IP。

② 存储形态（login_nets）
  主键 ln_<sha256(uid|net)[:16]> —— 同一账号同一网段只有一行
    → 天然去重，也省掉一层「先查再写」的竞态（Create 即幂等创建）
  字段：user_id、net（203.0.x.x）、first_seen_at、last_seen_at、login_count、
        alerted、alerted_at
  只存网段：与 login_attempts.last_ip / guard_alerts.net 同一口径，
    「登录网段记录」不能变成又一份可定位到人的网络日志。

③ 登记时机（只在登录成功之后）
  三条成功路径都登记：口令登录（login）、第二因子的动态码路径（verifyMFA）、
    恢复码路径（verifyMFA）。失败尝试不登记——那部分由 v3.4/v3.9 覆盖，
    混进来只会把噪声带进「本人可见的登录历史」。
  放在封禁检查之后：被封禁的账号不留新的网段记录。
  net = unknown（非法 X-Forwarded-For、unix socket 等）→ 不记录不通知，
    与 v3.9 的「unknown 不聚合」同源：没有可信来源的信号不拿来打扰用户。

④ 四条取舍
  **首次登录只建立基线**：每个新注册账号都收到一条「新网段登录」，
    等于把真正的信号埋掉，而且新用户根本无从判断要不要慌。
  **同一网段不重复通知**：主键即去重，第二次登录只累加次数与最近时间。
    每天从公司网段登录都收一条，用户就会开始忽略它——那时告警等于没发。
  **窗口内条数有上限**（LOGIN_NET_ALERT_MAX_PER_DAY 默认 5 / 24h，夹紧 1~50）：
    凭证泄露 + 代理池会让每个网段都触发一次，不设上限等于送攻击者一个
    「把用户通知刷爆」的开关。**刻意不允许配 0 关闭**：误配 0 让告警静默消失，
    比多发几条通知危险得多。超限后新网段仍然登记，只是不再发通知。
  **第二因子通过同样登记**：用户在另一个网段上输动态码，
    正是最该被本人看见的情形（口令步骤已登记过一次，同网段不会重复通知）。

⑤ 并发（只有第一个能通知）
  alerted / alerted_at 的置位放在 Mutate 内：两个并发请求命中同一个新网段时，
    第二个看到 Alerted 已为真就跳过（Mutate 在 MemTable 由 RWMutex 串行化，
    在 SQLTable 走 FOR UPDATE 行锁，跨实例同样只有一个赢家）。

⑥ 载荷（审计与通知同一口径）
  审计 auth.login.new_net：payload 只含 net=<网段> 与 known=<该账号已知网段数>
    不含完整 IP、不含明文手机号。
  站内信给本人：含网段（203.0.x.x 形态）与登录时间，
    文案直接给行动指引（「如非本人操作，请立即修改密码并退出所有设备」）——
    安全通知的价值在于用户看完知道该干什么，不在于把现象描述得多精确。

⑦ 自查端点
  GET /api/v1/auth/login-nets（登录态）
    { nets: [{net, first_seen_at, last_seen_at, login_count, alerted}], alert_limit, alert_window }
    nets 按 last_seen_at 倒序，最多 20 条（有界，不能变成另一份登录流水）。
  这是「在线设备列表」之前最小可用的一块：看不到设备，至少看得到来源网段，
    出现一个自己没去过的网段就是明确的行动信号（改密 + 退出所有设备）。
  响应里没有完整 IP —— 与写入侧同一口径。

语义边界（诚实说明）
  判据是网段不是设备：CGNAT / 办公网统一出口会天然合并成同一网段，
    出差与旅居会被当成新网段（所以文案给的是「确认是否本人操作」而不是「你被盗号了」）。
  依赖 X-Forwarded-For 的可信网关：直连场景只有回环地址，127.0.x.x 会作为一个网段。
  没有「常用地 / 常用时段」基线与设备指纹，也没有异地登录的**自动处置**
    （不自动改密、不自动踢会话）——通知是这一层的全部动作，处置权留给本人。
  它回答「从哪个网段来过」，不回答「哪台设备在线」（后者见 §4.37）。
```

### 4.37 在线设备列表与精确吊销（v3.14）

```
问题：v3.10 的 token 版本号把「改密 / 重置 / 退出所有设备 / 封禁」做成了即时生效的全集
     操作，但「退出所有设备」是一刀切——家里、公司、手机三台设备同时登着时，
     用户真正想要的动作是「看到有哪些设备登着，把可疑的那一台踢掉，自己这台别动」。
     没有这个能力，唯一可选的操作就是全部重登一遍，结果就是没人用它。

① 会话 id（sid）：签发即登记
  每次签发 token 生成 dev_<随机> 的 sid，写进签名载荷（claims.sid），
    并在 login_sessions 表登记一行（设备形态 / 网段 / 登录时间 / 最近活跃）。
  三条边界：
  - **sid 在签名里**：客户端改 sid 过不了签名校验；伪造的 sid 只能指向别人的
    会话，而吊销接口校验归属，查不到就 404 —— 不区分「不存在」与「不是你的」，
    猜 sid 探测不到别人的会话是否存在。
  - **老 token 不受影响**：没有 sid 的 token 只受版本号控制（升级不踢人）。
  - **签发收敛为单一入口**：issueToken 从自由函数改为 Service 方法，
    注册 / 登录 / 第二因子 / 改密 / 重置 / 退出所有设备 8 处调用点全部走它，
    「漏一处就少登记一台设备」在机制上不可能。

② 隐私口径（与 v3.4 / v3.9 / v3.13 同源）
  只存设备形态与网段，**不留存完整 UA** —— 完整 UA 本身就是一组指纹特征
  （屏幕、字体、插件、时区都在里面），账户中心不该变成又一份可定位到人的日志。
  uaHint 把 UA 精简成「浏览器 · 系统」两段（Chrome · Windows 形态），
  解析不出就如实写「未知设备」，绝不编造。

③ 网关逐请求校验 + 失败策略（与 v3.10 刻意相反）
  网关在版本校验之后、MFA 闸门之前校验 sid：
    GET /internal/auth/session-status/{sid}（内部令牌）→ {revoked, exists}。
  **sid 校验 fail-open、版本校验 fail-closed**：
  - 版本号是安全事件的兜底，必须即时且不可绕过 —— 所以 fail-closed；
  - sid 校验覆盖**每一个请求**，fail-closed 意味着 user-svc 抖一下就踢掉全站。
  因此回源失败且有旧缓存 → 沿用旧值；无缓存 → 放行并记日志；
  「缓存说已吊销」→ 继续拒绝（宁可多踢不少踢；缓存只置真不置假）。
  推送与版本号同型：user-svc 吊销后 POST /internal/auth/session-revoked，
  推送到达即生效，推送丢失时最坏延迟一个缓存 TTL。

④ 全集事件顺带标记会话行（列表如实反映事实）
  改密 / 重置 / 退出所有设备 / 封禁（含 mfa_disable）推进版本号的同时，
    把该账号全部会话行标记 revoked（reason 分别为 password_change /
    password_reset / logout_all / banned / mfa_disable）。
  否则设备列表会显示一堆实际已失效的旧会话，用户会以为「踢了没生效」。

⑤ 精确吊销端点
  POST /api/v1/auth/sessions/{sid}/revoke（登录态）
  - 不允许吊销当前会话（400）：要退出本机用「退出登录」——
    把「踢出」的语义留给其它设备，避免误伤；
  - 归属校验失败统一 404（不区分「不存在」与「不是你的」）；
  - 已吊销幂等返回 200（already=true），不重复写审计；
  - 成功写审计 auth.session.revoke（payload 只有设备形态与网段，无完整 IP）。

⑥ 列表端点与活跃度
  GET /api/v1/auth/sessions（登录态）→ {sessions:[{sid, device, net,
    created_at, last_seen_at, revoked, current}], total}
  current 标记来自 token 里的 sid（签名载荷，客户端伪造不了「我是本设备」）。
  last_seen_at 由网关回源时顺带推进（网关 5 秒缓存 → 每活跃会话至多 5 秒一次写）。
  按 created_at 倒序，最多 20 条。

⑦ 记录上限
  每账号会话行上限 50（sessionRowsMax，常量不是配置项）：超限只淘汰
    「最旧的已退出会话」，**绝不挤掉活跃行** —— 把用户正在用的设备挤出去
    等于把列表变成谎言。

语义边界（诚实说明）
  设备形态来自 UA 解析：同一台浏览器清 cookie 重登会出现新行，
    同一浏览器的多标签页合并为一行 —— 它回答「有哪些登录态」，不回答「哪台物理设备」。
  会话记录默认单实例内存存储（DATABASE_DSN 启用后落 login_sessions 表），
    重启丢失记录时 session-status 按「未吊销」返回 —— 版本号机制仍然兜底，
    少一张表不应该把正常用户挡在门外。
  sid 校验 fail-open 的窗口内（user-svc 不可用且无缓存），被踢设备的 token
    最多还能用到缓存 TTL 过期 —— 相对于「没有这个功能」仍是数量级改善，
    且版本号（fail-closed）始终兜底。
```

### 4.38 摘要重封批处理（v3.15）

```
问题：v3.11 的信封加密与密钥轮换都靠「登录时惰性重封」推进 —— 只有用户下次
     登录成功那一刻，摘要才会被重封为当前活跃密钥。长期不登录的账号会永远
     停在旧 key，密钥环里的旧密钥因此永远不能删（删了那批账号就全部解不开），
     GET /internal/auth/password-sealing 的 stale 只能观测、不能清零 ——
     运维做了轮换，却没有任何办法让轮换「完成」。

① 关键观察（这条批处理为什么可行）
  信封里包的是 argon2 摘要字符串，**不是口令本身**。
  解开旧信封、用活跃密钥重新封装同一个字符串即可 —— 重封不需要明文口令，
  整个过程与登录时的处理完全同一形态。
  反过来这也是「参数重算不可行」的原因：换 argon2 内存/迭代参数必须拿
  明文口令重算摘要，离线做不到 —— 那是摘要安全性的前提，不是缺陷。

② 处理逻辑（POST /internal/auth/password-reseal，内部令牌）
  遍历 users，按 SecretKeyIDOf(摘要) 分三类：
  - kid == 活跃 key → 原样跳过（幂等）；
  - kid == ""（明文摘要）→ 直接用活跃密钥封装；
  - kid != "" 且 != 活跃（stale）→ OpenPasswordHash 解开 → SealPasswordHash 重封。
  写库之前做**回读自检**：新密文必须能被当前密钥环解开且内容一致，
    否则放弃写入并计数失败 —— 一条坏密文写进去那个账号就永远登不上
    （AAD 写错、活跃密钥配错都在这里被挡住）。

③ 并发安全（批量遍历 × 单账号改密）
  覆盖写放在 Mutate 闭包内复核：只有记录仍是遍历时看到的那一条才覆盖；
  不同则跳过本轮（不报错），下次批处理或该用户登录时自然收敛。
  绝不把并发写入的新摘要覆盖回旧密文。
  （SQLTable 下 Mutate 走 FOR UPDATE 行锁，跨实例同样安全。）

④ 失败路径如实计数（绝不掩盖）
  旧密钥已从环里删除的记录解不开 → 计入 failed，first_error 给出
    缺失的 key id（与 v3.11 的 OpenSecret 报错同源），**保留现场不改写**。
  该账号此刻确实登不上 —— 这是旧密钥丢失的既成事实，批处理不能掩盖也不能加剧；
    运营看见 failed > 0 就知道密钥环缺了哪把钥匙。

⑤ 拒绝执行的两条守卫
  未启用加密（SECRET_BOX_KEYS 为空）→ 400：没有密钥环时「重封」只会把
    明文原样写回去，还会给运营「已处理过了」的错觉。
  外部直达 → 403（内部端点，/internal/* 不经网关）；
    管理端走 POST /api/v1/admin/password-reseal（admin-svc 转发 + 审计
    admin.password.reseal，payload 只含数量与 key id，不含任何账号标识）。

⑥ 管理端视图
  看板新增「口令摘要重封（密钥治理）」卡片：执行按钮 + 总数/重封/跳过/失败
    四格计数；文案明确 argon2 参数重算的边界。

语义边界（诚实说明）
  当前为同步全量遍历，用户量到十万级应改为异步作业 + 分批游标。
  本版只覆盖口令摘要；mfa_secret / mfa_pending 用的是**同一套信封**，
    v3.16 才一并纳入（见 §4.39 —— 只看口令侧 stale 就删旧密钥，
    会让所有两步验证用户第二步永远失败）。
  重封只解决「密钥更替」；「算法参数更替」仍只能靠登录时惰性迁移。
```

---

### 4.39 重封覆盖两步验证密钥与「旧密钥可移除」判断（v3.16）

```
问题：v3.15 的重封只处理 password_hash，但 mfa_secret / mfa_pending 用的是
     完全同一套信封（AAD 分别是 mfa|<uid> 与 mfa_pending|<uid>）。
     运维按 v3.15 的口径看到口令侧 stale=0、failed=0，据此把旧密钥从环里删掉，
     结果所有两步验证用户**第二步永远失败**：口令能过、动态码解不开。
     失败发生在解密层，用户看到"验证码不正确"，日志只有一串 failed to open ——
     排查方向完全错。这不是理论风险，是上一版亲手给出的操作结论。

① 一次遍历覆盖三个字段（不是三次批处理）
  resealField{key, get, set, open, seal} 抽象出五个动作：
    password     → PasswordHash / Open|SealPasswordHash
    mfa          → MFASecret    / open|sealMFASecret
    mfa_pending  → MFAPending   / open|sealMFASecret（同一套 AAD 段）
  三个字段共用同一段遍历、回读自检与 Mutate 复核逻辑。
  为什么不分三次：三次遍历＝三倍窗口 + 三份失败计数，还会产生"口令收敛了、
    MFA 没收敛"的部分成功状态，运营更难解释；同批跑完的不变量简单得多 ——
    一次调用要么全部收敛，要么逐字段如实报失败。
  为什么用抽象而不是复制三段循环：避免"口令那份写对了、MFA 那份抄漏一步"，
    open/seal 由抽象层传入，加密侧的口径只有一处。

② 计数口径（不改既有消费方）
  顶层 total / resealed / skipped / failed 仍是**口令维度**（v3.15 起已有看板
    与快速排障脚本在读，改口径等于让它们说谎）。
  MFA 维度并列出现：mfa_total / mfa_resealed / mfa_skipped / mfa_failed，
    以及 mfa_pending_total / mfa_pending_resealed / mfa_pending_skipped /
    mfa_pending_failed。
  mfa_total 只统计 MFASecret 非空（= 已确认过）的账号；
    pending 单独一组 —— 它是"绑定到一半"的短命密钥，混在一起会让两个口径都失真。

③ 状态端点分维度 + old_key_removable（把人的判断变成机器可读）
  GET /internal/auth/password-sealing 新增：
    mfa_total / mfa_sealed / mfa_plain / mfa_stale
    mfa_pending_total / mfa_pending_stale
    old_key_removable = SecretBoxEnabled() && 三个维度 stale 全为 0
  为什么必须算出来：v3.15 的结论是"stale 归零即可删钥匙"，而 stale 当时只覆盖
    口令侧 —— 人眼比对三个计数再下结论，正是上一版出洞的地方。
  语义边界：判断的是"没有记录引用非活跃 key"，不是"密钥环里只有一把钥匙"；
    环里多留几把不影响可用性，删不删是运维动作。

④ 未确认的绑定密钥必须一起算（否则照样锁死用户）
  setup 之后没输码的 pending 密钥是短命的，但它同样是一行引用旧密钥的密文。
  漏掉它：用户"绑定到一半 + 运维删旧密钥" → 之后 enable 永远失败，
    而口令侧与已绑定侧都是 0 stale，看起来一切正常。

⑤ 管理端只读视图（GET /api/v1/admin/password-sealing）
  admin-svc 转发内部端点，浏览器不持有内部令牌；
  走 /api/v1/admin/* 的角色闸门（网关前缀路由 + admin 角色）。
  只读转发**不写审计**：观测不是治理动作，审计链留给真正改数据的操作
    （对照：POST /api/v1/admin/password-reseal 必写 admin.password.reseal）。
  审计 payload 同步扩为「重封：口令 %d 条 / 两步验证 %d 条 / 未确认绑定 %d 条
    → 活跃密钥 %s（口令总计 %d 跳过 %d 失败 %d）」，仍不含任何账号标识。

⑥ 前端（管理端「摘要与两步验证密钥重封」卡）
  迁移进度四格（账号总数 / 已加密 / 明文待迁移 / 旧密钥）+ 口令与 MFA 两组
    重封计数 + 三个 Badge（已绑定 MFA 旧密钥数 / 未确认绑定旧密钥数 /
    旧密钥是否可移除）。
  失败时红色提示明确写"旧密钥不能移除 —— 这批记录一旦失去旧密钥就再也解不开"，
    而不是只显示一个失败数字。

⑦ 反证测试（钉住上一版的洞）
  手工把口令摘要只重封到 k2、随即删掉 k1：
    第一步登录 → ticket 成功（口令侧确实收敛了）；第二步 → 401（MFA 解不开）。
  再验证事后批处理：口令侧零重封、MFA 侧计数失败、保留现场（kid 仍 k1）。
  这一条用例的价值不在"批处理能用"，而在"只清口令侧就删钥匙确实会锁死用户"。

语义边界（诚实说明）
  仍是同步全量遍历；argon2 参数重算依旧必须拿明文口令，只能靠登录惰性迁移。
  old_key_removable=false 时可能只是"还有账号没登录过"，跑一次批处理即可收敛；
    为 true 也不代表环里只剩一把钥匙，删钥匙前仍应确认密钥环配置文件本身。
```

### 4.40 优雅停机与无人值守巡检（v3.19）

```
问题：v3.17 / v3.18 回答了「跑起来」与「存下来」，没回答「停下来」与
     「坏掉怎么知道」。systemctl restart 在上一版之前是一次硬中断 ——
     十个服务全部没有信号处理，Go 进程收到 SIGTERM 就地退出：
     在途请求（下单、支付回调、开播、审计写入）被截断，客户端拿到的是
     连接重置而不是「稍后重试」。而重启恰恰是运维每天都要做的事
     （发布、改配置、切库）。
     另一半是「没人看着」：端口活着而 MySQL 只读、磁盘写满、备份三天没成功，
     业务照样在坏，而这些都不会让 /healthz 变红。

① 停机的三段式（shared/shutdown.go）
   Serve / serveWithDrain 接管 SIGTERM / SIGINT：
     a) draining.Store(true) → /healthz 立即 503 + Retry-After
        为什么先摘流量：优雅停机的前提是「不再有新请求进来」。
        只 Shutdown 不摘流量，负载均衡仍会把新连接打到这个进程，
        Shutdown 会立刻拒绝它们 —— 那是「快速失败」而不是「优雅」。
        503 + Retry-After 让上游知道「稍后再试」，而不是「这个服务挂了」。
     b) srv.Shutdown(ctx) → 等在途请求自然结束，最长 drainTimeout = 10s
     c) 超时则如实记录「drain 已到上限」并退出，不假装等完
  10 秒的依据：systemd 侧 TimeoutStopSec=20，必须留足余量。
    否则 systemd 会补一刀 SIGKILL —— 前面等的全白等，而且日志里看不到
    「被强杀」，只看到服务消失（这正是最难排查的那类问题）。
  上层接入成本为零：ListenAndServe 改为调 Serve，十个服务各自一行，
    不需要每个 svc 自己写 signal.Notify（漏写一处就等于那个服务没有优雅停机，
    而这种遗漏在测试里几乎不会暴露）。

② WebSocket 长连必须单独关（signaling）
  hijack 之后的连接不被 http.Server.Shutdown 跟踪 —— 它已经不是
  「一个正在处理的请求」，而是被业务代码接管的裸 TCP。
  不主动关的后果不是「等 10 秒」，而是「等满 10 秒再被 SIGKILL」，
  期间客户端以为自己还连着，直到 TCP 超时才发觉（房间里的对端也一直等）。
  因此 hub 新增 closeAll()：清空 rooms 后逐个 conn.Close() + c.finish()，
  通过 shared.OnShutdown 注册 —— 由服务自己决定关什么，shared 不反向依赖业务。
  为什么用钩子而不是在 shutdown.go 里直接 import signaling：
    依赖方向。shared 是被所有服务依赖的底座，反过来依赖业务包会成环，
    也会让 shared 的单测被迫拉起信令依赖。

③ 巡检五项（deploy/healthcheck.sh，cron 每 5 分钟）
   端口   ：十个 healthz 逐个打，全部 200
            不接受「网关 200 就算全好」—— 网关聚合是尽力而为，
            服务挂了它也可能只是少列一项（而接口本身仍是 200）。
   MySQL ：能写（CREATE TABLE IF NOT EXISTS 探针表），不只是「能连上」
            「能连上但写不进」有真实成因：只读从库、磁盘满、表锁、
            账号缺 INSERT 权限。而落库是 v3.18 的全部前提。
   磁盘   ：水位 < DISK_MAX_PCT（默认 90）
   备份   ：最近一份 < BACKUP_MAX_AGE_H（默认 26）
            每日 02:30 备份，超过 26 小时说明至少漏了一轮 ——
            「备份文件存在」不等于「今天的备份成功」。
   日志   ：**没有存储回退**（关键项）
            DATABASE_DSN 配错时服务不会崩，它会静默退回内存表
            （shared.NewTable 的分支）。那是最危险的状态：看板全绿、
            所有接口正常、重启才丢数据。
            所以判据不是「有没有报错」，而是「有没有出现回退标记」。
  告警：追加 alert.log（时间戳 + 明细），可选 POST ALERT_WEBHOOK。
        没配 webhook 也不静默 —— 文件本身就是留痕，cron 的 stdout 另进 syslog，
        两条独立通道，任一条能活下来。
        退出码语义：0 = 全好 / 1 = 有异常（cron、监控系统可直接消费，
        不需要解析文本）。

④ 验证方式（都是可复现的，不是「看起来对」）
  优雅停机：十服务整体 restart → 十条「收到停机信号 … 已优雅退出（drain 0s）」
          全部出现；status.sh 十端口 200。
          在途请求用单测钉住：真实端口 + 慢处理器，停机时该请求仍拿到 200、
          新连接被拒 —— 这是「优雅」二字唯一可验证的定义。
  巡检三条路径：正常运行 exit=0（OK ports=10 disk=57%）；
          DISK_MAX_PCT=1 → 磁盘告警 exit=1；
          HEALTH_PORTS="18080 19999" → healthz 异常: 19999(000)。
          三种都测过，因为只测「正常时返回 0」等于没测 ——
          一个永远 exit 0 的脚本也能通过。

语义边界（诚实说明）
  巡检只覆盖「进程 / 依赖 / 磁盘」三个维度，**不做业务正确性验证** ——
    业务校验仍是冒烟脚本（479 条）与审计链重算（valid=true），属人工 / CI 环节。
  ALERT_WEBHOOK 是直接 POST JSON，无重试、无去重：每 5 分钟一条重复告警
    会淹没值班群，接真实 IM 前应先加抑制窗口（同一告警 N 分钟内只发一次）。
  巡检发现异常不会自动修复（不重启、不清理、不扩容）——
    自动处置需要「如何判断已恢复」的判据，当前只有「现象」没有「因果」，
    贸然自动化会把一次磁盘慢放大成一次集群抖动。
  drain 的 10 秒是上限不是保证：长作业（全量重封批处理这类）仍可能被截断，
    正确做法是把这类作业做成可重入的幂等批（v3.15 起已满足）。
```

### 4.41 服务者侧取消预约（v3.20）

```
问题：预约链路的双端权力不对称。用户有 cancel（撤回），服务者有 confirm /
     reject（仅待确认）/ complete；一旦 confirm 之后，服务者**没有任何出口** ——
     只剩「拖到时段结束由用户标 no-show」（计入爽约、触发补偿），
     或「私下求用户自己撤回」（责任记录落在用户头上）。
     第一个选项把代价转嫁给用户，第二个选项把责任算错，两个都不是产品。

① 与用户撤回分开记状态
   provider_cancelled  ≠  cancelled
   「谁取消的」是这条链路里最有信息量的字段：混成一个状态，责任计数无从统计，
   而服务者侧取消率是「服务质量」最直接的先行指标（比差评更早、更密）。
   归属校验用 ProviderUserID（账号）而不是 ProviderID（档案）：
   一个账号可以有多份资质档案，档案换绑后旧预约仍属于同一个人。

② 原因必须是枚举
   schedule_conflict / illness / equipment / other，可选 note ≤200 字并过内容安全。
   为什么不允许自由文本：这段文案要原样推送给用户，开放输入会被用来塞联系方式、
   导流话术甚至辱骂；而「平台替你转述」恰恰是这类字段最容易被滥用的地方。
   校验顺序刻意是「先原因、后 note」：原因缺失是最常见的客户端 bug，
   先挡住它可以让 note 的检查不必为半成品请求做无用功。

③ 记账：提前量比次数更能说明问题
   lead_minutes = 取消时刻距时段开始还有多少分钟（负数=已过点）。
   「提前一天说」与「开场前十分钟说不来了」是同一种操作的两种性质：
   前者是正常的排期调整，后者是让用户白等。只按次数统计会把二者抹平，
   所以计数按次数、证据按提前量 —— 管理员看到的是「3 次，最近一次提前 8 分钟」。

④ 责任计数与告警（不做自动处置）
   口径：按 ProviderID + status=provider_cancelled + cancelled_at 落在滚动 30 天内。
   用滚动窗口而不是自然月：否则「月底两次 + 月初两次」会分落在两个自然月，
   各自都不触发阈值 —— 这是所有按月计数都会有的缝。
   用户撤回**不计入**：那是另一方的动作，混在一起等于让服务者替用户背锅。
   达 3 次 → 通知全部管理员（GET /internal/users/admins，只回 id；
   封禁账号不发，因为他自己都进不了管理端）。
   去重键 pca_<providerID>_<YYYY-MM-DD>：同一天最多惊动一次 ——
   一次故障连发十条会把真正的信号埋掉，而「每天提醒一次」本身就是压力。
   为什么不做自动下架/扣分/封禁：判据只有次数与提前量，没有因果。
   自动处罚会把一次突发疾病变成一次误封（与 v3.19 巡检同一种立场：
   只有现象没有因果时，自动化只会放大误判）。

⑤ 资金与时段边界
   预约阶段不产生资金（见 §4.x 预约与可服务时段），所以这里**没有退款动作**，
   但用户通知里必须明说「没有扣费」—— 用户看到「被取消」的第一反应就是
   「我的钱呢」，少这一句，所有技术正确都会被理解成敷衍。
   取消必须立刻 releaseSlot：否则这个时间窗永远卡在 booked，
   服务者自己也没法再放出来（reclaimOrphanSlots 要等到过期才兜底）。
   Mutate 内复核状态：并发下可能已被用户撤回或已过期，不能把终态覆盖回可取消态。

语义边界（诚实说明）
  这是「第三条路」，不是「无成本退出」：取消会写审计、计入责任、通知用户，
  三次就会惊动运营。想真正降低取消率，需要的是排期工具（改期 / 时段提醒），
  而不是把取消做得更顺滑 —— 改期能力（把已确认的预约平移到另一个时段）
  本版未做，是下一步。
  计数按服务者档案聚合，一个账号多份档案时各自独立计数；跨档案的「同一人
  反复取消」需要人工合并判断，当前不做自动关联（档案换绑会让自动关联误伤）。
```

### 4.42 改期提议（v3.21）

```
问题：v3.20 给了「取消」这条出口，但取消是把这次服务清零 —— 用户丢时间、
     服务者丢收入、双方各付一次沟通成本。真实场景里服务者想说的往往不是
     「不做了」，而是「换个时间行不行」（临时出差 / 设备故障 / 会议撞车）。
     没有改期路径，这些场景只能被迫退化成取消。

① 提议期间两个时段同时占位（本版最重要的不变量）
  original slot：仍 booked（booked 的是这单）—— 一旦释放，别人几秒内就会抢走；
    用户拒绝提议回来发现「原来的时间没了」，改期就从补偿变成惩罚。
  proposed slot：也 booked（同一 booking 号）—— 否则用户点「接受」的瞬间
    可能已被别人订走，accept 变成一次必然失败的点击。
  代价是同一单占两个时段，因此 reclaimOrphanSlots 必须能识别「改期残留」：
    槽位既不是 b.SlotID 也不是 b.ProposedSlotID → 清掉（拒绝时释放失败的兜底）。
  同时把 v3.20 的 provider_cancelled 纳入终态清理 —— 上一版漏了这一项，
    取消后若释放失败，那个时段会一直卡在 booked 直到过期。

② 状态回 resume_status，而不是一律回 confirmed
  提议可以发生在 requested（用户申请了 A，服务者说改到 B 更好）与 confirmed 两种状态。
  提议失效/被拒时，必须回到**提议前**的状态：把 requested 的单子顺手变成
  confirmed 等于替用户点了确认，而这是用户从没同意过的事。
  重复提议保留最初的 resume_status —— 否则第二次提议会把它记成
  reschedule_proposed，失效后就没人知道该回 requested 还是 confirmed。

③ 失效不是取消（默认动作是「维持原样」）
  TTL 24 小时，且不超过原时段开始（原时段一过这单就已过期，
  再接受改期等于把过期预约复活）。
  超时 → 释放新时段、回到原状态、双方都收到「提议已失效，原预约继续有效」。
  为什么不「超时即取消」：提议只是服务者的一个请求，用户没看见不等于拒绝服务；
  把默认动作设成取消，等于把「没看手机」惩罚成「丢掉预约」。

④ 改期不动钱
  预约阶段不产生资金（见预约与可服务时段），因此改期没有退款/补差动作，
  但通知里必须写明「费用与服务内容不变」—— 否则用户会以为改期要补差价，
  于是不敢点接受，改期能力等于白做。

⑤ 提议权 / 决定权分开
  网关 requiredRole：/reschedule → provider，/reschedule/accept|decline → user；
  领域层 requireRole 再挡一次。改期是「服务者请求、用户确认」的双向动作，
  任何一方能单方面完成都不成立 —— 服务者单方改期等于偷走用户的时间，
  用户单方改期等于强占服务者的时段。

⑥ 提议期间仍可取消
  否则「提议中」成了取消的死角：服务者发现改期也救不了，还得先等 24 小时
  提议失效才能退出。取消时两个占位一起释放。

语义边界（诚实说明）
  一次只有一条活跃提议（重复提议覆盖上一条并释放其占位）：多方同时提议会让
  用户面对多个时间选项，而预约本身是「一对一」的，选项多了反而更难决策。
  TTL 固定 24 小时，没有按「距开始还有多久」动态调整 —— 开场前 2 小时提改期
  实际上很难被及时看到，正确做法是结合提醒通道（短信/Push），当前只有站内信。
  改期次数不设上限也不计入服务者责任：改期是协商，不是违约；
  但「反复改期」会消耗用户耐心，后续应纳入与取消率并列的服务质量指标。
```

### 4.43 履约质量汇总（v3.22）

```
问题：v3.20 记了「谁取消的」、v3.21 记了「改了几次」（§4.42 末尾那句
     「后续应纳入与取消率并列的服务质量指标」），但这些事实只躺在单条预约
     和审计链里。运营想知道「哪个服务者在反复放鸽子」，只能一条条翻预约。
     不聚合的数据等于没有数据：不能排序、不能比较、更不能据此处置。

端点
  GET /api/v1/admin/fulfillment?days=      （admin BFF，网关 admin 闸门）
    → 转发 GET /internal/fulfillment/summary?days=（内部令牌，外部 403）
  只读、不写审计：它不改变任何状态，读一次看板不该在审计链里留痕
  （与 v3.16 的 password-sealing 视图同一立场）。

① 按服务日期落窗，不按创建时间
  运营关心「这周该履约的服务里有多少没履约」，不是「这周新下了多少单」。
  窗口 = [today-days, today]；未来单整单排除 —— 它们的结局还未知，
  放进来只会稀释分母（临近周末时能把取消率稀释掉一半）。
  没有 date 的脏数据直接跳过，不按 created_at 兜底（不猜测）。

② 分母只算已到终态的单
  settled = completed + provider_cancelled + cancelled + no_show + expired
  requested / confirmed / reschedule_proposed 一律不计 —— 还没发生的服务
  不该被算成「未履约」。这是唯一能让「取消率」这个数字有意义的分母。
  provider_cancel_rate = provider_cancelled / settled。

③ 「临场取消」单列（lead_minutes < 120）
  「提前一天说」与「开场前十分钟说不来了」是同一件事的两种性质：
  后者几乎不给用户留重排的余地。只按次数统计会把二者抹平，
  因此另给 late_cancels 与 avg_cancel_lead_minutes（只对有提前量的取消取均值；
  lead_minutes < 0 = 已过点才说，也算临场）。

④ 「需关注」与站内告警同阈值
  watch = provider_cancelled ≥ 3 || late_cancels ≥ 2
  常量 fulfillmentCancelWatch 直接引用 v3.20 的 providerCancelAlertThreshold ——
  看板标红的条件必须与管理员收到的站内信一致，否则运营会遇到
  「系统说他没问题，但我收到过三条告警」。会撒谎的看板比没有看板更糟。
  只提示、不自动处置（同 v3.19 / v3.20 的立场：判据只有次数，没有因果）。

⑤ 隐私口径：只按服务者聚合，不输出用户维度
  「哪些用户老被取消」很容易滑向对用户画像，那是另一个产品问题，
  也不该由运营顺手看到。行内只有 provider_id / provider_user_id。

⑥ 纯函数 + 裁剪不影响合计
  summarizeFulfillment(all, days, now) 是纯函数：5 个单测直接喂数据，
  不必起 HTTP、不必跟时钟赛跑。
  列表最多 50 行（watch 优先 → 取消次数 → 单量），但 totals 始终是全量口径 ——
  否则「总数」会随分页变化。
  days 夹紧 7~90：BFF 与 session-svc 各夹一次（前端传 9999 不该指望下游兜底）；
  看板是只读展示，非法参数夹紧比回 400 更省事。

前端
  管理端「履约质量」/admin/fulfillment：四个口径卡（已终态 / 完成 / 主播取消 /
  临场取消与需关注数）、7/30/90 天切换、按服务者排序的表（watch 整行高亮并置顶，
  取消次数列附「平均提前 X 小时」），页首写清窗口与分母口径 ——
  看板上的每个数字都要能被追问「分母是什么」。

语义边界（诚实说明）
  · 只做「读」：没有处置按钮，处置仍走人工（下架 / 停播另有入口）。
  · 不跨服务 JOIN：汇总只回 provider_id，显示名由前端用公开服务者列表补齐。
  · 90 天是全量内存遍历（bookings.List()）；单量到十万级应改为按日期范围查询
    或预聚合表，当前规模（演示 / 单实例）够用。
  · 改期次数只计数、不进 watch 判据：改期是协商不是违约（§4.42 同一立场）。

### 4.44 金币钱包（v3.23）

```
需求：1:10 虚拟币充值 + 一对一连接消费 + 主播被连线/消费榜。
冲突：这三件恰好是参考材料里被立案的模型（compliance 顶部表：充值 1:10、
     总充值 9247 万 / 总提现 4764 万、主播收入榜 + 充值榜），本项目
     从第一版起就列在剔除清单里。因此本版做的是「受限形态」，
     并把限制写进机制，而不是只写在文案里。

① 只做单用途预付（这是与「资金池」的分界线）
  · 金币只能用于平台内一对一连线；
  · 不可提现、不可转让、不可赠送、不可兑换现金 ——
    服务端不存在任何「金币 → 人民币」的路径（除余额原路退现，见②）；
  · 不做充值返利、赠送金币、首充翻倍（返利型充值属诱导消费，
    且与「不设邀请返现 / 多级佣金」同源）。

② 余额必须可退（没有它，预付立刻变成资金池）
  POST /api/v1/coins/refund → 扣余额 + 生成一笔 state=refunded 的
  kind=coin_refund 订单 + 资金流水记 refund。演示环境直接记账，
  生产需接支付机构退款接口（边界写在响应里，不假装已经退成功）。
  单笔充值上限 500 元、余额上限 1 万金币：超出这个量级应走对公或人工。

③ 记账口径：金币不是货币，单位永远是「分」
  · 充值：order.kind=coin_recharge，ledger 方向 in（现金流入）
  · 连线：order.channel=coins，ledger 方向 coin_redeem（预收款转收入）
    ← 若这里也记 in，「充 100 → 消费 100」会被算成 200 元流水
  · 退款：ledger 方向 refund（冲减）+ 金币退回余额
  · 主播分账始终是人民币（80%），平台不做主播侧虚拟币提现
  看板的 paid/settled 聚合因此显式跳过 recharge/refund 两类订单。

④ 入账只在支付确认之后（复用 v2.8 的验签回调）
  下单只产生 frozen 订单；余额在机构回调确认后增加；
  幂等键 = 订单号（creditCoins 的 kind|ref 去重），重复回调不重复入账。
  幂等分支也补一次入账 —— 覆盖「标记已付成功、入账失败」的中间态，
  机构重试正好是补偿机会。

⑤ 扣币失败必须可识别、而且不许悄悄换通道
  · 余额不足 → 402 + 「需要 X，当前 Y」，前端据此提示充值；
  · 邀请的 pay_with=coins 显式声明，失败绝不回落人民币直付
    （静默换通道会让用户以为用的是余额，等看到银行短信才发现）；
  · 扣了币但建单/支付失败 → 立刻调 /internal/coins/refund 回滚，
    避免「钱没了、单也没有」。

⑥ 榜单只对供给与运营开放
  · GET /api/v1/coins/leaderboard：provider / admin 可读，user → 403；
    排行榜对消费者就是攀比诱导（也是「清朗」整治重点）；
  · 排行口径：已结算订单按服务者聚合，连线人数按用户去重
    （一个人回头 10 次 ≠ 10 个人来试过），金额 ÷ 0.1 元 = 金币；
  · 公开的服务者主页只显示「多少人连线过 / 累计金币」，
    不显示收入 —— 收入属于本人与运营。

数据模型
  coin_accounts：user_id(主键) / balance / total_recharged / total_spent /
    total_refunded / updated_at —— 余额视图，Mutate 单写者保证并发安全
  coin_ledger：id(ce_<kind>_<hash(kind|ref)>) / user_id / direction /
    coins / balance_after / kind(recharge|spend|service_refund|
    balance_refund|adjust) / ref / amount_fen / memo / created_at
    —— 只追加；确定性主键即幂等键，重投只会有同一条

语义边界（诚实说明）
  · 金币的「价值」由平台单方承诺（1 元 = 10 金币），不锚定任何外部资产；
  · 余额退现走的是支付机构退款通道，异步到账，本版演示环境直接记账；
  · 充值回调之外没有第二种入账来源（人工调账需走 adjust 流水并写审计）；
  · 不设有效期、不做「过期作废」——过期作废等于变相没收预付款；
  · 仍是同步聚合：币龄、复购、留存这些分析留给后续的数据侧。

### 4.45 红线替代方案（v3.24）

```
起点：前二十三个版本一直在删功能（赌博、抽奖、提现、录屏、邀请返现）。
问题：删掉只回答了「平台不做什么」，没回答「用户的需求去哪了」。
     需求不会消失，只会转去站外交易、私下转账，或者用户直接离场。
本版：给四条被删功能各配一个可运行的替代，并把对照关系做成接口
     （GET /admin/redline，13 条），让「替代」可被评审直接验证。

① 抽奖 → 确定性权益券（billing/coupons.go）
   · 面额固定 + 发放确定性（welcome 注册即得 / referral 好友首单后 /
     care 按工单）：没有随机、概率、开箱、翻倍，故不构成概率玩法；
   · 只能抵扣服务费：不可提现 / 转让 / 赠送 / 兑换现金，
     也**不进金币余额**（否则「券 → 金币 → 退现」绕开单用途预付的限制）；
   · 一单一券，抵扣上限 = 订单金额 90%（保留实付 → 订单始终有可退金额，
     零元单在结算/分账/退款三条链路上都没有金额凭证）；
   · 券与订单原子绑定：核销发生在 billing 建单的同一次调用内（couponMu），
     下单失败释放；退款时券退回 active 但**不延长有效期**；
   · 券成本单列 ledger(direction=coupon_discount)，不与用户实付混记。

② 邀请返现 / 多级佣金 → 单层邀请 + 券奖励（billing/referrals）
   · referrals.id = invitee_id：一人只能有一个上级，结构上不存在多级；
   · 绑定三限：不能绑自己 / 只能绑一次 / 已产生付费服务不可补绑；
   · 奖励在「被邀请人首笔服务结算」时发放（billing.settle 内判定，
     不依赖外部调度），双方各得一张 10 元券，邀请人受每月 2 张上限；
   · 奖励形式只能是券：现金或金币都会把拉新变回返佣。

③ 主播提现 → 对公结算单 + 开票（billing/settlements.go）
   · 收入按 80% 分账直达对公账户，平台内不留可提现余额；
   · 结算单按月聚合笔数/流水/平台服务费/应结金额，明细可对到订单号；
   · 归属按 order.provider_user_id 判定（不信任前端 provider_id）；
   · 开票申请按 (服务者, 周期) 确定性主键幂等，金额由服务端计算；
   · /provider/withdraw 返回 404 —— 缺失本身就是设计证据。

④ 可回放的私密录屏 → 元数据服务回顾（session/recap.go）
   · GET /me/service-records：时间/时长/金额/状态，role 区分买卖双方；
   · GET /sessions/{id}/recap：已审核小结 + 本人情绪自评 + 资料标题，
     响应固定 recording=false / media=[] / replay=unavailable；
   · 只回资料标题不回正文；被拦截小结不出现；仅参与者可读（越权 403）；
   · 证据仍只在 safety-svc 的 sha256 摘要里，管理员按审计流程查看。

表结构
  coupons：id / user_id / kind(welcome|referral|care) / title / amount_fen /
    min_fen / status(active|used|expired|revoked) / source_ref /
    used_order_id / used_at / expires_at / created_at
  referrals：id(=invitee_id) / invitee_id / referrer_id / code /
    state(bound|rewarded) / created_at / rewarded_at
  settlement_invoices：id(inv_<hash(provider|period)>) / provider_id /
    account_id / period / title / tax_no / amount_fen / state / created_at
  orders（新增字段）：provider_user_id / coupon_id / discount_fen

语义边界（诚实说明）
  · 券价值由平台单方承诺，不可转让、不锚定外部资产；未核销面额是
    「或有成本」，财务上应按口径计提；
  · 邀请反作弊目前只有「不可补绑 + 月度上限 + 单层关系」，
    尚未接设备指纹与团伙识别；
  · 对公结算依赖支付机构的对公分账能力，本版仍以流水记账表达结果；
    开票状态机只有 requested，未接税务系统与红冲/作废；
  · 服务回顾未提供「用户自助删除」入口，删除走人工工单；
    元数据本身仍可能推断生活规律，保留期需按 PIA 结论确定。
```

### 4.46 资金对账自检（v3.25）

```
问题：前面所有版本都在「把账记对」，但记对不等于证明对。
     漏写一条流水 / 重投多记一笔 / 并发写坏余额，接口全都会看起来正常：
     余额在、订单在、页面照常渲染，错误只在被用户发现时暴露。
本版：把「账对不对」变成一次可执行的机器判断，差异定位到单号。

四组不变量
  ① 订单 ↔ 资金流水
     · paid：Σ(in + coin_redeem) = Σfreeze = AmountFen
     · settled：Σ(platform_fee + payout) = AmountFen
                且 AmountFen + Σrefund = Σfreeze（结算改额后的差额）
     · refunded：Σrefund = Σfreeze = AmountFen（全额退款不改写 AmountFen）
     · frozen：不得出现收款/退款流水
     · coin_recharge：只允许一笔 in；**不应有 freeze**（有 = 存在第二条建单路径）
     · coin_refund：只允许一笔 refund
     · Σcoupon_discount = DiscountFen
     · 反向：有流水但订单不存在 → orphan_ledger
  ② 金币账户 ↔ 金币流水
     · balance = Σin − Σout；total_recharged/spent/refunded = 对应 kind 加总
     · balance ≥ 0；不得有「有流水没账户」/「有账户没流水」
  ③ 券 ↔ 订单
     · used：used_order_id 指向真实订单、订单 CouponID 一致、
             DiscountFen ∈ (0, 面额]
     · active：不得残留 used_order_id
     · refunded 单引用的券：退回 active 是**设计**（服务未发生）；
             若仍为 used → refunded_order_coupon_still_used
  ④ 充值单 ↔ 金币入账
     · 已支付充值单的 coin_ledger(kind=recharge, ref=orderID) 必须恰好 1 笔
       （用 == 1 而不是 >= 1：重复入账同样是事故）

输出
  { ok, issues[{code, ref, detail}], issue_count, truncated, by_code,
    checked{orders, ledger, coin_accounts, coin_entries, coupons}, invariants[] }
  上限 200 条（truncated 标记），按 code 聚合便于告警分级。

三个取舍
  · 差异必须定位到单号：知道错了但不知道错在哪，等于还是要人肉翻库；
  · 只读不修：自动「修正」会把证据擦掉，比差异本身更危险；
  · 口径与记账同源：判定全部在 billing 内实现，admin 只转发 BFF。

配套 scripts/reconcile.py：0 一致 / 1 有差异 / 2 调用失败。
看板要人打开，而告警只需要一个退出码 —— 这是它能进 cron 的原因。

这一版上线过程中，对账抓到了两条**规则本身**的错误（假告警）：
  1) 「订单额 + 退款 = 冻结额」只适用于部分消耗结算，全额退款会算成
     「5500 + 5500 ≠ 5500」；
  2) 「订单必须引用已核销券」不适用于已退款单（券退回可用是设计）。
两条都补了回归用例。假告警比没有告警更危险：它训练人忽略告警。

诚实边界（v3.26/v3.27 已逐步关上，见 §4.47 / §4.48）
  · 全量遍历（与履约看板同一限制），十万级用 since/until 按日期分片
    （窗口模式跳过账户聚合，避免假告警）；
  · session 侧资金任务队列：v3.27 起并入同一次对账（dead 翻 ok、
    滞留进 advisory，session 不可达如实标注 unreachable）；
  · 渠道 T+1 对账单核销：v3.26 起支持导入核销（自动拉取仍未实现），
    「本地账自洽」≠「与渠道一致」由渠道核销兜底。
```

---

### 4.47 渠道对账（T+1 核销，v3.26）

```
问题：4.46 的四组不变量只证明「本地账自洽」。若本地把一笔没收到的钱
     记成已收款，四组不变量依然全绿 —— 因为错在「两边一致的错」。
     唯一能发现它的办法：拿持牌机构的对账单逐笔核销。

端点
  POST /internal/reconcile/channel         导入 + 核销（生成批次结论）
  GET  /internal/reconcile/channel         最近 20 批摘要（不含明细）
  GET  /internal/reconcile/channel/{id}    单批完整差异
  POST /api/v1/admin/reconcile/channel/import      管理端 BFF（201 新建 / 200 命中）
  GET  /api/v1/admin/reconcile/channel[/{id}]      管理端 BFF
  全量交易视图，全部只对内网 / 管理员开放（非内网 403，网关另强制 role=admin）。

入参
  { channel, date(YYYY-MM-DD), entries[{trade_no, amount_fen, status, paid_at}] }
  校验：channel 非空、date 形如 YYYY-MM-DD、entries 非空、每行 trade_no 非空、
        **文件内 trade_no 不得重复**、amount_fen ≥ 0。
  任一条不满足 → 400。文件本身不干净时得出的结论没有意义。

五类结果（按严重程度）
  missing_local       渠道有收款、本地无对应订单 → 用户付了钱没服务（最高优先级）
  missing_in_channel  本地记了收款、本文件无此笔 → 账上这笔钱可能是假的
  amount_mismatch     长短款（本地 fen ≠ 渠道 fen）
  status_mismatch     渠道状态非 success（failed / refund），本地视为已支付
  matched             金额与状态均一致
  diff_fen = 渠道合计 − 本地合计（正=长款，负=短款）

两张本地视图（别混用）
  local    全量、按 trade_no 索引 → 用于**匹配**对账单每一行
           （trade_no 全局唯一，跨天重试可能带来昨天的单）
  sameDay  只含「收款日期 = 批次日期」的订单 → 用于**反向**判断
           missing_in_channel
  ⚠ 反向判断若也用全量，任何一天的 T+1 文件都会把前几个月所有订单报成缺失，
     每天一片红的看板第一次之后就不会有人再看 —— 假告警比没有告警更危险。
     （本版正是踩了这一脚，已补回归用例：跨日不误报 + 昨日批次仍准确报昨日漏单。）

批次幂等
  id = rc_<hash(channel|date|entries|Σamount_fen)>
  同一份文件重导 → Create 命中既有批次 → 200 + created=false（不新增历史）。
  BFF 必须如实回 201/200：一律 201 会让「幂等」变成「看起来幂等」。
  上游 400 原样透传（不包 502）：调用方该去修文件，不是重试。

立场
  · 只写结论、不改账：发现长短款的正确动作是人工核账后冲正，
    自动改账等于伪造凭证。导入只落一条批次 + 一条 risk 审计。
  · 口径与记账同源：判定全在 billing，BFF 只转发。
  · 差异带 trade_no + order_id，可直接进工单。

按日分片（同时用于 4.46）
  GET /internal/reconcile?since=&until=（含端点，按 CreatedAt 自然日过滤）
  窗口模式**主动跳过**：金币账户聚合校验、orphan_ledger 反向检查
  —— 余额是全时点视图，按日切片必然对不上，检查它只会制造假告警。
  响应新增 window{since, until, windowed} 如实回显口径。

配套
  scripts/reconcile.py                自检（退出码 0/1/2）
  scripts/reconcile.py self --since/--until   分片自检
  scripts/reconcile.py channel list            批次列表（有差异退 1）
  scripts/reconcile.py channel import <csv> --channel X --date YYYY-MM-DD
  scripts/reconcile.py channel show <id>       单批明细
  CSV 表头必须含 trade_no 与 amount_fen（或 amount_yuan），认不出列名直接拒，
  不猜列序 —— 「列名猜错导致金额全变 0」只有事后核账才会发现。
  前端：管理端「资金对账」屏新增渠道区块（批次表 / 差额徽标 / 明细模态 / CSV 粘贴导入）。

诚实边界
  · 对账单仍需人工从持牌机构导出后导入，未对接机构 API 自动拉取；
  · status_mismatch 只按 success / failed / refund 三种粗粒度判定；
  · missing_local 的处置（补单还是退款）仍是人工决策 ——
    工具负责把问题摆到桌面上，不替你决定。
```

---

### 4.48 对账覆盖闭环（v3.27）

```
问题：4.46/4.47 各留一条诚实边界，本版一并关上。
  ① session 侧 money_jobs 的 dead 没并入 —— dead = 结算/退款**永久失败**
     （退款没退出去、结算没结出去），流水在投递失败那一刻根本没写，
     只看账本永远发现不了；dead>0 时账面依然全绿。
  ② 「没导入渠道对账单」不产生任何告警 —— 对账流程悄悄停了，
     四组不变量依然每天全绿。流程断了比账错了更隐蔽：前者不会被任何人发现。

实现（GET /internal/reconcile 响应扩展，BFF 原样透传）
  coverage   覆盖面自述：session_money_jobs = ok（附 money_jobs 快照
             total/pending/done/dead）/ unreachable / skipped_window。
             「检查过」和「没查成」必须在报告里长得不一样 ——
             降级永远如实标注，不伪造差异也不假装检查过。
  issues +   money_job_dead：dead 任务（结算/退款永久失败）→ **翻 ok**，
  ①死信       差异带任务号 / 订单号 / 金额 / 失败原因。
  advisories 流程缺口，**不翻 ok**（「账错了」和「没去查」不是一个等级）：
  ②时效       · channel_statement_gap：本地有渠道收款的日期（最近 30 天回看、
               排除当天——T+1 文件本来就没到）没有任何核销批次
               → 对账单漏导或流程中断，「账平不代表查过」；
             · money_job_backlog：pending 超 15 分钟未投递 → sweep 可能没在跑。
  补导批次后缺口自动消除（按批次 Date 反查），闭环可验证。

为什么 advisory 不翻 ok
  周末 / 节假日没有对账单是正常的，翻 ok 会把值班人员全部叫醒，
  直到他们学会忽略告警。scripts/reconcile.py --strict 时 advisory 也按失败处理
  —— 严格度是调用方的选择，不是实现者的猜测。

跨服务调用
  billing → session GET /internal/money-jobs（内部令牌，5s 超时）。
  口径仍与记账同源：队列状态由 session 自己汇报，billing 只判定死信/滞留，
  不在 billing 里重算任务队列。

前端（管理端「资金对账」屏）
  · 流程缺口警示条（advisory 逐条列出）；
  · 「覆盖面（查了什么、没查什么）」卡片；
  · 「怎么用」写明 issue ≠ advisory 的退出码语义。

验证要点（回归用例）
  · 死信任务必须翻 ok，差异带任务号/订单号/失败原因；
  · session 不可达 → coverage=unreachable 且 ok 仍为 true（不伪造差异）；
  · 昨日收款无批次 → advisory；补导后消除；当日收款不误报；
    pending 20 分钟 → backlog advisory。
```

---

### 4.49 差异处置台账（v3.28）

```
问题：4.46~4.48 把「发现问题」做完了，但「发现之后」没有留痕——
     差异靠口头核账、解决与否全凭记忆、复发无从知晓：
     上个月修过的死信这个月又出现，没人知道它复发过。
     差异被「口头解决」然后遗忘，是对账体系最大的漏洞。

端点
  POST /internal/reconcile            重算报告并同步台账（GET 保持纯读）
  GET  /internal/findings[?state=all] 台账（默认只回 open 的值班视角）
  POST /internal/findings/{id}/resolve 人工处置（署名 + 依据，写审计链）
  管理端 BFF：GET /api/v1/admin/reconcile/findings、
              POST /api/v1/admin/reconcile/sync、
              POST /api/v1/admin/reconcile/findings/{id}/resolve
  全部内网 / 管理员限定。

台账条目（reconcile_findings）
  id = fd_<hash(kind|code|ref)>   同一条差异永远命中同一条台账
                                  ——「复发可被看见」的结构基础
  kind   issue（账本不一致）/ advisory（流程缺口）
  state  open / resolved（人工签字）/ resolved_stale（消失自动收口）
  seen_count / reopen_count / first_seen / last_seen
  resolved_by / resolved_at / resolve_note   处置留痕，Note 为空不允许关闭

同步规则（幂等，重跑只累加 seen_count）
  不存在          → 新建 open
  open            → seen_count++ / last_seen / detail 刷新
  resolved + 再现 → **重开**：reopen_count++，上次处置结论挪进描述前缀
                    （「第 N 次复发；上次处置：……」，修过的东西又坏了
                     必须比第一次出现更显眼）
  open + 消失     → resolved_stale：消失最常见的原因是问题已被修复，
                    但**消失 ≠ 有人签字**，状态要与人工 resolved 可区分

处置门禁
  · 空依据 / 空署名 → 400（「核过账了」不是结论，签字才能追责）；
  · 已处置再处置 → 409（覆盖历史不可行，变更结论请等复发重开）；
  · 处置写审计链（actor=处置人署名，payload 带 code/ref/依据）。

立场
  · GET /internal/reconcile 必须纯读（写明的立场）：任何写动作都是显式 POST；
  · 台账只记录「人看过、判断过、依据什么」，**不修任何账**——
    自动处置等于把核账责任交给代码；补单 / 冲正 / 重放仍走各自业务入口；
  · 同步是显式动作：管理端按钮 或 scripts/reconcile.py self --sync。
```

---

### 4.50 统一告警出口（v3.29）

```
问题：v3.25~v3.28 让系统「能发现问题、能留痕」，但「得有人被叫醒」还缺：
     资金域告警只有站内信（要人登录才看得到），死信、对账差异、
     渠道漏单没有一个主动外推的出口。发现 ≠ 有人知道。

端点
  POST /internal/alerts    登记告警（内网）：落台账 + best-effort 外推
  GET  /internal/alerts    告警台账（内网）：时间倒序、webhook_failed 计数、
                           webhook_configured 如实标注
  GET  /api/v1/admin/alerts  管理端 BFF（管理员）
  「资金对账」屏新增「告警出口」卡片。

告警模型（alerts）
  sev    info / warn / critical
  source billing / session / ...
  kind   reconcile（账本差异 critical / 流程缺口 warn）
         channel_reconcile（missing_local / missing_in_channel 一律 critical）
         money_job_dead（critical：退款没退出去，用户在等这笔钱）
  webhook_state  delivered / failed(+webhook_error) / disabled（未配置 URL）

触发点与防噪声
  · billing 对账同步：只在「有账本差异 / 新发现 / 复发」时发
    ——问题还在就继续叫（持续告警是特性不是 bug），advisory 纯更新不叫
    （首次已叫过，台账里看得见）；
  · billing 渠道核销：只对新建批次且漏单 > 0 时发（幂等重导不叫人）；
  · session 资金任务 dead 转移：每次转移即告警。

三条立场
  · fire-and-forget：外推失败只记录在告警上（failed + 原因），绝不阻塞
    业务主流程——告警通道自身故障不能反过来制造业务故障；
  · 每条告警都落台账，未配置出口如实标 disabled——不是假装送出去了，
    「告警没送出去」本身必须可被检查；
  · 只给资金域关键事件用：告警通道被噪声淹没等于没有通道。

webhook 外推
  ALERT_WEBHOOK_URL（环境变量）：POST JSON {sev, source, kind, title, body, ref, at}，
  3 秒超时、失败重试一次（对端抖动常见，无限重试会把超时放大成业务阻塞）。
  可接企业微信 / 钉钉 / 飞书机器人、短信网关、电话值班系统。
```

### 4.51 生产化清理：去演示化与实名真校验（v3.30）

```
问题：v1~v3.29 的快速迭代留下了三类「演示期的临时口径」，它们在页面上
     可见、在接口里可达，等于平台自我声明「我是演示品」：
     ① 登录页内置演示账号一键填充（含默认口令），等于把可登录的身份
       公开贴在页面上；
     ② KYC 实名认证只要求「任意 6 位以上字符」——实名认证不校验证件号，
       是一个假功能；
     ③ 管理端 / 会话页暴露「模拟机审回调」测试触发器（演示用 admin 端点）。

改动
  · 登录页：删除演示账号快捷填充与默认口令预填，入口只有注册 / 登录 /
    忘记密码三条真实路径。
  · KYC 真校验（shared/idcard.go）：按 GB 11643-1999 做 18 位身份证号
    格式 + 校验码验证，兼容 15 位一代号码；号内出生日期段还必须与用户
    填写的出生日期一致。格式与校验码是本地可完成的部分；与权威库比对
    （人证一致）需要公安/运营商通道，留在生产上线清单。
  · 测试触发器下线：POST /api/v1/admin/simulate-scan 删除，「命中即断流」
    链路的验证由冒烟直连 safety-svc 内网端点 /internal/safety/scan-callback
    （内网令牌），管理 API 与页面不再暴露任何测试注入器。
  · 用户可见文案中性化：钱包充值说明、金币接口的 pay_hint / refund_note、
    记账注记去掉「演示环境」措辞（沙箱直付保留——它是部署侧显式配置
    ALLOW_MOCK_PAY 的产物，生产守卫拒绝启动时开启，属配置而非代码残留）。
  · 种子昵称中性化：「演示用户 / 示范服务者」→「注册用户 / 入驻服务者」
    （种子账号本身保留：它们是冒烟的确定性依赖，页面不再宣传）。

立场
  · 「演示」与「联调便利」必须是显式配置的产物（环境变量 / 内网端点），
    不能长在产品界面与公开 API 上——前者可一键关掉，后者是永久暴露面。
  · 实名校验宁严勿松：校验码错误、出生日期不一致都拒绝，宁可让用户
    多核对一遍号码，也不接受一个显然是编造的证件号。
```

---

## 5. 接口契约（HTTP/JSON，前缀 `/api/v1`）

| 分组 | 主要端点 |
|---|---|
| 认证 | `POST /auth/register`（v3.6 起口令做五类弱口令检查，命中回 400 并给具体原因，不回显原文）、`POST /auth/login`、**`POST /auth/change-password`（v3.7：旧口令与登录共用守卫，新口令过弱口令检查，成功返回新 token；v3.10 起同时吊销所有旧 token）**、**`POST /auth/password-reset/request|confirm`（v3.8：短信验证码重置，匿名可达，申领恒 200 不泄露账号存在性）**、**`POST /auth/logout-all`（v3.10：退出所有设备，版本 +1 并返回本机新 token）**、**`POST /auth/mfa/setup|enable|verify|disable` + `GET /auth/mfa`（v3.12：TOTP 两步验证；`verify` 匿名可达——它靠 5 分钟一次性 ticket 而不是登录态）**、**`GET /auth/login-nets`（v3.13：本人登录网段自查，新网段登录会提醒本人）**、**`GET /auth/sessions` + `POST /auth/sessions/{sid}/revoke`（v3.14：在线设备列表与精确吊销，current 标记来自 token 签名；不允许踢当前会话，归属失败统一 404）**、`GET /users/me`、`POST /users/kyc` |
| 服务者 | `GET /providers`、`GET /providers/{id}`、**`GET /providers/mine`**、`POST /providers`、`POST /providers/{id}/review` |
| 会话 | `POST /sessions`、`POST /sessions/{id}/start|heartbeat|end|terminate`、`GET /sessions/{id}` |
| **可服务时段（主播端）** | `POST /availabilities`、`POST /availabilities/{id}/close`、`GET /availabilities?scope=mine` |
| **预约（用户端 / 主播端）** | `POST /bookings`、`GET /bookings?scope=mine|incoming|all`、`POST /bookings/{id}/confirm|reject|complete`（主播）、`POST /bookings/{id}/cancel|remind`（用户）、**`POST /bookings/{id}/provider-cancel`（v3.20：服务者侧取消，原因走枚举，计入责任计数）**、**`POST /bookings/{id}/reschedule`（v3.21：服务者提议改期，原时段保持占位）、`POST /bookings/{id}/reschedule/accept|decline`（v3.21：用户决定，拒绝则原预约不变）** |
| **服务大厅（v1.3）** | `GET /providers?q=&category=&min_rating=&sort=`、`GET|POST /favorites`、`POST /favorites/{id}/remove` |
| **申诉（v1.3）** | `POST /appeals`、`GET /appeals?scope=all|state=`、`POST /appeals/{id}/decision`（管理员） |
| **开播（主播端）** | `POST /broadcasts`、`GET /broadcasts?scope=mine`、`POST /broadcasts/{id}/close` |
| **付费邀请（用户端）** | `POST /invitations`、`GET /invitations?scope=mine`、`POST /invitations/{id}/cancel` |
| **接麦（主播端）** | `GET /invitations?scope=incoming`、`POST /invitations/{id}/accept|reject` |
| **摄像头授权（用户端）** | `POST /sessions/{id}/camera {choice: video\|audio\|off}` |
| 合规说明（只读） | `GET /compliance`（对所有角色开放）、`GET /admin/compliance`（管理员） |
| 信令 | `POST /rooms/{id}/token`、`POST /rooms/{id}/signal`、`GET /rooms/{id}/signals?after=&exclude_from=&type=`、`POST /rooms/{id}/presence`、`GET /rooms/{id}/peers` |
| **长连信令（v1.4）** | **`GET /rooms/{id}/ws`（WebSocket 升级）**、**`GET /rooms/{id}/ws-stats`**；`/token` 同时下发 `transport` / `ws_path` / `ice_servers` |
| **呼叫与补偿（v1.4）** | `POST|GET /sessions/{id}/call`、`POST /sessions/{id}/call/answer|decline|cancel`、`POST /bookings/{id}/no-show`、`GET /calls`、`GET /compensations` |
| **同意书 / 资料 / 小结（v1.4）** | `GET /consents/policy`、`POST|GET /sessions/{id}/consent`、`POST|GET /sessions/{id}/materials`、`POST|GET /sessions/{id}/summary` |
| **垂类与危机干预（v2.0）** | `GET /categories`（styling / emotion / relation + scope）、`POST /internal/safety/crisis`（仅内部，危机工单不自动断流）、消息响应新增 `crisis` 标记 |
| **衣橱与自评（v2.1）** | `POST|GET /sessions/{id}/wardrobe`（仅 user 写，结构化受控类目）、`POST|GET /sessions/{id}/mood`（仅 user 写，pre/post 状态机）、`GET /sessions/{id}/summary` 附带 `mood_check` |
| **跨端消息** | `POST /sessions/{id}/messages`、`GET /sessions/{id}/messages` |
| **服务评价** | `POST /reviews`（用户）、`GET /reviews`（公开，仅 approved）、`GET /reviews/mine`、`GET /reviews/pending`（管理员）、`POST /reviews/{id}/moderate`（管理员） |
| 安全 | `POST /safety/scan-callback`、`GET /safety/cases`、`POST /safety/cases/{id}/decision`、`GET /safety/evidence` |
| 交易 | `POST /orders`、`GET /orders/{id}`、`GET /bills`、`POST /orders/{id}/refund`、`GET /payouts` |
| 风控 | `POST /risk/evaluate`、`GET /risk/audit-log`、`GET /risk/rules`、`GET /risk/audit-verify` |
| **金币钱包（v3.23）** | `GET /coins`（余额 / 档位 / 流水 / 比例）、**`POST /coins/recharge`**（充值下单，支付确认后入账）、**`POST /coins/refund`**（余额原路退现）、**`GET /coins/leaderboard`**（主播/管理员；用户端 403）、`GET /coins/providers/{id}`（公开活跃度，不含收入）、`GET|POST /internal/coins/charge|refund`（内部扣/退币，402 = 余额不足） |
| **资金对账（v3.25~v3.28）** | `GET /internal/reconcile?since=&until=`（内网：四组不变量 + `issues[]` 差异列表 + `by_code` 聚合 + `invariants[]` + `window` 分片口径 + **`advisories[]` 流程缺口 + `coverage` 覆盖面（v3.27）**，只读不修）、**`POST /internal/reconcile`（v3.28：重算报告并同步处置台账，幂等）**、**`GET /internal/findings[?state=all]`（处置台账）、`POST /internal/findings/{id}/resolve`（人工处置：署名 + 依据 + 审计）**、`GET /admin/reconcile`（管理端 BFF 同源转发）、**`GET /api/v1/admin/reconcile/findings`、`POST /api/v1/admin/reconcile/sync`、`POST /api/v1/admin/reconcile/findings/{id}/resolve`（v3.28 管理端）**、**`POST /internal/reconcile/channel`（v3.26：导入渠道对账单并核销，五类结果）、`GET /internal/reconcile/channel`（批次摘要）、`GET /internal/reconcile/channel/{id}`（单批明细）、`POST /api/v1/admin/reconcile/channel/import` + 两个 GET（管理端 BFF）** |
| **权益券 / 结算单（v3.24）** | `GET /coupons`（券包 + 规则 + 邀请进度）、`POST /coupons/welcome`（新客券，幂等）、`POST /coupons/referral/bind`（单层邀请，仅一次）、`GET /provider/settlements`、`GET /provider/settlements/{period}`（对公结算单与逐笔明细）、`POST /provider/settlements/{period}/invoice`（开票申请，金额服务端定）、`POST /internal/coupons/quote`（内部试算，不占用券）；**无提现接口（探测 404）** |
| **服务回顾（v3.24）** | `GET /me/service-records`（本人服务记录，只读元数据）、`GET /sessions/{id}/recap`（小结 + 情绪自评 + 资料标题；`recording=false`、`media=[]`、`replay=unavailable`，仅参与者） |
| **通知** | `GET /notifications`、`POST /notifications/read` |
| **统一告警出口（v3.29）** | `POST /internal/alerts`（内网：落告警台账 + best-effort webhook 外推，失败/未配置如实标注）、`GET /internal/alerts`（告警台账，含 `webhook_failed` 与 `webhook_configured`）、`GET /admin/alerts`（管理端） |
| **个人数据导出（v2.7）** | **`POST /account/export`**（申领短期一次性凭据；v3.5 起接受 body `{passphrase}`，≥8 位，缺省为明文凭据）、**`GET /account/export/{token}`**（换取服务端聚合副本，含 `counts` 与 `sha256` 摘要；v3.5 起带口令申领的凭据须携带 **`X-Export-Passphrase`** 请求头换取 AES-256-GCM 加密信封，响应含 `encrypted` 标记） |
| **支付回调（v2.8）** | **`POST /internal/payments/callback`**（持牌机构回调，验签 + 时间窗 + nonce 去重 + 金额核对 + `trade_no` 幂等）、`POST /internal/orders/{id}/pay`（内网推进，演示链路用） |
| **内容安全策略（v3.2）** | `GET /api/v1/safety/moderation/lexicon`（词表版本/规则构成/shadow 命中，admin）、`POST /api/v1/safety/moderation/lexicon/reload`（热加载 + 审计，admin）、`GET /api/v1/risk/moderation/shadow`（跨服务 shadow 聚合，admin）、`POST /internal/moderation/shadow-hit`（各服务上报，内网） |
| **资金出站（v2.9）** | `POST /internal/orders/{id}/settle`（重复结算幂等）、`POST /internal/orders/{id}/refund`（重复退款幂等，已结算 409）、**`GET /internal/money-jobs`**（投递队列与死信计数，需内部令牌）、`GET /compensations` 附带 `refund_state` |
| 管理 | `GET /admin/dashboard`、`GET /admin/reviews`、`POST /admin/ban`、`GET /admin/patrol`、**`GET /admin/live`**、**`POST /admin/broadcasts/{id}/force-close`**、**`POST /admin/password-reseal`（v3.15：摘要重封批处理，幂等可重复执行，动作写审计链）**、**`GET /admin/password-sealing`（v3.16：三维度迁移进度 + `old_key_removable`，只读不写审计）**、**`GET /admin/fulfillment`（v3.22：履约质量汇总，按服务日期落窗、分母只算已终态）**、**`GET /admin/coins`（v3.23：充值/消费/流通/退现四组口径 + 供给侧连线榜）**、**`GET /admin/coupons`（v3.24：券的发放/核销/未核销面额与分来源统计）**、**`GET /admin/redline`（v3.24：13 条红线 → 替代实现 → 接口/控制点对照表）** |
| **登录防护（v3.4 / v3.9）** | `GET /admin/login-guard`（锁定数 / 跟踪数 / 策略 / 最近锁定 / **v3.9 起含 `alerts` 网段告警与 `alert_subnet_locks`、`alert_window` 口径**，admin）、`POST /admin/login-guard/unlock`（按 `phone` 或 `id` 人工解锁 + 审计，admin）、`GET /internal/login-guard`、`POST /internal/login-guard/unlock`（内网端点，供 BFF 转发） |

**幂等键（v3.1）**：`POST /sessions`、`POST /invitations`、`POST /bookings` 接受 `Idempotency-Key` 请求头；同键重试返回首次响应并带 `Idempotent-Replay: true`，处理中的并发重试返回 409，5xx 不缓存。不带该头的请求行为与接入前完全一致。

**登录失败限制（v3.4）**：`POST /auth/login` 在「同一手机号、窗口内失败达阈值」后返回 `429` 并带 `Retry-After`（秒）；锁定期内即使密码正确也拒绝。管理端可查可解锁，解锁动作写审计链。

**导出口令保护（v3.5）**：带口令申领的导出凭据，换取时缺 `X-Export-Passphrase` 头返回 400、口令不匹配返回 401——**校验先于凭据消耗**，输错口令不吃申领配额，之后正确口令仍可 200 换取；成功换取下发自描述加密信封（PBKDF2 600k + AES-256-GCM，KDF 参数随信封下发），明文凭据携带口令则 400（防用户误以为已加密）。

**注册口令强度（v3.6）**：`POST /auth/register` 的口令做弱口令库整串（归一化比对）、纯数字、键盘序列、常见弱词根、与注册手机号相关五类检查，命中回 400 并在 message 中给出具体原因（不回显口令原文）。**登录不做强度校验**——存量用户不受影响。

**修改密码（v3.7）**：`POST /auth/change-password` 需登录态；错误旧口令与登录失败**共用同一套计数与锁定**（错满阈值 429，锁定期内即使旧口令正确也拒绝）；弱新口令 400；成功后旧口令立即失效、摘要重写为 argon2id、写审计 `auth.password.change` 并给本人发站内信；响应返回新 token。未登录 401。

**忘记密码重置（v3.8）**：`POST /auth/password-reset/request` 申领验证码——**恒返回 200 `{sent: true, ttl_seconds}`**，未注册号同样建记录跑同样的冷却计算但不投递（账号存在性不可探测）；冷却期内返回 `retry_after`（秒）。`POST /auth/password-reset/confirm` 校验 `{phone, code, new_password}`：无记录/过期/已用/码错一律 401 同文案，弱新口令 400（**不消耗验证码**）；成功后重置口令、**清零登录失败计数**（被恶意锁定的恢复通道）、写审计 `auth.password.reset`、发站内信、返回新 token。两条接口均匿名可达（网关 publicPath 白名单）。

**网段撞库告警（v3.9）**：在每次「刚触发锁定」后按 `last_ip`（网段）聚合窗口内仍被锁定的不同账号数，达 `LOGIN_ALERT_SUBNET_LOCKS` 即写一条 `guard_alerts` 记录、写审计 `auth.login.guard.alert`（只含网段 / 锁定数 / 窗口 / 阈值，**不含完整 IP 与明文手机号**）、并给全部未封禁管理员发站内信。主键带窗口桶，**同网段同窗口只告警一次**（防刷屏）。`GET /admin/login-guard` 的 `alerts` 返回最近 5 条（`net` / `locks` / `phones` 脱敏样本 / `notified` / `created_at`）；`unknown` 网段不聚合。**只通知不封禁**——封网段需人工判断（写字楼与 CGNAT 会误封）。

**凭证吊销（v3.10）**：token 载荷带 `ver`（签发时的用户 token 版本），网关在 `serveAPI` 与 `serveWebSocket` 两处比对「token.ver < 用户当前 token_ver」即 401；版本在改密 / 重置 / 退出所有设备 / 封禁时 +1，**只增不减**。网关缓存 `uid → ver`（`TOKEN_VER_CACHE_TTL`，默认 5s），user-svc 吊销后主动 `POST /internal/auth/token-version` 推新版本使其即时生效；回源失败有缓存则退回旧值、无缓存则 503（`TOKEN_VER_FAIL_OPEN=1` 可放行，**生产守卫拒绝**）。`POST /auth/logout-all` 返回 `{revoked, version, token}`，前端用它覆盖本地登录态（本机不掉线）。

**摘要信封加密（v3.11）**：`password_hash` 列不再是明文摘要，而是 `secrets:v1:<key id>:<base64(nonce||ct)>` 的 AES-256-GCM 信封（AAD = `pwd|<uid>`，密钥来自 `SECRET_BOX_KEYS` 密钥环、`SECRET_BOX_KEY_ID` 指向活跃项）。注册 / 改密 / 忘记密码重置三条写路径都封，**封不上即 500**（不允许静默降级为明文）；登录按 uid 解封后再走 argon2 校验，解封失败仍跑等时占位再返回 401。`GET /internal/auth/password-sealing`（**要求内部令牌，403 否则**）返回 `{enabled, key_id, total, sealed, plain, stale}`——`plain` 与 `stale` 是两个迁移进度条（前者=还没加密，后者=还在用旧密钥），轮换与升级完成后都应为 0。该端点只回计数，不回任何用户标识或摘要片段。

**两步验证（v3.12）**：`POST /auth/login` 在口令通过且账号已启用 MFA 时**不发 token**，返回 `{mfa_required: true, ticket, expires_in: 300}`（ticket 载荷只有 `uid|exp`，HMAC 用 `mfa-ticket|` 前缀做域分离，与访问 token 不可互换）；未启用时响应带 `mfa_setup_required`（角色在 `MFA_REQUIRED_ROLES` 内为 true）。`POST /auth/mfa/verify`（**网关 publicPath 白名单，匿名可达**——它靠 ticket 而不是登录态）接受 `{ticket, code}` 或 `{ticket, recovery_code}` 换正式 token：错码与口令错误**共用 v3.4 的登录计数**（5 次即 429 + `Retry-After`），命中的 time step 必须**严格递增**（否则回 401「该动态码已被使用」且**不计失败**——这是「刚绑定完就换设备」的正常情形）；恢复码**用掉即删**并返回 `recovery_remaining`。`POST /auth/mfa/setup` 生成密钥与 `otpauth://` URI（**已启用时 409**，重复调用覆盖上一条 pending）；`POST /auth/mfa/enable` 必须用一次正确动态码确认才置启用，返回 **10 个一次性恢复码**（明文只出现这一次）与带 MFA 标记的新 token；`POST /auth/mfa/disable` 要求 **登录态 + 当前口令 + 一个有效动态码或恢复码**，成功后 token 版本 +1（旧登录态全部失效）并写审计与站内信；`GET /auth/mfa` 返回 `{enabled, recovery_remaining, required, hint}`（不含密钥与恢复码）。`MFA_REQUIRED_ROLES` 命中的角色在网关层被闸门拦住（只放行绑定所需最小集合），`APP_ENV=production` 守卫强制该变量含 `admin`。

**异地登录告警（v3.13）**：`POST /auth/login` 与 `POST /auth/mfa/verify`（动态码与恢复码两条路径）在**登录成功之后**登记本次网段到 `login_nets`（主键 `ln_<sha256(uid|net)[:16]>`，同一账号同一网段只有一行，只存网段不存完整 IP）。账号**首次出现**的新网段 → 写审计 `auth.login.new_net`（payload 只有 `net=` 与 `known=`）并给**本人**发站内信（「如非本人操作，请立即修改密码并退出所有设备」）；**首个网段只建立基线不通知**，**同一网段不重复通知**（只累加 `login_count`），**窗口内最多 `LOGIN_NET_ALERT_MAX_PER_DAY`（默认 5）条**——超限后仍登记但不发通知，且该参数刻意夹紧到 ≥1（误配 0 让告警静默消失比多发几条通知危险得多）。`GET /auth/login-nets`（登录态）返回本人网段列表（网段 / 首次 / 最近 / 次数 / 是否提醒过）与告警口径，最多 20 条，**不含完整 IP**。失败尝试不登记（由 v3.4/v3.9 覆盖），`net=unknown` 不记录不通知。

**在线设备列表与精确吊销（v3.14）**：每次签发 token（注册 / 登录 / 第二因子 / 改密 / 重置 / 退出所有设备，统一走 `issueToken` 单一入口）生成 `sid`（`dev_<随机>`）写进**签名载荷**并登记 `login_sessions` 行（设备形态来自 UA 精简解析「浏览器 · 系统」，网段为掩码，**不留存完整 UA 与完整 IP**）。网关在版本校验之后逐请求校验 sid：`GET /internal/auth/session-status/{sid}`（内部令牌；外部 403；顺带推进 `last_seen_at`），回源失败有缓存沿用旧值、无缓存 **fail-open 放行**（与版本校验的 fail-closed 刻意相反——sid 校验覆盖每个请求，fail-closed 等于 user-svc 抖一下就踢全站；缓存只置真不置假，「说已吊销」继续拒绝）；user-svc 吊销后 `POST /internal/auth/session-revoked` 推送使吊销即时生效。`GET /auth/sessions` 返回设备列表（`current` 来自 token 里的 sid，伪造不了「我是本设备」，最多 20 条）；`POST /auth/sessions/{sid}/revoke` 精确踢设备（**踢当前会话 400**、归属失败统一 **404**、重复吊销幂等 200；成功写审计 `auth.session.revoke`，payload 只含设备形态与网段）。四个全集事件（改密 / 重置 / 退出所有设备 / 封禁）与 mfa_disable 顺带把全部会话行标记 `revoked`（reason 如实记录），列表不显示「幽灵设备」。老 token（无 sid）只受版本号控制，升级不踢人。

**摘要重封批处理（v3.15）**：`POST /admin/password-reseal`（admin-svc 转发 user-svc `POST /internal/auth/password-reseal`，后者要求内部令牌、外部 403）遍历全部用户，把**明文摘要**与**旧密钥密文**重封为当前活跃密钥——重封不需要明文口令（信封里包的是摘要字符串）。幂等：活跃密钥记录原样跳过（字节级不变）；写库前**回读自检**（新密文必须可解且内容一致，否则放弃写入）；并发安全靠 Mutate 内复核（记录在遍历后变了就跳过本轮，绝不覆盖并发写入的新摘要）；失败如实计数（旧密钥已删除的记录保留现场，`first_error` 给出缺失的 key id）；未启用加密 400 拒绝。响应 `{key_id, total, resealed, skipped, failed, first_error?}` 不含任何摘要、手机号或账号标识。argon2 参数重算不在此列（必须拿明文口令，仍靠登录时惰性迁移）。

**重封覆盖两步验证密钥（v3.16）**：`mfa_secret` 与 `mfa_pending` 与口令摘要共用同一套信封（AAD 分别是 `mfa|<uid>` / `mfa_pending|<uid>`），因此 v3.15 的「口令侧 stale=0 即可删旧密钥」是不成立的结论 —— 只清口令侧会让所有两步验证用户第二步永远失败（口令能过、动态码解不开）。现在三个字段在一次遍历里同批收敛：`resealField{key,get,set,open,seal}` 抽象出五个动作，口令 / 已绑定 MFA / 未确认绑定各一份，共用回读自检与 Mutate 复核；响应顶层 `{key_id,total,resealed,skipped,failed,first_error?}` 仍是口令维度（既有消费方口径不变），并列新增 `mfa_*` 与 `mfa_pending_*` 共 8 个计数。`GET /internal/auth/password-sealing` 扩展为三维度计数并直接算出 `old_key_removable = enabled && 三个维度 stale 全为 0` —— 把「现在能不能删钥匙」变成机器可读结论，不再靠人眼比对计数；管理端新增只读视图 `GET /api/v1/admin/password-sealing`（转发内部端点，只读不写审计）。未确认绑定（pending）必须一起算：它是「绑定到一半」的短命密钥，漏掉它，用户「绑定到一半 + 运维删旧密钥」之后就再也启用不了两步验证，而口令侧与已绑定侧都显示 0 stale。反证用例：手工只重封口令到 k2 并删掉 k1 → 第一步 ticket 成功、第二步 401，钉住上一版的操作结论里的洞。

统一响应：`{ "code": 0, "message": "ok", "data": ..., "request_id": "..." }`；非 0 code 表示业务错误，HTTP 状态码同步表达 4xx/5xx。

---

## 6. 数据模型要点

- `users`：id、phone_hash、**password_hash（v3.3 起为自描述 argon2id 摘要；v3.11 起再套 AES-256-GCM 信封 `secrets:v1:<kid>:<b64>`，AAD=`pwd|<uid>`，列宽 `VARCHAR(512)`；无前缀记录按明文兼容）**、salt（仅旧格式使用，迁移后置空）、role、kyc_status、birth_date、adult_flag、status、**token_ver（v3.10，BIGINT 默认 0，只增不减：改密 / 重置 / 退出所有设备 / 封禁时 +1，网关据此吊销旧 token）**、**mfa_enabled（v3.12，TINYINT(1)）、mfa_secret（AES-256-GCM 信封，AAD=`mfa|<uid>`，列宽 `VARCHAR(512)`）、mfa_pending（未确认的绑定密钥，同信封；确认后清空）、mfa_step（BIGINT，上次成功消费的 TOTP 时间步，用于单调递增防重放）、mfa_recovery（TEXT，逗号分隔的恢复码 HMAC 校验值，**不存明文**，用掉一个删一个）**、created_at
- `login_attempts`（v3.4）：id（`lg_<sha256(phone)[:16]>`）、phone_mask、fails、first_fail_at、last_fail_at、last_ip（仅网段）、locked_until、updated_at
- `sms_codes`（v3.8）：id（`vc_<sha256(scene|phone)[:16]>`）、phone_mask、scene、code_hash（**HMAC 校验值，不存明文验证码**；空 = 无有效码）、attempts、sent_at、expires_at、used_at、day_start、day_count（24h 限额窗口）。**未注册手机号也建记录**（账号存在性不可探测的前提），但不会真的投递；一次成功重置即把记录置为已用。
- `guard_alerts`（v3.9）：id（`ga_<sha256(net|windowStart)[:16]>`，**窗口桶进主键即去重**）、net（网段，如 `203.0.x.x`，**不存完整 IP**）、locks（窗口内被锁定的不同账号数）、phones（脱敏手机号样本，逗号分隔，最多 10 个）、window_start、created_at、notified（成功通知的管理员数）。`idx_created` 供看板倒序取最近若干条。
- `login_nets`（v3.13）：id（`ln_<sha256(uid|net)[:16]>`，**主键含 uid 与网段，同一账号同一网段只有一行**）、user_id、net（网段，如 `203.0.x.x`，**不存完整 IP**）、first_seen_at、last_seen_at、login_count、alerted、alerted_at。索引 `(user_id, last_seen_at)` 支撑本人自查倒序取最近若干条。这是「登录网段」而不是「登录流水」：只回答「这个账号从哪些网段来过」，不记每次登录的细节。
- `login_sessions`（v3.14）：id（`dev_<随机>`，**同时写在 token 签名载荷的 sid 里**，客户端改不了）、user_id、device（设备形态「浏览器 · 系统」，来自 UA 精简解析，**不留存完整 UA**）、net（网段，**不存完整 IP**）、created_at、last_seen_at（网关回源时推进，5 秒粒度）、revoked、revoked_at、reason（user_revoke / logout_all / password_change / password_reset / banned / mfa_disable）。索引 `(user_id, created_at)` 支撑列表倒序；单账号上限 50 行（超限只淘汰最旧的已退出会话）。
- `providers`：id、user_id、category、credentials、review_status、online、rating、settlement_account
- `broadcasts`：id、provider_id、user_id、title、category、rate_per_min_fen、state(live/busy/closed)、room_id、session_id、started_at、closed_at（**开播时 room_id 与 session_id 为空**）
- `invitations`：id、broadcast_id、provider_id、provider_user_id、user_id、minutes、amount_fen、order_id、session_id、state(pending/accepted/rejected/cancelled/expired)、expires_at、decided_at
- `sessions`：id、booking_id、**broadcast_id、invitation_id、provider_user_id**、user_id、provider_id、room_id、order_id、state、started_at、ended_at、billed_minutes、terminate_reason、**user_camera_opt_in(unset/video/audio/off)、camera_decided_at**
- `orders`：id、session_id、amount_fen、state(pending/frozen/paid/settled/refunded)、payment_channel、paid_at
- `ledger`：id、order_id、direction、amount_fen、counterparty、memo（复式记账，不可更新）
- `safety_cases`：id、session_id、source(machine/manual/report)、category、severity、decision、evidence_hash、**reporter_id（v1.3）**
- `messages`（v1.2）：id、session_id、from_user_id（可信身份）、from_role、content、state(approved/blocked)、moderation_reason、safety_case_id、created_at
- `reviews`（v1.2）：id、session_id（唯一约束）、user_id、provider_id、rating(1~5)、comment、state(pending/approved/rejected)、moderator、moderated_at、created_at
- `availabilities`（v1.3）：id、provider_id、provider_user_id、date、start_time、end_time、state(open/booked/closed)、booking_id、created_at（**无金额字段**）
- `bookings`（v1.3）：id、user_id、provider_id、provider_user_id、slot_id、date、start_time、end_time、minutes、status(requested/confirmed/rejected/cancelled/completed/expired/**provider_cancelled（v3.20）**)、note、**cancel_reason / cancel_note / cancelled_by / cancelled_at / lead_minutes（v3.20：服务者侧取消的原因、责任主体与提前量；`lead_minutes` 为负表示已过开始时间）**、**proposed_slot_id / proposed_date / proposed_start_time / proposed_end_time / proposed_minutes / proposed_note / proposed_at / proposal_expires_at / resume_status（v3.21：改期提议；`resume_status` 保存提议前的状态，拒绝或失效后回到这里，而不是一律回 confirmed）**、session_id、decided_at（**无金额、无 order_id**）
- `provider_cancel_alerts`（v3.20）：id（`pca_<providerID>_<YYYY-MM-DD>`，**同服务者同日只有一行，即告警去重键**）、provider_id、count、notified、created_at。这是「频繁取消」告警的发送记录，不是取消流水（取消流水在 `bookings` 里）
- `favorites`（v1.3）：id、user_id、provider_id、created_at（`UNIQUE(user_id, provider_id)`，私有）
- `appeals`（v1.3）：id、session_id、case_id、user_id、reason、state(pending/upheld/overturned/rejected)、reviewer、review_note、reviewed_at
- `room_presence`（v1.2）：room_id、user_id、last_seen（仅在线心跳，不存媒体内容）
- `calls`（v1.4）：id、session_id、room_id、caller_id、callee_id、state(ringing/answered/declined/missed/cancelled/completed)、ring_seconds、expires_at、compensation_id、reason、decided_by、answered_at、decided_at
- `compensations`（v1.4）：id、call_id、booking_id、session_id、user_id、type(refund/priority_rebooking)、refund_fen、order_id、reason、state、created_at（**无余额字段**）
- `consents`（v1.4）：id、session_id、user_id、version、content_hash、agreed_at（`UNIQUE(session_id,user_id)`，只存摘要）
- `materials`（v1.4）：id、session_id、from_user_id、title、body、state(approved/blocked)、moderation_reason、created_at（仅文本）
- `summaries`（v1.4）：id、session_id、author_id、content、follow_up、state、moderation_reason、created_at、updated_at（`UNIQUE(session_id)`）
- `export_tickets`（v2.7）：id、user_id、expires_at、used_at、request_ip、counts(JSON)、created_at；索引 `(user_id, created_at)` 支撑频次统计。**只存申领状态，不存任何业务数据副本**——导出内容即时聚合、即时返回，不留二次存储。**v3.5 新列**：`encrypted TINYINT(1)`（加密与否在申领时刻固定）、`pass_check VARCHAR(64)`（口令的 HMAC-SHA256 校验值，绑定 `EXPORT_SECRET`——**不是口令存储形态**，拖库者无密钥无法离线爆破）。
- `pay_nonces`（v2.8）：id(nonce)、expires_at（`PRIMARY KEY(id)` 即去重闸门，跨实例并发回调只可能有一条插入成功；到期行由 `claimNonce` 顺带清理）。**只存 nonce 与有效期，不存报文、不存金额**——防重放不需要知道「重放的是什么」。
- `money_jobs`（v2.9）：id(`mj_<hash(kind|order_id)>`)、kind(settle/refund)、order_id、session_id、comp_id、reason、amount_fen、minutes、state(pending/done/dead)、attempts、next_at（投递租约）、last_error、delivered_at。**主键即幂等键**：同一订单的同一资金动作只可能有一条任务；`idx_state_next` 支撑 sweep 只捞到期未完成的任务。不存卡号与支付凭证。
- `call_gates`（v3.0）：id(`gate:<session_id>`)、session_id、call_id（空=已释放）、expires_at（租约）、created_at。**主键即互斥锁**：同一会话同时只能有一条振铃呼叫，跨实例由主键唯一性保证；持有者崩溃后到期可被接管。
- `idem_keys`（v3.1）：id(`idem_<hash(uid|method|path|key)>`)、user_id、key、method、path、state(in_progress/done)、status、body（≤256KB）、created_at、closed_at。**主键含 uid**：幂等键按用户隔离，避免跨用户命中他人响应；`idx_user` / `idx_closed` 支撑归档清理。只存响应副本，不存请求体。
- `audit_log`：id、seq、actor、action、target、payload、prev_hash、hash、created_at（哈希链，append-only）
- `coin_accounts`（v3.23）：user_id（主键）、balance、total_recharged、total_spent、total_refunded、updated_at。余额视图，`Mutate` 单写者保证并发安全。
- `coupons`（v3.24）：id / user_id / kind(welcome|referral|care) / title / amount_fen / min_fen / status(active|used|expired|revoked) / source_ref / used_order_id / used_at / expires_at / created_at。面额与有效期由服务端常量决定，客户端无法传入。
- `referrals`（v3.24）：id = invitee_id（**一人一条，结构上只有一层**）、invitee_id / referrer_id / code / state(bound|rewarded) / created_at / rewarded_at。
- `settlement_invoices`（v3.24）：id(`inv_<hash(provider|period)>`，确定性主键即幂等键) / provider_id / account_id / period / title / tax_no / amount_fen / state(requested) / created_at。**金额由结算单计算，不接受前端传值**。
- `coin_ledger`（v3.23）：id（`ce_<kind>_<hash(kind|ref)>`，**确定性主键即幂等键**）、user_id、direction(in/out)、coins、balance_after、kind（recharge / spend / service_refund / balance_refund / adjust）、ref、amount_fen、memo、created_at。只追加，每笔都带对应人民币分值，可与 `ledger` 逐笔对账。
- `reconcile_findings`（v3.28）：id(`fd_<hash(kind|code|ref)>`，**确定性主键——同一条差异永远命中同一条台账，复发可被看见**)、kind(issue/advisory)、code、ref、detail（最新描述，复发时把上次处置结论挪进前缀）、state(open/resolved/resolved_stale)、seen_count、reopen_count、first_seen/last_seen、resolved_by/resolved_at/resolve_note。**只记录人的处置决定，不修账**；resolved_stale 与人工 resolved 在审计上可区分（消失 ≠ 有人签字）。
- `alerts`（v3.29）：id(`alt_...`)、sev(info/warn/critical)、source、kind(reconcile/channel_reconcile/money_job_dead)、title、body、ref、webhook_state(delivered/failed/disabled)、webhook_error、created_at。**每条告警都落台账**——外推失败不丢事件；webhook 结果如实标注，「告警没送出去」可被检查。
- `channel_reconciliations`（v3.26）：id(`rc_<hash(channel|date|entries|Σamount_fen)>`，**确定性主键即幂等键**，同一份对账单重复导入只命中同一批)、channel、date、entries、matched、missing_in_channel、missing_local、amount_mismatch、status_mismatch、local_fen、channel_fen、diff_fen、issues[]（上限 500 条，`truncated` 标记）、created_at。**只存对账结论，不存渠道原始报文、不存卡号与持卡人信息**；不修改订单与流水。

---

## 7. 部署与运行

- **移动端**：`android/dist/live-platform.apk`（v1.4.0 / versionCode 5 / minSdk 24 / targetSdk 34，debug v2+v3 签名）为 WebView 容器，加载网关静态资源并共用 `/api/v1/*` 契约；服务器地址与**启动端（自动 / 用户端 / 主播端）**可配置，摄像头/麦克风按最小权限代理。启动端仅决定初始路由，角色权限仍由 JWT + 服务端判定。呼叫补偿、通话自检、同意书等能力随 Web 端自动可用，无需改动 APK 代码。
- **本地**：`scripts/start.sh` 一键拉起 9 个服务 + 网关；默认内存存储（可 JSON 快照），零外部依赖即可演示全链路。
- **容器**：`deploy/docker-compose.yml` 带 MySQL 8 + **coturn TURN 中继**与健康检查，设置 `DATABASE_DSN` 后全部服务切换为 `SQLTable` 持久化；`STUN_URL` / `TURN_URLS`（或单 `TURN_URL`，支持多地域与 `turns:`）/ `TURN_SECRET`（REST 短期凭证密钥，与 coturn `static-auth-secret` 一致）/ `TURN_TTL` 由编排注入；内容安全通道 `MODERATION_PROVIDER` / `MODERATION_ENDPOINT` / `MODERATION_SECRET` / `MODERATION_TIMEOUT` / `MODERATION_FAIL_MODE` 同样由编排注入（本地默认 `local` + `closed`，生产强制 `http` + `closed`）；导出凭据 `EXPORT_SECRET`（缺省回退 `JWT_SECRET`，建议单独配置）/ `EXPORT_TICKET_TTL` / `EXPORT_DAILY_LIMIT` / **`EXPORT_PBKDF2_ITERATIONS`（v3.5，导出口令 KDF 轮数，默认 600k、夹紧 100k~5M——OWASP 对 PBKDF2-HMAC-SHA256 的推荐下界是 100k）**；支付回调 `PAY_SECRET`（回调 HMAC 密钥，须与机构约定一致）/ `PAY_CALLBACK_WINDOW`（默认 `5m`）/ `ALLOW_MOCK_PAY`（生产必须 `false`）；资金任务 `MONEY_MAX_ATTEMPTS`（默认 6）/ `MONEY_LEASE_SECONDS`（默认 30，投递租约）；幂等键 `IDEMPOTENCY_STALE_SECONDS`（默认 60，处理中超时可接管）；内容安全词表 `MODERATION_LEXICON`（外置 JSON，仅挂给 session/provider/safety 三个执行审核的服务；设为 `builtin` 回内置）与 `MODERATION_SHADOW_REPORT`（默认上报 shadow 命中到 risk，`off` 关闭）；口令摘要落库加密的密钥环 `SECRET_BOX_KEYS` / `SECRET_BOX_KEY_ID` 由编排注入（compose 已挂给 user 服务，生产应由 KMS / Vault 下发而不是写进编排文件）。
- **生产**：每个 `cmd/*` 单独构建镜像 → Kubernetes Deployment + Service；MySQL 按域分库、Redis 存房间/限流、Kafka 承载 `session.*` / `safety.*` / `billing.*` 事件、对象存储保存证据（WORM）、媒体层用 SRS/LiveKit。TURN 需换短期凭证 + TLS，WS 网关需支持连接 draining。
- **存储抽象**：`internal/shared/store` 定义 `Storer[T]` 接口（`Put/Get/List/Find/Mutate/Delete/Count`），`NewTable` 工厂按 `DATABASE_DSN` 选择 `MemTable` 或 `SQLTable`；业务层只依赖接口，介质切换无需改动业务代码。**v2.5 并发语义**：`Mutate` 在 `MemTable` 内由 RWMutex 串行化，在 `SQLTable` 内走事务 + `SELECT ... FOR UPDATE` 行锁，跨实例不会丢更新；MySQL 1213/1205 自动退避重试 3 次，最终失败如实上抛（`Put` 为整条覆盖写，last-write-wins）。**v2.9 新增 `Create`**：按确定性主键「不存在则插入、存在则原样返回」，进程内靠同一主键、跨实例靠 `INSERT IGNORE` 的主键唯一性，是「按幂等键去重」的存储原语——`Put` 会覆盖已有进度，`Mutate` 又不能创建，二者都不适合做幂等登记（资金任务即用它）。
- **服务间按用户聚合**：`shared.GetAs` / `CallAs` 在内部令牌之外再带 `X-Gateway: 1` + `X-User-ID` + `X-User-Role`，使业务服务看到的身份与网关注入等价；仅用于服务端编排（当前为个人数据导出）。业务侧仍以 `shared.Identity()` 单点取身份，不新增信任分支。
- **媒体链路**：每台设备一个 `RTCPeerConnection`（`PeerLink`），主播端发 offer / 用户端回 answer；v1.4 起 SDP/ICE 优先经 `signaling-svc` 的 WebSocket hub 实时推送，HTTP 轮询保留为降级与回溯通道；`issueToken` / `hello` 下发 STUN+TURN，前端按 2 秒采样 QoS。生产仍需接 SFU 与多地域 TURN。
- **审计校验**：`GET /api/v1/risk/audit-verify` 按 `seq` 重算整条哈希链，可检出篡改与删除；管理看板实时展示链头与校验结果。
- **启动守卫**：`APP_ENV=production` 时强制校验 `JWT_SECRET` / `INTERNAL_TOKEN` / `DATABASE_DSN` / **`TURN_URLS` + `TURN_SECRET` + 至少一条 `turns:` TLS 中继**（v2.3 起固定口令、v2.4 起纯明文中继均直接拒绝启动）/ **`MODERATION_PROVIDER=http` + `MODERATION_ENDPOINT` + `MODERATION_SECRET` 且 `FAIL_MODE=closed`**（v2.6 起纯本地规则表不得上生产）/ **`PAY_SECRET` 非空 + `ALLOW_MOCK_PAY=false`**（v2.8 起演示直付不得带进生产）/ **密码摘要参数不低于 OWASP 最低配置**（v3.3 起 `m<19456` 或 `t<2` 拒绝启动）/ **`TOKEN_VER_FAIL_OPEN` 必须为关**（v3.10 起吊销校验不得 fail-open，否则 user-svc 抖动即吊销绕过窗口）/ **`SECRET_BOX_KEYS` + `SECRET_BOX_KEY_ID` 非空且可解析**（v3.11 起口令摘要必须落库加密，缺密钥即拒绝启动——`SecretBoxProblem()` 只回显 key id，不在错误信息里泄露密钥）/**`MFA_REQUIRED_ROLES` 非空且包含 `admin`**（v3.12 起高权限角色必须有两步验证，缺它或漏 `admin` 都拒绝启动），缺失即拒绝启动。
- **按角色广播告警（v3.20）**：`GET /internal/users/admins`（内部令牌；外部 403）返回可接收运营告警的管理员 id 列表，**只回 id、不含手机号与姓名，封禁账号不返回**。放在 user-svc 而不是各服务自建名单：账号与角色是它的权威数据，各服务各存一份迟早漂移到「新加的管理员收不到告警」。
- **种子凭据（v3.17 / v3.19）**：种子账号口令由 `SEED_ADMIN_PASSWORD` / `SEED_DEMO_PASSWORD` 提供，短于 12 位**拒绝启动**（不静默回退默认值 —— 回退会让运维以为「改过了」，比启动失败更危险）。**两个都要配**：只配管理员时，演示用户 / 服务者仍用仓库公开的 `Demo@12345`，而它们同样是可登录、可建会话、可下单的真实身份（v3.19 收尾时在公网实例上踩到并已轮换）。**改环境变量不改存量账号** —— `seed()` 只在用户表为空时执行，轮换存量必须走 `POST /auth/change-password`；两段都做完并用「旧口令 401 / 新口令 200」双向验证，才算真的换掉。
- **密码摘要参数**：`PASSWORD_ARGON2_MEMORY`（KiB，默认 65536）/ `PASSWORD_ARGON2_ITERATIONS`（默认 3）/ `PASSWORD_ARGON2_PARALLELISM`（默认 2）/ `PASSWORD_ARGON2_MAX_CONCURRENCY`（默认 4，即峰值内存约 4×MEMORY）；只有 `user-svc` 需要这组参数，其余服务不参与口令运算。调参后新摘要即按新参数生成，旧摘要靠登录时惰性迁移逐步收敛，**不需要批量刷库**（但也因此存在新旧参数并存的过渡期）。
- **登录防护参数（v3.4）**：`LOGIN_FAIL_LIMIT`（默认 5，低于 2 会夹紧——阈值 1 等于任何一次输错就锁）、`LOGIN_FAIL_WINDOW`（默认 `10m`，接受 `600` 这种纯秒数）、`LOGIN_LOCK_SECONDS`（默认 `15m`）。计数按手机号派生，落在 `login_attempts` 表，多实例共享同一份状态（`SQLTable` 下走 `FOR UPDATE`）。
- **注册口令强度（v3.6）**：`PASSWORD_REJECT_WEAK`（默认 `true`，`off` 仅供灰度/排障）。五类检查在 `shared/passpolicy.go`（纯函数），user 服务注册入口调用；只在注册时生效，登录与存量账号不受影响。
- **短信验证码通道（v3.8）**：`SMS_PROVIDER`（`log` 本地开发写服务日志 / `http` 生产接服务商，**生产守卫强制 http 并拒绝 log**）、`SMS_ENDPOINT` / `SMS_SECRET`（HMAC 签名，生产必填）、`SMS_CODE_TTL`（默认 `5m`）、`SMS_RESEND_COOLDOWN`（默认 `60s`）、`SMS_DAILY_LIMIT`（默认 5 次/24h）、`SMS_MAX_ATTEMPTS`（默认 5 次失败即作废）、`SMS_TIMEOUT`（默认 `3s`）。
- **网段撞库告警（v3.9）**：`LOGIN_ALERT_SUBNET_LOCKS`（默认 5，夹紧 2~100——阈值 1 等于「锁一个号就告警」，会把正常用户打错口令也算成撞库）、`LOGIN_ALERT_WINDOW`（默认 `10m`，同时是告警去重的窗口桶宽度）。告警落在 `guard_alerts` 表，最近 5 条随 `GET /admin/login-guard` 下发；**只通知不封禁**。
- **凭证吊销（v3.10）**：`TOKEN_VER_CACHE_TTL`（默认 `5s`，接受 `5` 这种纯秒数；`0` = 每请求回源，上限 5 分钟夹紧）、`TOKEN_VER_FAIL_OPEN`（默认空 = 关；回源失败且无缓存时是否放行，**生产守卫强制为关**）。网关缓存 `uid → ver`，容量上限 20000 条（超限先清过期、再随机丢一条；网关是缓存不是权威存储，丢条目只多一次回源）。
- **摘要落库加密（v3.11）**：`SECRET_BOX_KEYS`（密钥环，`kid:base64(32 字节密钥)` 逗号分隔；轮换时追加新项，旧项留到 `stale` 归零后再删）、`SECRET_BOX_KEY_ID`（活跃 key id，必须存在于环内）。**只有 `user-svc` 需要这组参数**。未设置整组 → 关闭加密、明文直通（本地开发用，`scripts/start.sh` 会自动注入 `dev-k1` 并打印提示）；`APP_ENV=production` → 守卫强制要求，且密钥非法直接拒绝启动。密钥长度不是 32 字节、base64 非法、kid 重复、KEY_ID 不在环内都会在启动时明确报出（错误信息只含 kid）。
- **两步验证（v3.12）**：`MFA_REQUIRED_ROLES`（逗号/分号/空格分隔的角色名，命中的角色必须绑定 TOTP 才能调业务接口；空 = 不做强制，仅提供能力）、`MFA_RECOVERY_SECRET`（恢复码 HMAC 密钥，缺省回退 `JWT_SECRET`；建议单独配置，否则换 JWT 密钥会一次性作废所有用户的恢复码）、`MFA_ISSUER`（验证器 App 里显示的服务名，默认 `连线`）。**只有 `user-svc` 需要这组参数**，网关另需 `MFA_REQUIRED_ROLES` 做闸门判断。`APP_ENV=production` 时守卫强制该变量非空且包含 `admin`——高权限账号没有第二因子，等于整条审计链只需要一个口令就能改写。算法参数（SHA1 / 6 位 / 30 秒）不是可配置项：改成 SHA256 会让默认配置的验证器 App 扫出来的码永远不对。
- **异地登录告警（v3.13）**：`LOGIN_NET_ALERT_MAX_PER_DAY`（默认 `5`，夹紧 1~50——同一账号窗口内最多收到几条「新网段登录」提醒；**刻意不允许 0**，要关闭应显式改代码或下线端点）、`LOGIN_NET_ALERT_WINDOW`（默认 `24h`，夹紧 1h~7d，接受 `86400` 这种纯秒数）。**只有 `user-svc` 需要这组参数**。提醒发给本人（站内信），与 v3.9 发给管理员的网段撞库告警是两件事：判据（账号×新网段 vs 网段×窗口内锁定数）与对象都不同，但共享「只存网段不存完整 IP」的口径。
- **在线设备与精确吊销（v3.14）**：**没有新增环境变量** —— 会话行上限（50）与列表条数（20）是常量而非配置项：把上限配得过大等于允许攻击者刷爆一张表，配得过小等于让设备列表失真，两者都不该留给运维在深夜做决定；要调整应改代码并过评审（与「告警窗口不允许配 0」同一哲学）。网关侧复用 `TOKEN_VER_CACHE_TTL` 作为 sid 状态的缓存 TTL（同一缓存族、同一推送模型，不引入第二套时间参数）。
- **摘要重封批处理（v3.15 / v3.16）**：**没有新增环境变量** —— 批处理以「当前活跃密钥」（`SECRET_BOX_KEY_ID`）为目标，幂等可重复执行，不需要单独的调度参数。运维动线：轮换密钥（`SECRET_BOX_KEYS` 追加新项 + `SECRET_BOX_KEY_ID` 指向新项）→ 管理端执行一次重封 → **确认 `password-sealing` 的 `old_key_removable=true`**（口令 / 已绑定 MFA / 未确认绑定三个维度 stale 全为 0）→ 旧密钥从环里移除。**不要只看口令侧的 `stale`**：`mfa_secret` 与 `mfa_pending` 用的是同一套信封，只看口令侧就删钥匙会让所有两步验证用户第二步永远失败（v3.16 已把两者纳入同一批，并由 `old_key_removable` 统一给出结论）。当前为同步全量遍历（十万级以上应改异步作业）；argon2 参数重算仍需明文口令，只能靠登录惰性迁移。
- **优雅停机（v3.19）**：`shared.Serve` / `serveWithDrain` 接管 SIGTERM / SIGINT —— 先 `draining.Store(true)` 让 `/healthz` 立刻转 **503 + `Retry-After`**（先把流量摘走，否则负载均衡仍把新连接打进来，`Shutdown` 只是快速拒绝，不叫优雅），再 `srv.Shutdown` 等在途请求结束，上限 **10 秒**（小于 systemd `TimeoutStopSec=20`，留余量，否则补一刀 SIGKILL 前面全白等）。**WebSocket 长连单独关**：hijack 后的连接不被 `Shutdown` 跟踪，`signaling` 通过 `shared.OnShutdown` 注册 `hub.closeAll()` 主动关闭（避免 shared 反向依赖业务包成环）。新增单测 3 条：drain 期 healthz 转 503、在途请求被等完、超时如实上报。
- **无人值守巡检（v3.19）**：`deploy/healthcheck.sh` 由 cron 每 5 分钟执行，五项判据 = 十个端口 healthz 全 200 / MySQL **可写**（`CREATE TABLE IF NOT EXISTS` 探针 —— 只 ping 在磁盘满时仍通，但写不进）/ 磁盘水位 `DISK_MAX_PCT`（默认 90）/ 备份新鲜度 `BACKUP_MAX_AGE_H`（默认 26，日备份留 2 小时余量）/ **日志无存储回退**（`DATABASE_DSN` 配错时服务不崩、静默退回内存表 —— 看板全绿但重启丢数据，所以判据是"有没有回退标记"而不是"有没有报错"）。异常追加 `alert.log` 并可选 POST `ALERT_WEBHOOK`（无 webhook 也不静默，文件 + syslog 双通道留痕），退出码 0/1 供 cron 与监控直接消费。**不做业务正确性校验、不自动修复**。
- **角色状态机与定时补偿**：开播 / 邀请 / 接麦 / 拒麦 / 撤回、时段发布 / 预约状态变更、呼叫收尾与补偿，跨表状态统一由 `session-svc.flowMu` 串行化；`StartSweeper()` 后台 ticker 幂等处理未接呼叫、预约过期、爽约、已结束呼叫收尾、**时段/凭证对账回收（v3.0）** 与**资金任务投递（v2.9）**，读接口另有惰性过期兜底。v3.0 起，两条最关键的不变量（时段占位、振铃互斥）已下沉到存储层 CAS/幂等创建，不再依赖进程锁；`flowMu` 其余用法本身都走 `Mutate` CAS，进程锁只用于减少无谓冲突。
- **资金与补偿隔离**：`availabilities` / `bookings` 域不持有金额、不调用 `billing-svc`；补偿只有原路退款与非资金权益两类，`compensations.refund_fen` 对 `priority_rebooking` 恒为 0，避免形成预付款资金池或平台余额。

---

## 8. 明确不实现的范围

见 `docs/compliance.md`。包括：私密陪伴/挑逗类目、赌博或抽奖玩法、虚拟币提现/转让/赠送、充值返利与赠送金币、**用户侧**充值与消费排行榜、邀请返现与多级佣金、用户侧可回放的私密录屏、"检测但不封禁"的巡查策略、按外貌/性别导向的筛选与营销。（金币本身以单用途预付形态提供，边界见 §4.44 与合规控制点 71/72；被剔除功能的**替代实现**见 §4.45 与合规控制点 73~76。）
