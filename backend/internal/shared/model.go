package shared

import (
	"strings"
	"time"
)

func Now() string { return time.Now().Format(time.RFC3339) }

// OrNow 空值兜底为当前时间（锚点等跨服务字段的可选时间戳统一口径）。
func OrNow(s string) string {
	if strings.TrimSpace(s) == "" {
		return Now()
	}
	return s
}

// ---------------- 用户域 ----------------

type User struct {
	ID           string `json:"id"`
	Phone        string `json:"phone"`
	PasswordHash string `json:"password_hash"`
	Salt         string `json:"salt"`
	Nickname     string `json:"nickname"`
	Role         string `json:"role"`
	KYCStatus    string `json:"kyc_status"`
	BirthDate    string `json:"birth_date"`
	Adult        bool   `json:"adult"`
	Status       string `json:"status"`
	// ClosingAt 是 v3.50 注销冷静期的开始时间（RFC3339）：status=closing 时有效，
	// 冷静期过期后该账号的下次登录尝试触发匿名化清理（惰性 purge）。
	ClosingAt string `json:"closing_at,omitempty"`
	// TokenVer 是 v3.10 的 token 版本号（默认 0）：改密 / 重置 / 退出所有设备 /
	// 封禁时 +1，网关据此判定「这枚 token 是否已落后于当前版本」。
	// 只增不减——把版本回退等于把已吊销的 token 重新激活。
	TokenVer  int64  `json:"token_ver"`
	CreatedAt string `json:"created_at"`
	// ---- v3.12 两步验证（TOTP）----
	// MFAEnabled 为 true 表示已绑定并确认过（只写了 secret 但没确认的仍是 false，
	// 否则「扫不进二维码」的用户会被自己锁在门外）。
	MFAEnabled bool `json:"mfa_enabled,omitempty"`
	// MFASecret 是 base32 共享密钥，落库前经 v3.11 的同一套信封加密（AAD=`mfa|<uid>`），
	// 拖库拿到也解不开——这是「拖库即拿到全部第二因子」的堵口。
	MFASecret string `json:"mfa_secret,omitempty"`
	// MFAStep 是最近一次成功使用的时间步，用于**重放防护**：
	// 命中 step 必须严格大于它，否则截获的码在有效期内可以再用一次。
	MFAStep int64 `json:"mfa_step,omitempty"`
	// MFARecovery 是恢复码的 HMAC 校验值（不是明文码），用掉一个删一个。
	MFARecovery []string `json:"mfa_recovery,omitempty"`
	// MFAPending 是「已生成但尚未用动态码确认」的临时密钥（同样信封加密）。
	// 单独一列而不是直接写 MFASecret：未确认的密钥绝不能被当作已启用来放行。
	MFAPending string `json:"mfa_pending,omitempty"`
}

func (u User) GetID() string { return u.ID }

// WebAuthnCred 是 v3.59 的一条通行密钥凭证（见 user/webauthn.go）：
// 公钥坐标与签名计数器入库，私钥永远不离开 authenticator——拖库拿不到
// 任何可用于伪造登录的东西，这是与口令摘要、TOTP 密钥的本质区别。
type WebAuthnCred struct {
	ID           string `json:"id"`
	UserID       string `json:"user_id"`
	CredentialID string `json:"credential_id"` // base64url（authenticator 侧唯一标识）
	PubX         string `json:"pub_x"`         // base64url，P-256 x 坐标
	PubY         string `json:"pub_y"`         // base64url，P-256 y 坐标
	SignCount    uint32 `json:"sign_count"`    // 最近一次断言的签名计数器（克隆检测）
	Name         string `json:"name"`
	CreatedAt    string `json:"created_at"`
}

func (c WebAuthnCred) GetID() string { return c.ID }

// Public 对外脱敏，实名信息与密码摘要不出用户域。
func (u User) Public() map[string]any {
	return map[string]any{
		"id": u.ID, "phone": maskPhone(u.Phone), "nickname": u.Nickname,
		"role": u.Role, "kyc_status": u.KYCStatus, "adult": u.Adult,
		"status": u.Status, "created_at": u.CreatedAt,
	}
}

// ExportView 是「本人数据副本」里的账户段：手机号与出生日期按完整值给出，
// 密码摘要、盐与证件号码一律不出域（数据可携带不等于泄露凭证）。
func (u User) ExportView() map[string]any {
	return map[string]any{
		"id": u.ID, "phone": u.Phone, "nickname": u.Nickname,
		"role": u.Role, "kyc_status": u.KYCStatus, "birth_date": u.BirthDate,
		"adult": u.Adult, "status": u.Status, "created_at": u.CreatedAt,
	}
}

func maskPhone(p string) string {
	if len(p) < 7 {
		return "***"
	}
	return p[:3] + "****" + p[len(p)-4:]
}

// ---------------- 供给域 ----------------

type Provider struct {
	ID           string  `json:"id"`
	UserID       string  `json:"user_id"`
	DisplayName  string  `json:"display_name"`
	Category     string  `json:"category"`
	Bio          string  `json:"bio"`
	Credential   string  `json:"credential"`
	ReviewStatus string  `json:"review_status"`
	Online       bool    `json:"online"`
	Rating       float64 `json:"rating"`
	// v3.46 评分可信度：Rating 是贝叶斯平滑后的展示值（抗少量刷分虚高），
	// RatingCount 是计入评分的已审核评价条数——前端必须一起展示，
	// 「4.9 分」和「4.9 分 · 32 条评价」的可信度完全不同。
	RatingCount   int    `json:"rating_count"`
	RatePerMinFen int    `json:"rate_per_min_fen"`
	TotalSessions int    `json:"total_sessions"`
	CreatedAt     string `json:"created_at"`
}

func (p Provider) GetID() string { return p.ID }

// Broadcast 表示服务者（主播端）主动开启的「可邀请连麦」状态。
// 仅一对一连麦受邀入口，不提供公开直播广场、多人房间或公开推流：
// 开播只是主播端本地预览 + 声明可被邀请，真正的媒体房间只在主播接麦后创建。
// State: live（可受邀） / busy（连线中） / closed（已关播）。
type Broadcast struct {
	ID            string `json:"id"`
	ProviderID    string `json:"provider_id"`
	UserID        string `json:"user_id"`
	Title         string `json:"title"`
	Category      string `json:"category"`
	RatePerMinFen int    `json:"rate_per_min_fen"`
	State         string `json:"state"`
	RoomID        string `json:"room_id"`
	SessionID     string `json:"session_id"`
	StartedAt     string `json:"started_at"`
	ClosedAt      string `json:"closed_at"`
	CreatedAt     string `json:"created_at"`
	Note          string `json:"note"`
	// v3.30 即时倾诉：主播在开播场次上显式开启「可接即时请求」。
	// 不开播不参与匹配；auto_accept 为真时匹配成功即自动接麦建会话。
	InstantEnabled    bool `json:"instant_enabled"`
	InstantAutoAccept bool `json:"instant_auto_accept"`
	InstantMaxMinutes int  `json:"instant_max_minutes"`
}

func (b Broadcast) GetID() string { return b.ID }

// Invitation 是用户端向已开播主播发起的付费连麦邀请。
// 邀请时下单冻结/支付，主播拒麦、用户撤回或超时则原路退款；只有接麦才建立会话与房间。
// State: pending / accepted / rejected / cancelled / expired。
type Invitation struct {
	ID             string `json:"id"`
	BroadcastID    string `json:"broadcast_id"`
	ProviderID     string `json:"provider_id"`
	ProviderUserID string `json:"provider_user_id"`
	UserID         string `json:"user_id"`
	Minutes        int    `json:"minutes"`
	AmountFen      int    `json:"amount_fen"`
	OrderID        string `json:"order_id"`
	SessionID      string `json:"session_id"`
	State          string `json:"state"`
	Note           string `json:"note"`
	// PayWith（v3.23）：rmb / coins。退款文案与对账都靠它区分
	//「退回人民币」与「退回金币余额」。
	PayWith   string `json:"pay_with"`
	CreatedAt string `json:"created_at"`
	DecidedAt string `json:"decided_at"`
	ExpiresAt string `json:"expires_at"`
	// v3.30：来源为即时匹配时记录请求号，便于退款与审计追溯。
	InstantRequestID string `json:"instant_request_id,omitempty"`
	// v3.38：预授权请款失败入队重试时记录任务号。接麦前须确认请款已成功，
	// 否则会出现「服务已提供但钱没到账」。终态后清空。
	CaptureJobID string `json:"capture_job_id,omitempty"`
	PayState     string `json:"pay_state,omitempty"` // paid / retrying / failed
	// v3.39：请款失败后的一键重试。RetriedAt 是原邀请的「已重试」标记（防重复
	// 扣款闸门），RetryOfID 记在新邀请上指向来源，便于审计追溯整条失败→重试链。
	RetriedAt string `json:"retried_at,omitempty"`
	RetryOfID string `json:"retry_of_id,omitempty"`
}

func (i Invitation) GetID() string { return i.ID }

// InstantRequest 是用户发起的「即时倾诉」匹配请求。
// 排队与匹配阶段不扣费；只在匹配成功、邀请创建那一刻扣金币。
// State: queued / offered / accepted / cancelled / expired / failed。
type InstantRequest struct {
	ID        string `json:"id"`
	UserID    string `json:"user_id"`
	Category  string `json:"category"`
	Minutes   int    `json:"minutes"`
	Anonymous bool   `json:"anonymous"`
	Note      string `json:"note,omitempty"`
	Mood      int    `json:"mood,omitempty"`
	// v3.36：coins 或 preauth（rmb 在服务端折叠为 preauth）；MethodID 只存支付方式引用。
	PayWith        string `json:"pay_with,omitempty"`
	MethodID       string `json:"method_id,omitempty"`
	State          string `json:"state"`
	ProviderUserID string `json:"provider_user_id,omitempty"`
	BroadcastID    string `json:"broadcast_id,omitempty"`
	InvitationID   string `json:"invitation_id,omitempty"`
	SessionID      string `json:"session_id,omitempty"`
	AnonAlias      string `json:"anon_alias,omitempty"`
	Reason         string `json:"reason,omitempty"`
	RequeueCount   int    `json:"requeue_count"`
	CreatedAt      string `json:"created_at"`
	ExpiresAt      string `json:"expires_at"`
	MatchedAt      string `json:"matched_at,omitempty"`
}

func (r InstantRequest) GetID() string { return r.ID }

// InstantClaim 是「同一服务者同时只接一单」的跨实例租约。
// 主键由 broadcastID 派生，靠 Create 的幂等性保证只有一个匹配者拿到。
type InstantClaim struct {
	ID          string `json:"id"`
	BroadcastID string `json:"broadcast_id"`
	RequestID   string `json:"request_id"`
	ExpiresAt   string `json:"expires_at"`
	CreatedAt   string `json:"created_at"`
}

func (c InstantClaim) GetID() string { return c.ID }

// ---------------- 交易 / 会话域 ----------------

// Booking 是「时间占位」而非资金预授权：预约阶段不收费、不冻结金额，
// 只有主播开播并由用户发起付费邀请时才走人民币直付订单。
type Booking struct {
	ID             string `json:"id"`
	UserID         string `json:"user_id"`
	ProviderID     string `json:"provider_id"`
	ProviderUserID string `json:"provider_user_id"`
	SlotID         string `json:"slot_id"`
	Date           string `json:"date"`
	StartTime      string `json:"start_time"`
	EndTime        string `json:"end_time"`
	Minutes        int    `json:"minutes"`
	// requested / confirmed / rejected / cancelled / completed / provider_cancelled（v3.20）
	Status string `json:"status"`
	Note   string `json:"note"`
	// v3.20：服务者侧取消 —— 与「用户撤回」分开记状态，否则责任会记到用户头上。
	// 原因走结构化枚举（自由文本会被用来塞联系方式/导流），note 为可选补充说明。
	CancelReason string `json:"cancel_reason,omitempty"`
	CancelNote   string `json:"cancel_note,omitempty"`
	CancelledBy  string `json:"cancelled_by,omitempty"` // provider / user / system
	CancelledAt  string `json:"cancelled_at,omitempty"`
	// LeadMinutes 是取消时刻距时段开始还有多少分钟（负数表示已过点）。
	// 它区分「提前一天说」与「开场前 10 分钟说不来了」——同样是一次取消，伤害完全不同。
	LeadMinutes int `json:"lead_minutes,omitempty"`
	// v3.21：改期提议 —— 服务者把已确认（或待确认）的预约平移到另一个时段，
	// 由用户接受或拒绝。原时段在提议期间**保持占位**：一旦放开，别人就会抢走，
	// 用户拒绝后回来发现「原时间没了」，改期就从补偿手段变成了惩罚。
	ProposedSlotID    string `json:"proposed_slot_id,omitempty"`
	ProposedDate      string `json:"proposed_date,omitempty"`
	ProposedStartTime string `json:"proposed_start_time,omitempty"`
	ProposedEndTime   string `json:"proposed_end_time,omitempty"`
	ProposedMinutes   int    `json:"proposed_minutes,omitempty"`
	ProposedNote      string `json:"proposed_note,omitempty"`
	ProposedAt        string `json:"proposed_at,omitempty"`
	ProposalExpiresAt string `json:"proposal_expires_at,omitempty"`
	// RescheduleCount 累计这条预约被提议改期过几次。
	// 与 Proposed* 分开保存：提议本身是临时的（接受/拒绝后就清空），
	// 而「改了几次」是履约质量的事实，清空提议时不能一起抹掉。
	RescheduleCount int `json:"reschedule_count,omitempty"`
	// ResumeStatus 是提议之前的预约状态：提议被拒绝/失效后回到这里，
	// 而不是一律回到 confirmed（用户还没确认过的单子不能因为一次改期就变成已确认）。
	ResumeStatus string `json:"resume_status,omitempty"`
	// v2.2：预约上下文 —— 用户下单时随单附带，服务者确认前可见。
	// 衣橱快照（styling）与状态快照（emotion）均过受控校验与内容安全。
	WardrobeSnapshot []WardrobeEntry `json:"wardrobe_snapshot,omitempty"`
	MoodSnapshot     *MoodSnapshot   `json:"mood_snapshot,omitempty"`
	SessionID        string          `json:"session_id"`
	DecidedAt        string          `json:"decided_at"`
	CreatedAt        string          `json:"created_at"`
}

// ProviderCancelAlert 是「服务者频繁取消预约」告警的去重记录（v3.20）。
//
// 为什么需要一行记录而不是每次取消都通知管理员：取消本身是正常业务（谁都会临时有事），
// 值得运营介入的是「反复取消」。去重键按「服务者 × 24 小时桶」生成，
// 同一服务者一天内最多惊动一次管理员，避免一次故障连发十条把真正的信号埋掉。
type ProviderCancelAlert struct {
	ID         string `json:"id"`          // pca_<providerID>_<YYYY-MM-DD>
	ProviderID string `json:"provider_id"` // 平台内服务者档案 id
	Count      int    `json:"count"`       // 触发时窗口内的取消次数
	Notified   int    `json:"notified"`    // 实际送达的管理员数
	CreatedAt  string `json:"created_at"`
}

func (a ProviderCancelAlert) GetID() string { return a.ID }

// Availability 是主播自行发布的可预约时间窗，不属于公开直播排期。
type Availability struct {
	ID             string `json:"id"`
	ProviderID     string `json:"provider_id"`
	ProviderUserID string `json:"provider_user_id"`
	Date           string `json:"date"`
	StartTime      string `json:"start_time"`
	EndTime        string `json:"end_time"`
	State          string `json:"state"` // open / booked / closed
	BookingID      string `json:"booking_id"`
	CreatedAt      string `json:"created_at"`
}

// Favorite 为用户私有收藏，不进入任何公开目录或推荐排序。
type Favorite struct {
	ID         string `json:"id"`
	UserID     string `json:"user_id"`
	ProviderID string `json:"provider_id"`
	CreatedAt  string `json:"created_at"`
}

// Appeal 让用户/主播对处置结果发起申诉，必须经管理员人工复核。
type Appeal struct {
	ID         string `json:"id"`
	SessionID  string `json:"session_id"`
	CaseID     string `json:"case_id"`
	UserID     string `json:"user_id"`
	Reason     string `json:"reason"`
	State      string `json:"state"` // pending / upheld / overturned / rejected
	Reviewer   string `json:"reviewer"`
	ReviewNote string `json:"review_note"`
	ReviewedAt string `json:"reviewed_at"`
	CreatedAt  string `json:"created_at"`
	// v3.47 处置时效与双人复核：SLA 是对申诉人的承诺（超时主动告警全部管理员）；
	// 撤销原处置推翻的是已生效的安全处置，必须两名不同管理员都提交才生效。
	SLADueAt      string `json:"sla_due_at"`
	FirstReviewer string `json:"first_reviewer,omitempty"`
	FirstDecision string `json:"first_decision,omitempty"`
	FirstNote     string `json:"first_note,omitempty"`
	FirstAt       string `json:"first_at,omitempty"`
	AlertedAt     string `json:"alerted_at,omitempty"`
}

func (a Availability) GetID() string { return a.ID }
func (f Favorite) GetID() string     { return f.ID }
func (a Appeal) GetID() string       { return a.ID }

func (b Booking) GetID() string { return b.ID }

type Session struct {
	ID              string `json:"id"`
	BookingID       string `json:"booking_id"`
	BroadcastID     string `json:"broadcast_id"`
	InvitationID    string `json:"invitation_id"`
	ProviderUserID  string `json:"provider_user_id"`
	UserID          string `json:"user_id"`
	ProviderID      string `json:"provider_id"`
	RoomID          string `json:"room_id"`
	OrderID         string `json:"order_id"`
	State           string `json:"state"`
	StartedAt       string `json:"started_at"`
	EndedAt         string `json:"ended_at"`
	BilledMinutes   int    `json:"billed_minutes"`
	PlannedMinutes  int    `json:"planned_minutes"`
	AmountFen       int    `json:"amount_fen"`
	TerminateReason string `json:"terminate_reason"`
	SafetyCaseID    string `json:"safety_case_id"`
	// UserCameraOptIn 记录用户端连麦后的显式选择：unset / video / audio / off。
	// 默认为 unset（不采集），只有用户主动确认后才允许前端申请 getUserMedia。
	UserCameraOptIn string `json:"user_camera_opt_in"`
	CameraDecidedAt string `json:"camera_decided_at"`
	CreatedAt       string `json:"created_at"`
	// v3.30：即时匹配来源标记（同意书超时 cancel 时据此识别）。
	InstantRequestID string `json:"instant_request_id,omitempty"`
}

func (s Session) GetID() string { return s.ID }

type Order struct {
	ID         string `json:"id"`
	SessionID  string `json:"session_id"`
	UserID     string `json:"user_id"`
	ProviderID string `json:"provider_id"`
	// ProviderUserID（v3.24）是收款服务者的**账号号**：结算单按它判定归属，
	// 这样服务者只能看到自己名下订单的分账，不依赖前端传的档案号。
	ProviderUserID string `json:"provider_user_id,omitempty"`
	AmountFen      int    `json:"amount_fen"`
	State          string `json:"state"`
	Channel        string `json:"channel"`
	PaidAt         string `json:"paid_at"`
	// Kind 区分订单用途（v3.23）：空 / "invite" = 一对一连线邀请；"coin_recharge" = 金币充值；
	// "coin_refund" = 金币余额原路退回。老订单没有 Kind，一律按 invite 处理（向后兼容）。
	Kind string `json:"kind,omitempty"`
	// Coins 是充值单应入账的金币数（1 元 = 10 金币）；消费类订单为 0。
	Coins int `json:"coins,omitempty"`
	// CouponID / DiscountFen（v3.24）：下单时用券抵扣的券号与抵扣金额（分）。
	// AmountFen 记的是**实付净额**，因此结算、分账、退款全部沿用净额口径，
	// 券成本由平台承担并在流水中单列（direction=coupon_discount），可对账。
	CouponID    string `json:"coupon_id,omitempty"`
	DiscountFen int    `json:"discount_fen,omitempty"`
	// TradeNo 是支付机构侧的流水号：回调幂等以它为键，同时用于事后对账。
	TradeNo   string `json:"trade_no,omitempty"`
	CreatedAt string `json:"created_at"`
}

func (o Order) GetID() string { return o.ID }

// LedgerEntry 复式流水，只追加不更新。
type LedgerEntry struct {
	ID           string `json:"id"`
	OrderID      string `json:"order_id"`
	Direction    string `json:"direction"`
	AmountFen    int    `json:"amount_fen"`
	Counterparty string `json:"counterparty"`
	Memo         string `json:"memo"`
	CreatedAt    string `json:"created_at"`
}

func (l LedgerEntry) GetID() string { return l.ID }

// ---------------- 金币钱包（v3.23） ----------------
//
// 定位：金币是**单用途预付凭证**，只能用于平台内一对一连线消费。
// 因此这里刻意只有「充值 / 消费 / 退回」三种来源，没有提现、转账、赠送、
// 兑换现金与充值返利——那几条会把预付余额变成可流通的资金池。
//
// 所有金额仍以「分」（AmountFen）记账，金币只是展示层与支付手段：
// 对账口径不变，主播分账仍是人民币，平台不做用户侧提现。

const (
	// CoinsPerYuan 是充值比例：1 元 = 10 金币（产品口径，全平台唯一出处）。
	CoinsPerYuan = 10
	// FenPerCoin 由上式推出：1 元 = 100 分 = 10 金币 → 1 金币 = 10 分。
	FenPerCoin = 100 / CoinsPerYuan
)

// CoinsFromFen 把人民币分值换算为金币（向下取整；调用方保证 fen 是 10 的倍数）。
func CoinsFromFen(fen int) int {
	if fen <= 0 {
		return 0
	}
	return fen / FenPerCoin
}

// FenFromCoins 把金币换算回人民币分值。
func FenFromCoins(coins int) int {
	if coins <= 0 {
		return 0
	}
	return coins * FenPerCoin
}

// CoinAccount 是金币余额账户，主键即 user_id（一个账号一个账户）。
type CoinAccount struct {
	UserID string `json:"user_id"`
	// Balance 是当前可用余额（金币）；不存在欠费概念——余额不足即拒绝消费。
	Balance int `json:"balance"`
	// TotalRecharged / TotalSpent / TotalRefunded 是累计计数器，只增不减，
	// 用于展示与对账；任何一次变动都同时写一条 CoinEntry。
	TotalRecharged int    `json:"total_recharged"`
	TotalSpent     int    `json:"total_spent"`
	TotalRefunded  int    `json:"total_refunded"`
	UpdatedAt      string `json:"updated_at"`
}

func (a CoinAccount) GetID() string { return a.UserID }

// ReconcileFinding 是资金对账差异的处置台账条目（v3.28）。
// 主键 = fd_<hash(kind|code|ref)>：同一条差异永远命中同一条台账，
// 这是「复发可被看见」的结构基础——修过的东西又坏了，reopen_count 会说话。
type ReconcileFinding struct {
	ID   string `json:"id"`
	Kind string `json:"kind"` // issue = 账本不一致 / advisory = 流程缺口
	Code string `json:"code"`
	Ref  string `json:"ref"`
	// Detail 保留最新一次出现的描述（对账口径可能演进），复发时把上次
	// 处置结论挪进前缀，避免「上次怎么修的」丢失。
	Detail    string `json:"detail"`
	State     string `json:"state"` // open / resolved / resolved_stale
	SeenCount int    `json:"seen_count"`
	// 复发计数：resolved 后同一差异再次出现 → 重开并 +1。
	ReopenCount int    `json:"reopen_count"`
	FirstSeen   string `json:"first_seen"`
	LastSeen    string `json:"last_seen"`
	// 处置留痕：谁、何时、依据什么关掉的。Note 为空不允许关闭；
	// resolved_stale 是「差异消失自动收口」，区别于人工签字的 resolved。
	ResolvedBy  string `json:"resolved_by,omitempty"`
	ResolvedAt  string `json:"resolved_at,omitempty"`
	ResolveNote string `json:"resolve_note,omitempty"`
}

func (f ReconcileFinding) GetID() string { return f.ID }

// Alert 是运维告警事件（v3.29）：资金域的「必须有人被叫醒」事件统一走这里，
// 站内信之外增加 webhook 外推出口。**告警投递是 best-effort**：webhook 失败
// 只记录在告警本身上（WebhookState/WebhookError），绝不阻塞业务主流程——
// 「告警没送出去」本身要可见，而不是静默丢失。
type Alert struct {
	ID     string `json:"id"`
	Sev    string `json:"sev"`    // info / warn / critical
	Source string `json:"source"` // billing / session / notify / ...
	Kind   string `json:"kind"`   // reconcile / channel_reconcile / money_job_dead / ...
	Title  string `json:"title"`
	Body   string `json:"body"`
	Ref    string `json:"ref,omitempty"`
	// WebhookState：delivered / failed / disabled（未配置 ALERT_WEBHOOK_URL）。
	// 每条告警都如实记录外推结果——「检查过」和「没查成」在告警上同理。
	WebhookState string `json:"webhook_state"`
	WebhookError string `json:"webhook_error,omitempty"`
	CreatedAt    string `json:"created_at"`
}

func (a Alert) GetID() string { return a.ID }

// CoinEntry 是金币流水，只追加不更新（与资金流水同一立场）。
type CoinEntry struct {
	ID     string `json:"id"`
	UserID string `json:"user_id"`
	// Direction：in = 入账（充值 / 消费退回），out = 出账（消费 / 余额原路退还）。
	Direction    string `json:"direction"`
	Coins        int    `json:"coins"`
	BalanceAfter int    `json:"balance_after"`
	// Kind：recharge 充值 / spend 连线消费 / service_refund 拒麦超时退回 /
	// balance_refund 余额原路退回 / adjust 人工调账。
	Kind string `json:"kind"`
	// Ref 是幂等键与对账锚点（订单号 / 邀请号 / 内部冲正号）。
	Ref string `json:"ref"`
	// AmountFen 是该笔金币变动对应的人民币分值，便于与资金流水逐笔核对。
	AmountFen int    `json:"amount_fen"`
	Memo      string `json:"memo"`
	CreatedAt string `json:"created_at"`
}

func (e CoinEntry) GetID() string { return e.ID }

// CoinPackage 是充值档位。全部严格 1:10，不做赠送/返利
// （返利型充值会被当成诱导消费，也和「不设邀请返现」的红线冲突）。
type CoinPackage struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Fen   int    `json:"fen"`
	Coins int    `json:"coins"`
	Hot   bool   `json:"hot"`
}

func (p CoinPackage) GetID() string { return p.ID }

// ---------------- 权益券（v3.24） ----------------
//
// 定位：券是「抽奖」与「邀请返现 / 多级佣金」的**合规替代**。
// 三条硬约束写在模型里而不是文案里：
//  1. 面额固定（AmountFen）——没有随机、没有概率、没有「开箱」，所以不构成抽奖；
//  2. 只能抵扣服务费，且**不可提现 / 转让 / 赠送 / 兑换现金**——没有现金等价物，
//     所以不构成返现，也没有分销层级（来源只有三种，且都是单层）；
//  3. 一单一券、抵扣上限为订单金额的 90%——避免「零元单」破坏结算与退款凭证，
//     也避免券被当成免费服务无限刷。
type Coupon struct {
	ID     string `json:"id"`
	UserID string `json:"user_id"`
	// Kind：welcome 新客券 / referral 邀请券 / care 关怀补偿券。
	// 三者都是**确定性发放**：新注册即得、好友首次服务完成即得、人工补偿即得。
	Kind      string `json:"kind"`
	Title     string `json:"title"`
	AmountFen int    `json:"amount_fen"`
	// MinFen 是可用门槛（订单金额下限），0 表示无门槛。
	MinFen int `json:"min_fen"`
	// Status：active 可用 / used 已核销 / expired 已过期 / revoked 已收回。
	Status string `json:"status"`
	// SourceRef 记录发放依据（邀请关系 / 工单号 / 运营批次），用于复盘与反作弊。
	SourceRef string `json:"source_ref"`
	// UsedOrderID 记录核销到哪一笔订单，券与订单一一对应。
	UsedOrderID string `json:"used_order_id,omitempty"`
	UsedAt      string `json:"used_at,omitempty"`
	ExpiresAt   string `json:"expires_at"`
	CreatedAt   string `json:"created_at"`
}

func (c Coupon) GetID() string { return c.ID }

// Referral 是**单层**邀请关系：一个被邀请人只能绑定一个邀请人，奖励只发一层，
// 不存在「下级的下级」。这张表是为了让「邀请激励」可追溯——奖励是券，不是现金。
type Referral struct {
	// ID 即 invitee_id（一个被邀请人一条记录，天然去重）。
	ID         string `json:"id"`
	InviteeID  string `json:"invitee_id"`
	ReferrerID string `json:"referrer_id"`
	// Code 是绑定时填的邀请码（= 邀请人账号标识），留痕用于反作弊复盘。
	Code string `json:"code"`
	// State：bound 已绑定（待被邀请人完成首次服务）/ rewarded 已发券。
	State      string `json:"state"`
	CreatedAt  string `json:"created_at"`
	RewardedAt string `json:"rewarded_at,omitempty"`
}

func (r Referral) GetID() string { return r.ID }

// SettlementInvoice 是服务者开票申请（对公结算的凭证环节）。
// 平台只做**对公分账 + 开票**，没有个人钱包提现接口。
type SettlementInvoice struct {
	ID       string `json:"id"`
	Provider string `json:"provider_id"`
	// AccountID 是提交开票的服务者账号号（对公结算主体），与档案号分开记录。
	AccountID string `json:"account_id"`
	Period    string `json:"period"`
	Title     string `json:"title"`
	TaxNo     string `json:"tax_no"`
	AmountFen int    `json:"amount_fen"`
	State     string `json:"state"`
	CreatedAt string `json:"created_at"`
}

func (i SettlementInvoice) GetID() string { return i.ID }

// ---------------- 实时信令域 ----------------

type Room struct {
	ID        string   `json:"id"`
	SessionID string   `json:"session_id"`
	Members   []string `json:"members"`
	Token     string   `json:"token"`
	ExpiresAt string   `json:"expires_at"`
	Closed    bool     `json:"closed"`
	CreatedAt string   `json:"created_at"`
}

func (r Room) GetID() string { return r.ID }

type Signal struct {
	ID        string `json:"id"`
	RoomID    string `json:"room_id"`
	From      string `json:"from"`
	Type      string `json:"type"`
	Payload   string `json:"payload"`
	CreatedAt string `json:"created_at"`
}

func (s Signal) GetID() string { return s.ID }

// ---------------- 内容安全 / 风控域 ----------------

type SafetyCase struct {
	ID           string `json:"id"`
	SessionID    string `json:"session_id"`
	Source       string `json:"source"`
	Category     string `json:"category"`
	Severity     string `json:"severity"`
	Detail       string `json:"detail"`
	Decision     string `json:"decision"`
	EvidenceHash string `json:"evidence_hash"`
	Reviewer     string `json:"reviewer"`
	ReporterID   string `json:"reporter_id"`
	CreatedAt    string `json:"created_at"`
	DecidedAt    string `json:"decided_at"`
}

func (c SafetyCase) GetID() string { return c.ID }

type Evidence struct {
	ID             string `json:"id"`
	CaseID         string `json:"case_id"`
	SessionID      string `json:"session_id"`
	SHA256         string `json:"sha256"`
	PrevHash       string `json:"prev_hash"`
	Hash           string `json:"hash"`
	ObjectKey      string `json:"object_key"`
	RetentionUntil string `json:"retention_until"`
	CreatedAt      string `json:"created_at"`
}

func (e Evidence) GetID() string { return e.ID }

type AuditLog struct {
	ID        string `json:"id"`
	Seq       int64  `json:"seq"`
	Actor     string `json:"actor"`
	Action    string `json:"action"`
	Target    string `json:"target"`
	Payload   string `json:"payload"`
	PrevHash  string `json:"prev_hash"`
	Hash      string `json:"hash"`
	CreatedAt string `json:"created_at"`
}

func (a AuditLog) GetID() string { return a.ID }

// AuditAnchor 是 v3.61 的审计链锚点（checkpoint）：risk 服务定期把链尾
// (seq, hash) 推送到 notify 服务的独立存储——哈希链只能证明「链内自洽」，
// 持有数据库写权限的内部人可以重写整条链并重算全部哈希让 verify 依然通过；
// 锚点落在另一个服务的表里，重写整链必须同时改两个服务的存储，且
// notify 侧对「同 seq 不同 hash」直接拒绝（防覆盖），对账时立即检出。
type AuditAnchor struct {
	ID        string `json:"id"`
	Service   string `json:"service"` // 锚点来源服务（当前只有 risk）
	Seq       int64  `json:"seq"`
	Hash      string `json:"hash"`
	CreatedAt string `json:"created_at"`
}

func (a AuditAnchor) GetID() string { return a.ID }

type RiskEvent struct {
	ID       string `json:"id"`
	UserID   string `json:"user_id"`
	Scene    string `json:"scene"`
	Score    int    `json:"score"`
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
	// v3.70：本次风控涉及的金额（分），用于单日累计消费上限；无金额的 scene 为 0。
	AmountFen int    `json:"amount_fen,omitempty"`
	CreatedAt string `json:"created_at"`
}

func (e RiskEvent) GetID() string { return e.ID }

type RiskRule struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Scene     string `json:"scene"`
	Threshold int    `json:"threshold"`
	Action    string `json:"action"`
	Enabled   bool   `json:"enabled"`
}

func (r RiskRule) GetID() string { return r.ID }

// ---------------- 会话内消息 / 服务评价域 ----------------

// Message 是一对一连线中的文字消息。所有消息必须过内容安全规则，
// 命中即拦截并联动生成人工复核工单，不允许未经检查的文本直达对端。
// State: approved（可投递） / blocked（已拦截）。
// Crisis=true 表示命中危机关键词：消息照常投递（求助表达必须送达），
// 同时触发危机工单与援助热线推送，绝不因命中而断流。
type Message struct {
	ID               string `json:"id"`
	SessionID        string `json:"session_id"`
	FromUserID       string `json:"from_user_id"`
	FromRole         string `json:"from_role"`
	Content          string `json:"content"`
	State            string `json:"state"`
	ModerationReason string `json:"moderation_reason"`
	SafetyCaseID     string `json:"safety_case_id"`
	Crisis           bool   `json:"crisis"`
	CrisisReason     string `json:"crisis_reason,omitempty"`
	CreatedAt        string `json:"created_at"`
}

func (m Message) GetID() string { return m.ID }

// Review 是服务结束后用户对本次服务的评价。
// 默认 pending，管理员审核通过后才计入 provider.rating 并对外展示。
type Review struct {
	ID          string `json:"id"`
	SessionID   string `json:"session_id"`
	UserID      string `json:"user_id"`
	ProviderID  string `json:"provider_id"`
	Rating      int    `json:"rating"`
	Comment     string `json:"comment"`
	State       string `json:"state"` // pending / approved / rejected / withdrawn
	Moderator   string `json:"moderator"`
	ModeratedAt string `json:"moderated_at"`
	CreatedAt   string `json:"created_at"`
	// v3.46 刷分嫌疑识别：命中信号时打标（不自动处置——判据没有因果，
	// 处置权留给人工审核）。嫌疑评价在审核队列中优先展示。
	Suspect       bool   `json:"suspect,omitempty"`
	SuspectReason string `json:"suspect_reason,omitempty"`
	// v3.54 用户撤回/删除评价的时间。withdrawn 是终态：公开列表不再出现、
	// 不计入评分，但本体保留（state + 时间戳）——刷分识别仍统计它，
	// 「删评重刷」不能洗白历史。
	WithdrawnAt string `json:"withdrawn_at,omitempty"`
}

func (r Review) GetID() string { return r.ID }

// ---------------- 呼叫 / 补偿域（v1.4 P0） ----------------

// CallRecord 是「主播呼叫用户 → 用户应答」的一对一呼叫状态机。
// 不产生任何平台余额或代金券：未接 / 拒接 / 爽约一律走原路退款 + 优先重新预约。
// State: ringing / answered / declined / missed / cancelled / completed。
type CallRecord struct {
	ID             string `json:"id"`
	SessionID      string `json:"session_id"`
	RoomID         string `json:"room_id"`
	CallerID       string `json:"caller_id"`
	CalleeID       string `json:"callee_id"`
	State          string `json:"state"`
	RingSeconds    int    `json:"ring_seconds"`
	CreatedAt      string `json:"created_at"`
	ExpiresAt      string `json:"expires_at"`
	AnsweredAt     string `json:"answered_at"`
	DecidedAt      string `json:"decided_at"`
	DecidedBy      string `json:"decided_by"`
	Reason         string `json:"reason"`
	CompensationID string `json:"compensation_id"`
}

func (c CallRecord) GetID() string { return c.ID }

// Compensation 是定时补偿任务产生的可追溯记录。
// Type 仅允许 refund（原路退款）/ priority_rebooking（优先重新预约，不含资金）。
// 明确不实现：余额、代金券、积分、虚拟币、赔付入账。
type Compensation struct {
	ID        string `json:"id"`
	CallID    string `json:"call_id"`
	BookingID string `json:"booking_id"`
	SessionID string `json:"session_id"`
	UserID    string `json:"user_id"`
	Type      string `json:"type"`
	RefundFen int    `json:"refund_fen"`
	OrderID   string `json:"order_id"`
	Reason    string `json:"reason"`
	State     string `json:"state"` // issued / applied
	// v2.9：退款投递状态（pending/done/dead）。补偿记录签发不等于钱已退回，
	// 用户需要看到的是「处理中 / 已到账 / 需人工处理」，而不是笼统的 issued。
	RefundJobID string `json:"refund_job_id,omitempty"`
	RefundState string `json:"refund_state,omitempty"`
	CreatedAt   string `json:"created_at"`
}

func (c Compensation) GetID() string { return c.ID }

// MoneyJob 是「资金出站动作」的可靠投递任务（v2.9）。
//
// 背景：结算与退款都是 session-svc 主动调 billing-svc 的跨服务写操作。此前的
// 调用是 fire-and-forget（`_ = shared.Post(...)`），billing 抖动一次就意味着
// 「用户被扣了钱但没结算」或「通知说已原路退回但其实没退」——而且订单状态已推进，
// 再也没有第二次机会。这里把资金动作先落成本地任务，再异步投递：
//   - 幂等键 = 动作类型 + 订单号 → ID 确定性派生，重复登记只会得到同一条记录
//     （日志重放、sweep 重叠、多实例同时触发都不会重复退款）
//   - 单实例内有租约（next_at）防并发重复投递，跨实例靠 Create 的主键唯一性
//   - 失败按指数退避重试，超过上限转 dead 并写审计，留给人工对账
//
// 明确不做：任务表不存卡号、不存支付凭证，只留订单号、金额与失败原因。
type MoneyJob struct {
	ID          string `json:"id"`   // mj_<hash(kind|order_id)>
	Kind        string `json:"kind"` // settle / refund
	OrderID     string `json:"order_id"`
	SessionID   string `json:"session_id,omitempty"`
	CompID      string `json:"compensation_id,omitempty"`
	Reason      string `json:"reason,omitempty"`
	AmountFen   int    `json:"amount_fen,omitempty"` // 仅 settle 使用
	Minutes     int    `json:"minutes,omitempty"`    // 仅 settle 使用
	State       string `json:"state"`                // pending / done / dead
	Attempts    int    `json:"attempts"`
	NextAt      string `json:"next_at"` // 下次可投递时间（同时充当租约）
	LastError   string `json:"last_error,omitempty"`
	DeliveredAt string `json:"delivered_at,omitempty"`
	CreatedAt   string `json:"created_at"`
	UpdatedAt   string `json:"updated_at,omitempty"`
}

func (j MoneyJob) GetID() string { return j.ID }

// CallGate 是「同一会话同时只能有一条振铃呼叫」的跨实例单写者凭证（v3.0）。
//
// 用幂等创建（Storer.Create）当互斥锁：主键固定为 gate:<session_id>，
// 并发下只可能有一个实例创建成功，其余实例拿到既有凭证即说明已有振铃，
// 因此这条不变量不再依赖 session-svc 的进程内 mutex（多实例部署时无效）。
//
// 凭证带 expires_at 租约：持有者崩溃也不会永久占位，到期后下一次呼叫可接管；
// 释放不是删除而是「把 CallID 清空 + 到期时间设为当前」，这样释放操作幂等，
// 也不会误删别人刚接管的新凭证。
type CallGate struct {
	ID        string `json:"id"` // gate:<session_id>
	SessionID string `json:"session_id"`
	CallID    string `json:"call_id"`    // 空表示已释放
	ExpiresAt string `json:"expires_at"` // 租约到期时间
	CreatedAt string `json:"created_at"`
}

func (g CallGate) GetID() string { return g.ID }

// ---------------- 课前资料 / 知情同意 / 服务小结（v1.4 P0） ----------------

// SessionMaterial 只保存文本与链接元数据，不做文件托管，不上传任何私密音视频。
type SessionMaterial struct {
	ID               string `json:"id"`
	SessionID        string `json:"session_id"`
	FromUserID       string `json:"from_user_id"`
	Title            string `json:"title"`
	Body             string `json:"body"`
	State            string `json:"state"` // approved / blocked
	ModerationReason string `json:"moderation_reason"`
	// v2.1 穿搭垂类：Kind=wardrobe 的结构化会前资料（衣橱清单 + 搭配需求）。
	Kind      string          `json:"kind,omitempty"` // note（默认）/ wardrobe
	Items     []WardrobeEntry `json:"items,omitempty"`
	Scene     string          `json:"scene,omitempty"` // 搭配场合
	Style     string          `json:"style,omitempty"` // 期望风格
	CreatedAt string          `json:"created_at"`
}

// WardrobeEntry 是衣橱清单中的一件外穿服饰。类目受控、字段全文本过内容安全。
type WardrobeEntry struct {
	Category string `json:"category"` // top / bottom / dress / outerwear / shoes / accessory
	Color    string `json:"color"`
	Fit      string `json:"fit"`            // 版型 / 尺码
	Note     string `json:"note,omitempty"` // 品牌 / 购入渠道等备注
}

// WardrobeImage 是 v3.33 的会话级私有衣橱照片。
//
// 与 SessionMaterial 的区别：这里确实托管了文件，但仅存重编码后的字节，
// 只服务本会话双方；默认 pending，管理员审核通过后才对会话内可见，
// 不进公开主页、不跨会话聚合成画像、不写入作品集。
type WardrobeImage struct {
	ID           string `json:"id"`
	SessionID    string `json:"session_id"`
	UserID       string `json:"user_id"`
	Category     string `json:"category"` // 与 WardrobeEntry 相同的受控外穿类目
	Note         string `json:"note,omitempty"`
	ObjectKey    string `json:"object_key"` // wardrobe/<sha256>.<ext>，不含用户输入
	ContentType  string `json:"content_type"`
	Size         int64  `json:"size"`
	SHA256       string `json:"sha256"`
	State        string `json:"state"` // pending / approved / rejected / deleted
	ReviewReason string `json:"review_reason,omitempty"`
	CreatedAt    string `json:"created_at"`
	ReviewedAt   string `json:"reviewed_at,omitempty"`
}

func (m WardrobeImage) GetID() string { return m.ID }

func (m SessionMaterial) GetID() string { return m.ID }

// MoodCheck 是情感垂类的服务前后情绪自评（仅用户本人填写）。
// pre：连线开始前；post：服务结束后。分数 1~5，备注过内容安全。
// 量表是服务效果记录而非诊断工具：结果不用于任何自动化决策，
// 只随服务小结向会话双方展示，帮助判断倾诉陪伴是否有改善。
type MoodCheck struct {
	ID               string `json:"id"`
	SessionID        string `json:"session_id"`
	UserID           string `json:"user_id"`
	Phase            string `json:"phase"`  // pre / post
	Mood             int    `json:"mood"`   // 1(很低) ~ 5(很好)
	Stress           int    `json:"stress"` // 1(很轻) ~ 5(很重)
	Note             string `json:"note,omitempty"`
	State            string `json:"state"` // approved / blocked
	ModerationReason string `json:"moderation_reason,omitempty"`
	CreatedAt        string `json:"created_at"`
}

func (m MoodCheck) GetID() string { return m.ID }

// Portfolio 是服务者公开主页上的作品集案例（v2.2）。
// 只存文字：标题 + 案例描述 + 标签；不做图片/文件托管。
// 案例必须去标识化（不得包含可识别到具体个人的信息），逐条过内容安全，
// 默认 pending，管理员审核通过（approved）后才对外展示。
type Portfolio struct {
	ID               string   `json:"id"`
	ProviderID       string   `json:"provider_id"`
	Title            string   `json:"title"`
	Summary          string   `json:"summary"`
	Tags             []string `json:"tags,omitempty"`
	State            string   `json:"state"` // pending / approved / rejected
	ModerationReason string   `json:"moderation_reason,omitempty"`
	Moderator        string   `json:"moderator,omitempty"`
	CreatedAt        string   `json:"created_at"`
	UpdatedAt        string   `json:"updated_at"`
}

func (p Portfolio) GetID() string { return p.ID }

// MoodSnapshot 是预约时用户随单附带的当下状态快照（v2.2）。
// 与会话级 MoodCheck 不同：这是「预约上下文」，供服务者在确认预约时
// 了解用户来意与状态，不参与效果统计。
type MoodSnapshot struct {
	Mood   int    `json:"mood"`
	Stress int    `json:"stress"`
	Note   string `json:"note,omitempty"`
}

// Consent 是用户本人在连线开始前签署的知情同意书，写入审计链后才允许 start。
type Consent struct {
	ID          string `json:"id"`
	SessionID   string `json:"session_id"`
	UserID      string `json:"user_id"`
	Version     string `json:"version"`
	ContentHash string `json:"content_hash"`
	AgreedAt    string `json:"agreed_at"`
	CreatedAt   string `json:"created_at"`
}

func (c Consent) GetID() string { return c.ID }

// SessionSummary 由服务者在会话结束后填写，双方可见；同样过内容安全规则。
type SessionSummary struct {
	ID               string `json:"id"`
	SessionID        string `json:"session_id"`
	AuthorID         string `json:"author_id"`
	Content          string `json:"content"`
	FollowUp         string `json:"follow_up"`
	State            string `json:"state"` // approved / blocked
	ModerationReason string `json:"moderation_reason"`
	CreatedAt        string `json:"created_at"`
	UpdatedAt        string `json:"updated_at"`
}

func (x SessionSummary) GetID() string { return x.ID }

// ---------------- 通知域 ----------------

type Notification struct {
	ID        string `json:"id"`
	UserID    string `json:"user_id"`
	Title     string `json:"title"`
	Body      string `json:"body"`
	Channel   string `json:"channel"`
	Read      bool   `json:"read"`
	CreatedAt string `json:"created_at"`
}

func (n Notification) GetID() string { return n.ID }

// NotificationDelivery 是单条通知在某个渠道上的投递结果。
// 失败只记录、不阻塞业务主流程；dedupe_key 让同一事件的重复投递可被识别。
type NotificationDelivery struct {
	ID             string `json:"id"`
	NotificationID string `json:"notification_id"`
	UserID         string `json:"user_id"`
	Channel        string `json:"channel"`
	Template       string `json:"template,omitempty"`
	State          string `json:"state"`
	DedupeKey      string `json:"dedupe_key,omitempty"`
	Error          string `json:"error,omitempty"`
	CreatedAt      string `json:"created_at"`
}

func (d NotificationDelivery) GetID() string { return d.ID }

// NotificationPreference 是用户侧渠道偏好。交易类通知不可全关，
// 静默时段只压低非 critical 通知。
type NotificationPreference struct {
	UserID     string   `json:"user_id"`
	Channels   []string `json:"channels"`
	QuietHours string   `json:"quiet_hours,omitempty"`
	UpdatedAt  string   `json:"updated_at"`
}

func (p NotificationPreference) GetID() string { return p.UserID }

// ---------------- 身份安全域 ----------------

// LoginAttempt 是按「手机号」派生的登录失败计数与临时锁定记录（v3.4）。
//
// 为什么键按手机号而不是用户 ID：**账号不存在也必须计数**。若只对存在的账号计数，
// 「这个号会不会被锁」本身就是账号存在性探针，攻击者能用它批量筛出平台上的注册手机号。
//
// 表里刻意不存明文手机号与完整 IP：ID 为 `lg_<sha256(phone)[:16]>`（可用于解锁，
// 但不可逆），展示用 PhoneMask，LastIP 只保留网段（/16）。运营与审计看到的是
// 「某个号被试探了 5 次」，而不是又一份明文个人信息副本。
type LoginAttempt struct {
	ID          string `json:"id"`
	PhoneMask   string `json:"phone_mask"`
	Fails       int    `json:"fails"`
	FirstFailAt string `json:"first_fail_at"`
	LastFailAt  string `json:"last_fail_at"`
	LastIP      string `json:"last_ip"`
	LockedUntil string `json:"locked_until"`
	UpdatedAt   string `json:"updated_at"`
}

func (a LoginAttempt) GetID() string { return a.ID }

// MaskPhone 是手机号脱敏的对外形式（审计、运营视图只应看到脱敏号）。
func MaskPhone(p string) string { return maskPhone(p) }

// ---------------------------------------------------------------------------
// v3.35 人民币免密代扣的本地契约
//
// 注意：这些结构只是「持牌机构能力到来之前先把边界钉死」的适配层，不代表
// 平台已经具备代扣资格。PaymentMethod 只存机构返回的 token 与末四位，
// 任何卡号、CVV、身份证号都不落库；生产必须由 PAY_PROVIDER=http 的真实机构接管。
// ---------------------------------------------------------------------------

type PaymentMethod struct {
	ID        string `json:"id"`
	UserID    string `json:"user_id"`
	Token     string `json:"-"` // 机构 token，绝不出现在任何对外响应里
	Brand     string `json:"brand"`
	Last4     string `json:"last4"`
	State     string `json:"state"`
	CreatedAt string `json:"created_at"`
}

func (m PaymentMethod) GetID() string { return m.ID }

type Preauthorization struct {
	ID        string `json:"id"`
	UserID    string `json:"user_id"`
	OrderID   string `json:"order_id"`
	MethodID  string `json:"method_id"`
	AmountFen int    `json:"amount_fen"`
	State     string `json:"state"` // authorized | captured | voided | failed
	IdemKey   string `json:"idem_key"`
	Provider  string `json:"provider"`
	Reason    string `json:"reason,omitempty"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

func (p Preauthorization) GetID() string { return p.ID }

// CaptureJob 是「机构请款失败」的可靠重试任务（v3.38）。
//
// 与 session/money.go 的 MoneyJob 同一手法：确定性主键（预授权号天然唯一）、
// 租约认领、指数退避、4xx 永久失败转 dead、每次状态变更都写审计。区别是
// 这里在 billing-svc 内直接调机构适配器，不跨服务——失败发生在机构侧，
// 重试也必须由持有机构协议的一方发起。任务表不存 token/cvv，只有预授权号
// 与金额；成功时才推进订单，死信时反向 void 并告警，绝不让冻结额度悬空。
type CaptureJob struct {
	ID          string `json:"id"` // cj_<hash(preauth_id)>
	PreauthID   string `json:"preauth_id"`
	OrderID     string `json:"order_id"`
	UserID      string `json:"user_id"`
	AmountFen   int    `json:"amount_fen"`
	IdemKey     string `json:"idem_key"`
	State       string `json:"state"` // pending / done / dead
	Attempts    int    `json:"attempts"`
	NextAt      string `json:"next_at"` // 下次重试时间，同时充当租约
	LastError   string `json:"last_error,omitempty"`
	DeliveredAt string `json:"delivered_at,omitempty"`
	CreatedAt   string `json:"created_at"`
	UpdatedAt   string `json:"updated_at,omitempty"`
}

func (j CaptureJob) GetID() string { return j.ID }
