package shared

// 消费保护上限的唯一来源（v3.71）。
//
// 此前「单笔 500 元」在四个地方各写一遍——下单、付费邀请、风控的默认阈值与
// 规则种子、金币充值上限——其中三处是裸的 50000。任何一处调整而其余不动，
// 就会出现「下单放行、风控拒绝」这类互相矛盾的闸门。单位统一为分。
const (
	// MaxSingleSpendFen 单笔消费上限：下单、付费邀请与建单前的风控判定共用。
	MaxSingleSpendFen = 50000
	// MaxCoinRechargeFen 单笔充值上限，与单笔消费上限同一量级：超出这个量级
	// 应当走对公或人工，而不是让一次误点就能预存大额。
	MaxCoinRechargeFen = 50000
	// DefaultFrequencyLimit 同一场景在频次窗口内的默认发起次数上限；
	// 规则表里对应规则缺失或被停用时回退到这个值。
	DefaultFrequencyLimit = 8
)
