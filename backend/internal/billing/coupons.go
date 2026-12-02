package billing

import (
	"context"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// 权益券（v3.24）
//
// 这是「抽奖」与「邀请返现 / 多级佣金」两条红线的**合规替代**。
// 替代方案能成立的前提是三条约束，且必须落在机制上：
//
//  1. **面额固定、发放确定性**：新注册即得、好友完成首次服务即得、人工补偿即得。
//     没有随机、没有概率、没有「开箱」「抽奖」「翻倍」，所以不是概率玩法。
//  2. **没有现金等价物**：券只能抵扣服务费，不可提现 / 转让 / 赠送 / 兑换现金，
//     也不进入金币余额（否则「券 → 金币 → 退现」会绕开单用途预付的限制）。
//  3. **单层、有上限**：只有一层邀请关系（A 邀 B，B 再邀 C 与 A 无关），
//     每人每月最多因邀请得 2 张券，因此不构成多级返佣与拉新套利。
//
// 另外两条产品口径：
//   · 一单一券，抵扣上限 = 订单金额的 90%。保留至少 10% 的实付是为了让订单
//     始终有可退的金额凭证——零元单在结算、分账、退款三条链路上都没有意义，
//     也会让「券 = 免费服务」变成可无限刷的漏洞。
//   · 服务未发生（拒麦 / 撤回 / 超时 / 强制关播）时券**退回可用**，
//     但服务已发生（正常结束）不退还——券已经换到了服务，不能既享受服务又留券。
// ---------------------------------------------------------------------------

const (
	couponWelcomeFen         = 500  // 新客券：5 元
	couponReferralFen        = 1000 // 邀请券：10 元（邀请人与被邀请人各一张）
	couponReferralMinFen     = 3000 // 邀请券门槛：订单满 30 元可用
	couponCareFen            = 500  // 关怀券：5 元（人工补偿发放）
	couponTTLHours           = 24 * 90
	couponMaxDiscountPercent = 90 // 单笔最多抵扣 90%
	couponReferralMonthlyCap = 2  // 每自然月最多因邀请得 2 张
	couponListLimit          = 50
)

var couponKindName = map[string]string{
	"welcome":  "新客体验券",
	"referral": "邀请答谢券",
	"care":     "服务关怀券",
}

// couponUsable 判断券此刻能否用于一笔 amountFen 的订单：
// 归属、状态、有效期、门槛四项全过才返回可抵扣金额。
func (s *Service) couponUsable(c shared.Coupon, uid string, amountFen int) (int, string) {
	if c.UserID != uid {
		return 0, "券不属于当前账号"
	}
	if c.Status != "active" {
		return 0, "券已" + map[string]string{"used": "使用", "expired": "过期", "revoked": "收回"}[c.Status]
	}
	if c.ExpiresAt != "" {
		if exp, err := time.Parse(time.RFC3339, c.ExpiresAt); err == nil && time.Now().After(exp) {
			return 0, "券已过期"
		}
	}
	if amountFen < c.MinFen {
		return 0, "订单金额未达到券的使用门槛（需满 " + strconv.Itoa(c.MinFen/100) + " 元）"
	}
	discount := c.AmountFen
	if capFen := amountFen * couponMaxDiscountPercent / 100; discount > capFen {
		// 抵扣上限 90%：订单必须留至少 10% 实付，否则会出现零元单。
		discount = capFen
	}
	if discount <= 0 {
		return 0, "订单金额过小，无法用券"
	}
	return discount, ""
}

// grantCoupon 以确定性主键发券：同一次发放（同一来源）重试只会得到同一张券。
func (s *Service) grantCoupon(uid, kind, ref string, fen, minFen int) (shared.Coupon, bool) {
	id := "cp_" + kind + "_" + shared.ShortHash(kind+"|"+ref)
	now := time.Now()
	c := shared.Coupon{
		ID: id, UserID: uid, Kind: kind, Title: couponKindName[kind],
		AmountFen: fen, MinFen: minFen, Status: "active", SourceRef: ref,
		ExpiresAt: now.Add(couponTTLHours * time.Hour).Format(time.RFC3339),
		CreatedAt: now.Format(time.RFC3339),
	}
	return s.coupons.Create(c)
}

// expireIfStale 把过期未用的券就地置为 expired。
// 惰性过期而不是定时任务：读路径顺手收敛，避免后台任务与展示口径不一致。
func (s *Service) expireIfStale(c shared.Coupon) shared.Coupon {
	if c.Status != "active" || c.ExpiresAt == "" {
		return c
	}
	exp, err := time.Parse(time.RFC3339, c.ExpiresAt)
	if err != nil || time.Now().Before(exp) {
		return c
	}
	got, ok, _ := s.coupons.Mutate(c.ID, func(v *shared.Coupon) error {
		if v.Status != "active" {
			return shared.ErrBadRequest
		}
		v.Status = "expired"
		return nil
	})
	if !ok {
		return c
	}
	return got
}

// myCoupons 是券包首屏：可用 / 已用 / 已过期分组 + 邀请入口 + 规则原文。
func (s *Service) myCoupons(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	all := s.coupons.Find(func(c shared.Coupon) bool { return c.UserID == uid })
	items := make([]shared.Coupon, 0, len(all))
	for _, c := range all {
		items = append(items, s.expireIfStale(c))
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Status != items[j].Status {
			return items[i].Status == "active"
		}
		return items[i].CreatedAt > items[j].CreatedAt
	})
	if len(items) > couponListLimit {
		items = items[:couponListLimit]
	}
	active, used, expired, activeFen, usedFen := 0, 0, 0, 0, 0
	for _, c := range items {
		switch c.Status {
		case "active":
			active++
			activeFen += c.AmountFen
		case "used":
			used++
			usedFen += c.AmountFen
		default:
			expired++
		}
	}
	shared.OK(w, r, map[string]any{
		"items": items,
		"summary": map[string]any{
			"active": active, "used": used, "expired": expired,
			"active_amount_fen": activeFen, "used_amount_fen": usedFen,
		},
		"referral": s.referralSnapshot(uid),
		"rules": []string{
			"券面额固定、发放确定性：新客券注册即得，邀请券在好友完成首次服务后发放，关怀券由客服按工单发放。",
			"没有随机、概率、开箱、抽奖、翻倍等任何玩法。",
			"券只能抵扣服务费用：不可提现、不可转让、不可赠送、不可兑换现金，也不进入金币余额。",
			"邀请关系只有一层：好友再邀请的人与邀请人无关；每人每月最多因邀请获得 2 张券。",
			"一单限用一张，最多抵扣订单金额的 90%（保留实付以便退款与对账）。",
			"服务未发生（拒麦 / 撤回 / 超时 / 关播）时券退回可用；服务已发生不退还。",
			"券有效期 90 天，过期只是券失效，已付金币余额与订单权益不受影响。",
		},
	})
}

// claimWelcome 领取新客券：确定性发放，重复调用幂等（同一账号只有一张）。
func (s *Service) claimWelcome(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	c, created := s.grantCoupon(uid, "welcome", "welcome|"+uid, couponWelcomeFen, 0)
	shared.Created(w, r, map[string]any{"coupon": c, "created": created})
}

// referralSnapshot 汇总我的邀请进度（单层，不含下级的下级）。
func (s *Service) referralSnapshot(uid string) map[string]any {
	mine := s.referrals.Find(func(x shared.Referral) bool { return x.ReferrerID == uid })
	rewarded := 0
	for _, x := range mine {
		if x.State == "rewarded" {
			rewarded++
		}
	}
	return map[string]any{
		"code":              uid,
		"code_hint":         "把邀请码或邀请链接发给好友，好友在服务完成前绑定即可",
		"invited":           len(mine),
		"rewarded":          rewarded,
		"pending":           len(mine) - rewarded,
		"monthly_issued":    s.referralIssuedThisMonth(uid),
		"monthly_cap":       couponReferralMonthlyCap,
		"reward_fen":        couponReferralFen,
		"reward_min_fen":    couponReferralMinFen,
		"relation_depth":    1,
		"reward_form":       "等额服务抵扣券（非现金、不可提现、不可转让）",
		"reward_condition":  "被邀请人完成首次付费服务后，双方各得 1 张邀请答谢券",
		"my_bound_referrer": s.myReferrer(uid),
	}
}

func (s *Service) myReferrer(uid string) string {
	if ref, ok := s.referrals.Get(uid); ok && ref.State != "" {
		// 只回「已绑定」这个事实，不回邀请人账号——被邀请人不需要知道是谁邀请的。
		return "bound"
	}
	return ""
}

func (s *Service) referralIssuedThisMonth(uid string) int {
	prefix := time.Now().Format("2006-01")
	n := 0
	for _, c := range s.coupons.Find(func(c shared.Coupon) bool {
		return c.UserID == uid && c.Kind == "referral"
	}) {
		if strings.HasPrefix(c.CreatedAt, prefix) {
			n++
		}
	}
	return n
}

// bindReferral 绑定邀请人：只能绑一次、不能绑自己、已产生付费服务的账号不可补绑
// （否则「先消费再补绑」会被用来套券）。
func (s *Service) bindReferral(w http.ResponseWriter, r *http.Request) {
	uid, _, _ := shared.Identity(r)
	if uid == "" {
		shared.Fail(w, r, http.StatusUnauthorized, "请先登录")
		return
	}
	var in struct {
		Code string `json:"code"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	code := strings.TrimSpace(in.Code)
	if code == "" {
		shared.Fail(w, r, http.StatusBadRequest, "请填写邀请码")
		return
	}
	if code == uid {
		shared.Fail(w, r, http.StatusBadRequest, "不能绑定自己为邀请人")
		return
	}
	if _, ok := s.referrals.Get(uid); ok {
		shared.Fail(w, r, http.StatusConflict, "已绑定邀请关系，不能重复绑定")
		return
	}
	if s.hasPaidService(uid) {
		shared.Fail(w, r, http.StatusConflict, "已产生付费服务记录，不能再绑定邀请关系")
		return
	}
	// 绑定关系的确定性主键就是被邀请人：并发重复绑定只会有一条成功。
	ref, created := s.referrals.Create(shared.Referral{
		ID: uid, InviteeID: uid, ReferrerID: code, Code: code,
		State: "bound", CreatedAt: shared.Now(),
	})
	if !created {
		shared.Fail(w, r, http.StatusConflict, "已绑定邀请关系，不能重复绑定")
		return
	}
	shared.Created(w, r, map[string]any{
		"referral": map[string]any{
			"state": ref.State,
			"note":  "好友完成首次付费服务后，你和好友各得一张邀请答谢券（非现金）",
		},
	})
}

func (s *Service) hasPaidService(uid string) bool {
	for _, o := range s.orders.List() {
		if o.UserID == uid && o.Kind != "coin_recharge" && o.Kind != "coin_refund" &&
			(o.State == "paid" || o.State == "settled") {
			return true
		}
	}
	return false
}

// grantReferralOnFirstService 在「被邀请人首笔服务结算」时给双方发券。
// 幂等由 referrals 的 State 承担：同一邀请关系只会 rewarded 一次。
func (s *Service) grantReferralOnFirstService(ctx context.Context, o shared.Order) {
	if o.Kind == "coin_recharge" || o.Kind == "coin_refund" || o.UserID == "" {
		return
	}
	ref, ok := s.referrals.Get(o.UserID)
	if !ok || ref.State != "bound" {
		return
	}
	// 首笔服务判定：除本单外没有更早结算完成的消费单。
	for _, other := range s.orders.List() {
		if other.ID == o.ID || other.UserID != o.UserID {
			continue
		}
		if other.Kind == "coin_recharge" || other.Kind == "coin_refund" {
			continue
		}
		if other.State == "settled" {
			return
		}
	}
	done, ok, _ := s.referrals.Mutate(o.UserID, func(v *shared.Referral) error {
		if v.State != "bound" {
			return shared.ErrBadRequest
		}
		v.State, v.RewardedAt = "rewarded", shared.Now()
		return nil
	})
	if !ok {
		return
	}
	inviteeCoupon, _ := s.grantCoupon(done.InviteeID, "referral", "referral|invitee|"+done.ID, couponReferralFen, couponReferralMinFen)
	// 邀请人侧受每月上限约束：达到上限不再发券，但关系仍然记为已奖励（不做现金替代）。
	var referrerCoupon shared.Coupon
	capped := s.referralIssuedThisMonth(done.ReferrerID) >= couponReferralMonthlyCap
	if !capped {
		referrerCoupon, _ = s.grantCoupon(done.ReferrerID, "referral", "referral|referrer|"+done.ID, couponReferralFen, couponReferralMinFen)
	}
	payload := "invitee=" + done.InviteeID + " referrer=" + done.ReferrerID +
		" invitee_coupon=" + inviteeCoupon.ID + " referrer_coupon=" + referrerCoupon.ID
	if capped {
		payload += " referrer_capped=1"
	}
	_ = shared.Post(ctx, "risk", "/internal/audit", map[string]any{
		"actor": "billing-svc", "action": "coupon.referral.grant", "target": done.ID,
		"payload": payload,
	}, nil)
}

// redeemForOrder 在**下单时**原子地用券：校验 + 置为 used + 回写订单号，
// 与订单创建同处 billing 进程内，不存在「券被别的单抢走」的跨服务竞态。
func (s *Service) redeemForOrder(uid, couponID string, amountFen int) (int, string) {
	couponID = strings.TrimSpace(couponID)
	if couponID == "" {
		return 0, ""
	}
	c, ok := s.coupons.Get(couponID)
	if !ok {
		return 0, "券不存在"
	}
	discount, why := s.couponUsable(c, uid, amountFen)
	if discount == 0 {
		return 0, why
	}
	used, ok, mutErr := s.coupons.Mutate(couponID, func(v *shared.Coupon) error {
		if v.Status != "active" {
			return shared.ErrBadRequest
		}
		v.Status, v.UsedAt, v.UsedOrderID = "used", shared.Now(), "pending"
		return nil
	})
	if !ok || mutErr != nil {
		return 0, "券已被使用"
	}
	_ = used
	return discount, ""
}

// attachCouponOrder 把券的核销订单号补齐（下单成功后调用）。
func (s *Service) attachCouponOrder(couponID, orderID string) {
	if couponID == "" {
		return
	}
	_, _, _ = s.coupons.Mutate(couponID, func(v *shared.Coupon) error {
		if v.Status != "used" || v.UsedOrderID != "pending" {
			return shared.ErrBadRequest
		}
		v.UsedOrderID = orderID
		return nil
	})
}

// restoreCouponForOrder 服务未发生时把券退回可用（有效期不延长：
// 券的使用期限由发放时确定，退回不能变成「永久有效」）。
func (s *Service) restoreCouponForOrder(o shared.Order) {
	if o.CouponID == "" {
		return
	}
	_, _, _ = s.coupons.Mutate(o.CouponID, func(v *shared.Coupon) error {
		if v.Status != "used" || (v.UsedOrderID != o.ID && v.UsedOrderID != "pending") {
			return shared.ErrBadRequest
		}
		v.Status, v.UsedOrderID, v.UsedAt = "active", "", ""
		return nil
	})
}

// releaseCoupon 下单失败时释放券（仅释放自己刚锁定的那张）。
func (s *Service) releaseCoupon(couponID string) {
	if couponID == "" {
		return
	}
	_, _, _ = s.coupons.Mutate(couponID, func(v *shared.Coupon) error {
		if v.Status != "used" || v.UsedOrderID != "pending" {
			return shared.ErrBadRequest
		}
		v.Status, v.UsedOrderID, v.UsedAt = "active", "", ""
		return nil
	})
}

// couponQuote 是内部试算：只回答「这张券能抵多少、还要付多少」，不占用券。
// 调用方（session-svc）用它决定扣多少金币；真正的占用发生在建单时，
// 两次校验之间券被别人用掉 → 建单失败 → 调用方回滚，不会出现双花。
func (s *Service) couponQuote(w http.ResponseWriter, r *http.Request) {
	var in struct {
		UserID    string `json:"user_id"`
		CouponID  string `json:"coupon_id"`
		AmountFen int    `json:"amount_fen"`
	}
	if err := shared.Decode(r, &in); err != nil {
		shared.Fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	c, ok := s.coupons.Get(in.CouponID)
	if !ok {
		shared.Fail(w, r, http.StatusNotFound, "券不存在")
		return
	}
	discount, why := s.couponUsable(s.expireIfStale(c), in.UserID, in.AmountFen)
	if discount == 0 {
		shared.Fail(w, r, http.StatusBadRequest, "券不可用："+why)
		return
	}
	shared.OK(w, r, map[string]any{
		"coupon_id": c.ID, "discount_fen": discount,
		"payable_fen": in.AmountFen - discount, "payable_coins": shared.CoinsFromFen(in.AmountFen - discount),
		"title": c.Title,
	})
}

// couponOverviewInternal 是管理端券口径：发放 / 核销 / 未核销面额 / 分来源统计。
// 券是**平台营销成本**，必须能算出「发出去多少、真正抵掉多少」，否则等于失控补贴。
func (s *Service) couponOverviewInternal(w http.ResponseWriter, r *http.Request) {
	all := s.coupons.List()
	active, used, expired, revoked := 0, 0, 0, 0
	activeFen, usedFen, expiredFen := 0, 0, 0
	byKind := map[string]map[string]int{}
	for _, raw := range all {
		c := s.expireIfStale(raw)
		bucket := byKind[c.Kind]
		if bucket == nil {
			bucket = map[string]int{"issued": 0, "used": 0, "amount_fen": 0}
			byKind[c.Kind] = bucket
		}
		bucket["issued"]++
		bucket["amount_fen"] += c.AmountFen
		switch c.Status {
		case "active":
			active++
			activeFen += c.AmountFen
		case "used":
			used++
			usedFen += c.AmountFen
			bucket["used"]++
		case "revoked":
			revoked++
		default:
			expired++
			expiredFen += c.AmountFen
		}
	}
	referrals := s.referrals.List()
	rewarded := 0
	for _, x := range referrals {
		if x.State == "rewarded" {
			rewarded++
		}
	}
	rate := 0
	if used+active+expired+revoked > 0 {
		rate = used * 100 / (used + active + expired + revoked)
	}
	shared.OK(w, r, map[string]any{
		"issued": used + active + expired + revoked, "active": active, "used": used,
		"expired": expired, "revoked": revoked,
		"active_amount_fen": activeFen, "used_amount_fen": usedFen, "expired_amount_fen": expiredFen,
		"redeem_rate_percent": rate,
		"by_kind":             byKind,
		"referral":            map[string]any{"bindings": len(referrals), "rewarded": rewarded},
		"caps": map[string]any{
			"max_discount_percent": couponMaxDiscountPercent,
			"referral_monthly_cap": couponReferralMonthlyCap,
			"referral_fen":         couponReferralFen,
			"ttl_days":             couponTTLHours / 24,
		},
		"fund_model": "券只能抵扣服务费：不可提现 / 转让 / 赠送 / 兑换现金，也不进金币余额；无随机与概率玩法",
	})
}
