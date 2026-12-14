package user

import (
	"log"
	"time"

	"liveplatform/internal/shared"
)

// ---------------------------------------------------------------------------
// v3.69 匿名可达存储表的过期清理。
//
// v3.68 收口了进程内登记表，但落盘的存储表里还有两张同样「只增不减」、
// 而且匿名可达：
//
//   - **登录失败记录**（login_attempts，v3.4）：对任意手机号登录失败即建一行，
//     此前只有「登录成功」与「管理员解锁」会删除。对不存在的号持续发登录
//     请求，每换一个号就多一行，永不回收。
//   - **验证码记录**（sms_codes，v3.8）：对任意手机号申领验证码即建一行
//     （重置口令 / 注销撤销 / 应急解冻 / 锁定解锁 / MFA 恢复五个场景），
//     此前从不删除。
//
// 两张表都会写进快照，行数增长直接放大每次落盘的成本。清理判据不引入新的
// 保存期配置，直接沿用各表既有的规则——**一条记录不再影响任何判断时即失效**：
//
//   - 登录失败记录：未处于锁定期，且距最后一次失败已超过计数窗口。此后的
//     下一次失败本来就会从零计数（见 loginFail），这条记录已无意义；仍处于
//     锁定期的记录一律保留（「锁定期内口令正确也拒绝」依赖它）。
//   - 验证码记录：验证码已过期，且 24 小时日限额窗口已过。此前任何一条
//     规则（重发冷却、有效期、校验次数、日限额）都还可能用到它。
//
// 清扫方式与 v3.68 相同：惰性、按间隔节流，挂在各自的写入路径上，不引入
// 后台任务。
// ---------------------------------------------------------------------------

// staleSweepInterval 是两张表各自的清扫最小间隔（测试可缩短）。
var staleSweepInterval = time.Minute

// loginAttemptStale 判定一条登录失败记录是否已不影响任何判断。
func loginAttemptStale(a shared.LoginAttempt, now time.Time) bool {
	if until, ok := parseStamp(a.LockedUntil); ok && until.After(now) {
		return false // 锁定期内：保留
	}
	last, ok := parseStamp(a.LastFailAt)
	if !ok {
		// 没有失败时间的空壳行：按更新时间算；连更新时间都没有的直接视为过期。
		upd, okU := parseStamp(a.UpdatedAt)
		return !okU || now.Sub(upd) > loginGuardPolicy().window
	}
	return now.Sub(last) > loginGuardPolicy().window
}

// smsCodeStale 判定一条验证码记录是否已不影响任何判断。
func smsCodeStale(c smsCode, now time.Time) bool {
	if !c.ExpiresAt.IsZero() && now.Before(c.ExpiresAt) {
		return false // 验证码仍有效：保留
	}
	start := c.DayStart
	if start.IsZero() {
		start = c.SentAt
	}
	if start.IsZero() {
		return true // 没发过码的空壳行
	}
	return now.Sub(start) >= 24*time.Hour
}

// sweepStaleAttempts 清理已不影响任何判断的登录失败记录，返回清理条数。
func (s *Service) sweepStaleAttempts(now time.Time) int {
	s.sweepMu.Lock()
	if now.Sub(s.attemptsSweptAt) < staleSweepInterval {
		s.sweepMu.Unlock()
		return 0
	}
	s.attemptsSweptAt = now
	s.sweepMu.Unlock()

	removed := 0
	for _, a := range s.guard.attempts.List() {
		if !loginAttemptStale(a, now) {
			continue
		}
		// 判定与删除都在 guardWriteMu 内：与 loginFail 的读改写互斥，
		// 不会出现「刚记上一次新失败就被当作过期删掉」而丢计数。
		s.guardWriteMu.Lock()
		if cur, ok := s.guard.attempts.Get(a.ID); ok && loginAttemptStale(cur, now) {
			if s.guard.attempts.Delete(a.ID) {
				removed++
			}
		}
		s.guardWriteMu.Unlock()
	}
	if removed > 0 {
		log.Printf("[user] pruned %d stale login-attempt record(s)", removed)
	}
	return removed
}

// sweepStaleCodes 清理已不影响任何判断的验证码记录，返回清理条数。
func (s *Service) sweepStaleCodes(now time.Time) int {
	s.sweepMu.Lock()
	if now.Sub(s.codesSweptAt) < staleSweepInterval {
		s.sweepMu.Unlock()
		return 0
	}
	s.codesSweptAt = now
	s.sweepMu.Unlock()

	removed := 0
	for _, c := range s.codes.List() {
		if !smsCodeStale(c, now) {
			continue
		}
		if s.codes.Delete(c.ID) {
			removed++
		}
	}
	if removed > 0 {
		log.Printf("[user] pruned %d stale sms-code record(s)", removed)
	}
	return removed
}
