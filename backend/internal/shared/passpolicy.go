package shared

import (
	"os"
	"strings"
)

// v3.6 注册口令强度策略：拒绝常见弱口令与可猜测模式。
//
// 设计边界（刻意为之）：
//   - 只在注册（设置口令的唯一入口）拒绝；登录不校验——存量弱口令用户如果被登录
//     拒绝会立即锁死全部旧账号。存量风险由 v3.3 的 argon2id 抗爆破与 v3.4 的
//     撞库锁定兜底，而不是把旧用户挡在门外。
//   - 拒绝原因告知本人（注册是自助操作，「这个口令太常见」是标准 UX），
//     但响应绝不回显口令原文。
//   - 种子演示账号（Demo@12345 / Admin@12345）在服务启动时内部写入，不经过
//     注册入口；Admin@12345 若走注册会被弱词规则拒绝——这正确，文档密码只是演示。
//   - PASSWORD_REJECT_WEAK=false 可整体关闭（灰度/排障用），默认开启。

// weakExact 是归一化（半角、小写、去空白）后的整串命中表。
// 选型：纯数字、连续/重复数字由模式规则兜住，这里只收「有字母但仍然烂大街」的整串，
// 以及模式规则覆盖不到的数字组合（123123123 这类无长游程的重复块）。
var weakExact = map[string]struct{}{
	// 数字组合（无长游程的模式）
	"123123123": {}, "12341234": {}, "11223344": {}, "12121212": {},
	"147258369": {}, "789456123": {}, "741852963": {}, "963852741": {},
	"5205201314": {}, "1472583690": {}, "88886666": {}, "66668888": {},
	// 全球常见
	"password": {}, "password1": {}, "password12": {}, "password123": {},
	"password1234": {}, "password12345": {}, "password123456": {},
	"passw0rd": {}, "p@ssw0rd": {}, "p@ssword": {}, "p@ssword1": {},
	"qwertyuiop": {}, "qwerty123": {}, "qwerty1234": {}, "qwerty12345": {},
	"1qaz2wsx": {}, "1qaz2wsx!": {}, "1q2w3e4r": {}, "1q2w3e4r5t": {},
	"zaq12wsx": {}, "qazwsx123": {},
	"iloveyou": {}, "iloveyou1": {}, "iloveyou123": {},
	"letmein12": {}, "letmein123": {},
	"sunshine": {}, "princess": {}, "football": {}, "superman1": {},
	"batman123": {}, "monkey123": {}, "dragon123": {},
	"google123": {}, "baidu1234": {}, "taobao1234": {},
	// 中文场景高频
	"woaini123": {}, "woaini520": {}, "woaini521": {}, "woaini1314": {},
	"woainima123": {},
	// 「字母+顺手数字」经典款
	"aa123456": {}, "aa1234567": {}, "aa12345678": {}, "aa@123456": {},
	"a1234567": {}, "a12345678": {}, "qq123456": {}, "qq1234567": {},
	"qq12345678": {}, "abc12345": {}, "abc123456": {}, "abcd1234": {},
	"abcd12345": {}, "abcdefgh": {}, "asdf1234": {}, "asdfghjk": {},
	"asdfghjkl": {}, "asdfgh123": {}, "zxcvbnm1": {}, "zxcvbnm123": {},
	"admin123": {}, "admin1234": {}, "admin12345": {}, "admin@123": {},
	"root12345": {},
}

// weakBases 是「弱词根」：口令去掉数字与符号后若包含这些词（≥4 字母的连续命中），
// 说明主体就是烂大街词。password12345、MyAdmin2026!、IloveYou@88 都落在这条规则。
var weakBases = []string{
	"password", "passwd", "admin", "root", "qwerty", "asdfgh", "zxcvbn",
	"iloveyou", "woaini", "letmein", "welcome", "monkey", "dragon",
	"master", "shadow", "sunshine", "princess", "football", "superman",
	"batman", "trustno", "google", "baidu", "taobao", "abcdef",
}

// PasswordWeakCheckEnabled 报告弱口令拒绝是否启用（默认 true；
// false / 0 / off / no 关闭，供灰度与排障）。
func PasswordWeakCheckEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("PASSWORD_REJECT_WEAK"))) {
	case "false", "0", "off", "no":
		return false
	}
	return true
}

// CheckPasswordStrength 返回拒绝原因；空串表示通过。
// phone 是注册手机号（用于「口令与手机号相关」检测），可为空（改密等场景）。
// 函数是纯函数，开关由调用方（注册入口）控制。
func CheckPasswordStrength(pass, phone string) string {
	if len(pass) < 8 {
		return "长度不足 8 位"
	}
	n := normalizePassword(pass)
	if n == "" {
		return "去除空白后为空"
	}
	if _, bad := weakExact[n]; bad {
		return "命中常见弱口令库"
	}
	if isAllASCIIDigits(n) {
		return "纯数字口令的全部组合都在字典里，请混合字母与符号"
	}
	if longestDigitRun(n) >= 6 {
		return "包含 6 位以上连续或重复数字（键盘顺手序列）"
	}
	if longestSameCharRun(n) >= 6 {
		return "包含 6 个以上连续重复字符"
	}
	letters := onlyASCIILetters(n)
	for _, base := range weakBases {
		if len(base) >= 4 && strings.Contains(letters, base) {
			return "主体是常见弱词（如 password / admin / woaini 一类）"
		}
	}
	if phone = normalizePhone(phone); phone != "" {
		if strings.Contains(n, phone) {
			return "包含注册手机号，拿到手机号就等于拿到口令"
		}
		if digits := onlyASCIIDigits(n); len(digits) >= 6 && strings.Contains(phone, digits) {
			return "数字部分是手机号的片段"
		}
	}
	return ""
}

// normalizePassword 做最小归一化：全角转半角、转小写、去空白。
// 只影响匹配，不影响用户输入的存储（存储仍走 argon2id，原样哈希）。
func normalizePassword(pass string) string {
	var b strings.Builder
	for _, r := range pass {
		switch {
		case r >= 0xFF01 && r <= 0xFF5E: // 全角 ASCII
			r -= 0xFEE0
		case r == 0x3000: // 全角空格
			r = ' '
		case r >= 'A' && r <= 'Z':
			r += 'a' - 'A'
		}
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func normalizePhone(phone string) string {
	var b strings.Builder
	for _, r := range phone {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		} else if r >= 0xFF10 && r <= 0xFF19 { // 全角数字
			b.WriteRune(r - 0xFF10 + '0')
		}
	}
	return b.String()
}

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func onlyASCIIDigits(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func onlyASCIILetters(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			b.WriteRune(r)
		}
	}
	return strings.ToLower(b.String())
}

// longestDigitRun 返回最长「键盘顺手数字串」长度：
// 升序（123456）、降序（876543）或重复（111111）任一形态。
func longestDigitRun(s string) int {
	best, cur := 0, 0
	var prev rune
	for _, r := range s {
		isDigit := r >= '0' && r <= '9'
		if !isDigit {
			cur = 0
			prev = 0
			continue
		}
		switch {
		case cur == 0:
			cur = 1
		case r == prev, r == prev+1, r == prev-1:
			cur++
		default:
			cur = 1
		}
		prev = r
		if cur > best {
			best = cur
		}
	}
	return best
}

func longestSameCharRun(s string) int {
	best, cur := 0, 0
	var prev rune
	for _, r := range s {
		if r == prev {
			cur++
		} else {
			cur = 1
			prev = r
		}
		if cur > best {
			best = cur
		}
	}
	return best
}
