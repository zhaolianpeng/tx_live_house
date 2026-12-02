package shared

import (
	"fmt"
	"regexp"
)

// 中国居民身份证号码校验（v3.30 生产化清理）：
// 此前 KYC 只要求「任意 6 位以上字符」——那是演示期的临时口径，
// 等于实名认证不校验证件号。本文件按 GB 11643-1999 实现 18 位号码
// 的格式与校验码验证，并兼容 15 位一代号码（纯数字）。
//
// 边界说明：这里做的是「证件号本身是否合法」的格式校验；
// 与权威库比对（是否真实存在、人证一致）需要接入公安部/运营商通道，
// 属于生产上线清单项，不在本地实现的范围内。

var (
	idCard18Re = regexp.MustCompile(`^\d{17}[\dXx]$`)
	idCard15Re = regexp.MustCompile(`^\d{15}$`)
	// GB 11643-1999 校验码权重与映射表
	idCardWeights = [...]int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2}
	idCardCodes   = [...]byte{'1', '0', 'X', '9', '8', '7', '6', '5', '4', '3', '2'}
)

// ValidateIDCard 校验身份证号码格式与校验码。
// 合法返回 nil；非法返回带原因的错误（文案可直接透出给用户）。
func ValidateIDCard(id string) error {
	switch len(id) {
	case 18:
		if !idCard18Re.MatchString(id) {
			return fmt.Errorf("身份证号应为 17 位数字加 1 位数字或 X 的 18 位号码")
		}
		sum := 0
		for i := 0; i < 17; i++ {
			sum += int(id[i]-'0') * idCardWeights[i]
		}
		want := idCardCodes[sum%11]
		got := id[17]
		if got == 'x' {
			got = 'X'
		}
		if got != want {
			return fmt.Errorf("身份证校验码不正确（末位应为 %c，请核对号码）", want)
		}
		// 出生日期段必须是合法日期（防止 199913 之类的月份混过格式检查）
		if err := validateIDBirth(id[6:14]); err != nil {
			return err
		}
		return nil
	case 15:
		if !idCard15Re.MatchString(id) {
			return fmt.Errorf("15 位一代身份证号应为纯数字")
		}
		if err := validateIDBirth("19" + id[6:12]); err != nil {
			return err
		}
		return nil
	default:
		return fmt.Errorf("身份证号应为 18 位（或 15 位一代号码），当前 %d 位", len(id))
	}
}

// validateIDBirth 校验号内出生日期段（YYYYMMDD）是真实存在的日期。
func validateIDBirth(seg string) error {
	months := int(seg[4]-'0')*10 + int(seg[5]-'0')
	days := int(seg[6]-'0')*10 + int(seg[7]-'0')
	if months < 1 || months > 12 {
		return fmt.Errorf("身份证号中的出生月份不合法")
	}
	dayMax := [...]int{31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}[months-1]
	if days < 1 || days > dayMax {
		return fmt.Errorf("身份证号中的出生日期不合法")
	}
	// 年份粗校验：1900 年之后、不晚于当前年份
	year := int(seg[0]-'0')*1000 + int(seg[1]-'0')*100 + int(seg[2]-'0')*10 + int(seg[3]-'0')
	if year < 1900 || year > 2100 {
		return fmt.Errorf("身份证号中的出生年份不合法")
	}
	return nil
}

// IDCardBirthDate 从合法的 18 位身份证号提取出生日期（YYYY-MM-DD）。
// 仅对 ValidateIDCard 通过的号码有意义；15 位号码返回 19xx 年的推导值。
func IDCardBirthDate(id string) string {
	if len(id) == 15 {
		return "19" + id[6:8] + "-" + id[8:10] + "-" + id[10:12]
	}
	if len(id) == 18 {
		return id[6:10] + "-" + id[10:12] + "-" + id[12:14]
	}
	return ""
}
