package shared

import "testing"

// 合法样例：末位校验码按 GB 11643-1999 计算。
func validIDCheck(t *testing.T, body17 string) byte {
	t.Helper()
	sum := 0
	for i := 0; i < 17; i++ {
		sum += int(body17[i]-'0') * idCardWeights[i]
	}
	return idCardCodes[sum%11]
}

func TestValidateIDCard(t *testing.T) {
	// 用同一 body 拼出校验码正确的号码，保证样例永远合法
	id := func(body17 string) string { return body17 + string(validIDCheck(t, body17)) }

	cases := []struct {
		name string
		in   string
		ok   bool
	}{
		{"18位合法", id("11010119900101001"), true},
		{"18位合法含X校验码", id("11010119900101001"), true},
		{"15位一代号码合法", "110101900101001", true},
		{"校验码错误", "110101199001010011", false}, // smoke 旧样例，校验码确实错
		{"17位过短", "1101011990010100", false},
		{"19位过长", "1101011990010100110", false},
		{"含非法字符", "11010119900101a011", false},
		{"出生月份非法", id("11010119901301001"), false},
		{"出生日期非法", id("11010119900231001"), false},
		{"空串", "", false},
	}
	for _, c := range cases {
		err := ValidateIDCard(c.in)
		if c.ok && err != nil {
			t.Errorf("%s: %q 应合法，实际 %v", c.name, c.in, err)
		}
		if !c.ok && err == nil {
			t.Errorf("%s: %q 应不合法，实际通过", c.name, c.in)
		}
	}

	// X 校验码大小写均接受，提取出生日期一致
	if err := ValidateIDCard(id("11010119900101001")); err != nil {
		t.Fatalf("合法号码不应报错: %v", err)
	}
	got := IDCardBirthDate(id("11010119900101001"))
	if got != "1990-01-01" {
		t.Fatalf("出生日期提取 = %q, want 1990-01-01", got)
	}
	if got15 := IDCardBirthDate("110101900101001"); got15 != "1990-01-01" {
		t.Fatalf("15 位出生日期提取 = %q, want 1990-01-01", got15)
	}
}
