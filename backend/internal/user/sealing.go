package user

import (
	"log"

	"liveplatform/internal/shared"
)

// v3.11 密码摘要的信封加密：把「摘要落库」与「密钥保管」分开。
//
// v3.3 的 argon2id 只让离线爆破变慢——但拖库那一刻攻击者已经拿到了全部摘要，
// 慢哈希把「几天」拉长成「几个月」，并没有让摘要变成「拿不到的东西」。
// 现在落库前再用 AES-256-GCM 包一层，AAD 绑定用户 id（换行即解不开），
// 密钥来自 SECRET_BOX_KEYS（生产应为 KMS 下发）。拖走备份 / 只读副本 / SQL 注入
// 拿到的都是密文；要爆破得先拿到密钥，而拿密钥是另一条链路、另一份权限、另一套审计。
//
// 三个调用约定：
//   - 写：一律走 sealHash，失败**必须**当错误返回（静默退回明文等于悄悄降级）。
//   - 读：一律走 openHash，解不开时按「校验失败」处理但**仍跑等时占位**，
//     否则「这一行解不开」会比「密码错」快一个数量级，又是一个探测信号。
//   - 兼容：没有 `secrets:v1:` 前缀的存量记录按明文用，登录成功时惰性重封。

// sealHash 加密摘要；未启用信封加密时原样返回（开发环境）。
func sealHash(uid, hash string) (string, error) {
	return shared.SealPasswordHash(uid, hash)
}

// openHash 解密摘要；非密文原样返回（v3.10 及之前的存量记录）。
func openHash(uid, stored string) (string, error) {
	return shared.OpenPasswordHash(uid, stored)
}

// verifyStored 是「解封 + 校验」的合并入口。
//
// 返回 (ok, unsealErr)：unsealErr 非空表示这行数据解不开（密钥缺失 / 被搬到别人行上），
// 调用方应记录告警并按校验失败处理，但不要把它当成普通密码错误静默吞掉——
// 它往往意味着密钥轮换出错或数据被篡改。
func verifyStored(uid, salt, stored, password string) (bool, error) {
	plain, err := openHash(uid, stored)
	if err != nil {
		// 仍然消耗一次等时占位，保持与正常校验同量级的响应时间。
		shared.VerifyPassword(password, "", "")
		return false, err
	}
	return shared.VerifyPassword(password, salt, plain), nil
}

// logUnsealFailure 统一记录「摘要解不开」，不打印任何密文片段。
func logUnsealFailure(uid string, err error) {
	log.Printf("[user] password digest unseal failed for %s: %v", uid, err)
}
