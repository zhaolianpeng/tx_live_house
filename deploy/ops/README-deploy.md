# 部署说明（82.156.54.232）

本目录是「连线」平台后端的运行目录：网关（18080）+ 9 个微服务（18101~18109），
外加网关托管的前端静态文件（`web/`，即 `web/dist` 的产物）。

## 1. 目录结构

```
/opt/live-platform/
├── bin/                    # 10 个静态编译的 linux/amd64 二进制（-trimpath -s -w）
├── web/                    # 前端构建产物，网关通过 WEB_DIST 托管
├── moderation/lexicon.json # 内容安全词表（可热加载）
├── scripts/smoke.py        # 全链路冒烟（v3.71：994 条断言）
├── .run/log/               # 各服务 stdout/stderr
├── .run/pid/               # 进程号（run.sh 写入，stop.sh 读取）
├── .env                    # 运行环境与密钥，权限 0600
├── run.sh                  # 前台监督进程（systemd 用，wait 住所有子进程）
├── start.sh                # 手动拉起（脱离终端，等健康检查通过）
├── stop.sh                 # 停止全部（pid 文件 + 兜底 pkill）
├── status.sh               # 进程 / 端口 / 健康一眼看全
└── live-platform.service   # systemd 单元（已安装到 /etc/systemd/system/）
```

## 2. 日常操作

```bash
sudo systemctl status live-platform     # 状态
sudo systemctl restart live-platform    # 重启（整套）
sudo systemctl stop live-platform       # 停止
sudo journalctl -u live-platform -f     # systemd 层的日志
tail -f /opt/live-platform/.run/log/user-svc.log   # 单个服务的日志
bash /opt/live-platform/status.sh       # 10 个端口健康 + /healthz 聚合
```

10 个进程是同一条业务链路的组成部分，`KillMode=control-group` + 任一进程退出即
`Restart=on-failure` 重启整套 —— 避免「网关说 UP、实际调用 502」的中间态。

### 优雅停机（v3.19 起）

`systemctl restart / stop` 现在是**先摘流量、再等在途请求结束**，不会硬断连接：

```bash
sudo systemctl restart live-platform
sudo journalctl -u live-platform --since "2 min ago" | grep -E "停机信号|优雅退出"
```

正常应看到 10 条（每个服务一对）：

```
[admin] 收到停机信号：停止接受新连接，开始 drain（最多 10s）
[admin] 已优雅退出（drain 耗时 0s）
```

机制：进程收到 SIGTERM 后先把 `/healthz` 转 **503 + `Retry-After`**（上游据此把流量摘走），
再等 `srv.Shutdown` 把在途请求跑完，上限 **10 秒**（< systemd `TimeoutStopSec=20`，
留余量，否则 systemd 会补一刀 SIGKILL）。WebSocket 长连不在 `Shutdown` 管辖范围内，
由 signaling 通过停机钩子主动关闭。

- 若看到 `drain 已到上限`：说明有请求超过 10 秒，检查是否有慢查询 / 长轮询。
- 若某服务**没有**这两行日志：它退化为硬中断（该版本之前的行为），需重新部署二进制。

## 3. 访问入口

- 服务监听：`http://127.0.0.1:18080`（网关，含前端与 `/api/v1`）
- **公网访问需要放行安全组 18080 端口**（当前只放行了 80/443/8099）。
  腾讯云控制台 → 云服务器 → 安全组 → 入站规则 → 添加 TCP:18080。
  放行后访问 `http://82.156.54.232:18080/`。
- 已在本机验证（SSH 隧道）：首页 200、`/assets/index-*.js` 200、`/healthz` 全部 UP、
  管理员登录可签发 token。

演示账号（服务启动时自动种子写入）：

| 角色 | 手机号 | 口令 |
|---|---|---|
| 管理员 | 13800000000 | **见服务器 `/.env` 的 `SEED_ADMIN_PASSWORD`**（v3.17 起不再写死代码里） |
| 用户 | 13900000001 | `Demo@12345`（2026-12-15 按用户决定用改密接口设回；此前为 `.env` 随机值） |
| 服务者 | 13900000002 | `Demo@12345`（同上） |

⚠️ README 主文档的 `Admin@12345` 只对**本地开发**成立：命中弱词根 `admin`，走注册/改密通道会被
口令强度规则拒绝，云上管理员无法设回该口令（这是刻意设计）。另注意：`.env` 的
`SEED_DEMO_PASSWORD` 仍是随机值且**不可**改成 `Demo@12345`（种子口令要求 ≥12 位，改了服务拒绝启动）；
若将来清库重新种子，演示账号会回到 `.env` 的随机口令，需重新走 `POST /api/v1/auth/change-password` 轮换。

改种子口令：改 `.env` 的 `SEED_ADMIN_PASSWORD`（≥12 位，配错直接拒绝启动）→
**先清空 `kv_store`**（种子只在空库时写入）→ `systemctl restart live-platform`。
只重启不清库不会改口令：账号已存在，seed 会直接返回。

## 4. 环境变量（.env）

| 变量 | 值 | 说明 |
|---|---|---|
| `APP_ENV` | `development` | 见下方「为什么不是 production」 |
| `JWT_SECRET` | 随机 64 hex | 部署时生成，非仓库默认值 |
| `INTERNAL_TOKEN` | 随机 64 hex | 服务间调用令牌；**跑冒烟要 `source .env`** |
| `SECRET_BOX_KEY_ID` / `SECRET_BOX_KEYS` | `k1:<base64 32B>` | 口令摘要与 MFA 密钥的信封加密密钥 |
| `DATABASE_DSN` | `liveplatform:...@tcp(127.0.0.1:3306)/liveplatform` | **v3.17 起启用 MySQL 持久化**（独立库 + 独立帐号，只授权该库；`kv_store` 由服务自动建表） |
| `SEED_ADMIN_PASSWORD` | 随机 12+ 位 | 种子管理员口令，不再写死在代码里 |
| `CORS_ALLOW_ORIGIN` | 空串 | 同源部署收紧：不下发 `Access-Control-Allow-Origin` |
| `MFA_REQUIRED_ROLES` | 已注释 | 演示环境关闭；生产必须 `admin`（见 §6） |
| `ALLOW_MOCK_PAY` | `true` | 演示直付通道（无真实支付机构） |
| `SMS_PROVIDER` | `log` | 验证码写日志（无真实短信通道） |
| `WEB_DIST` | `/opt/live-platform/web` | 网关托管前端 |
| `MODERATION_LEXICON` | `.../lexicon.json` | 外置内容安全词表 |

**已启用 MySQL 持久化**（v3.17）：`DATABASE_DSN` 指向本机 3306 的 `liveplatform` 库，
独立帐号只授权该库，`kv_store` 表由服务启动时自动创建（**不需要**手工执行 `deploy/sql/schema.sql`，
那是字段级设计的参考 DDL）。重启 / 发布不再丢数据，已实测「重启前注册的账号重启后仍能登录」。

⚠️ **`.env` 里含 `&` 的 DSN 必须加引号**：

```
DATABASE_DSN="liveplatform:PASS@tcp(127.0.0.1:3306)/liveplatform?charset=utf8mb4&parseTime=true"
```

`run.sh` 用 `source` 加载 `.env`，不加引号时 `&` 会被 bash 当成后台运算符，
`parseTime=true` 会被当成一条命令执行，结果是 `run.sh` 以退出码 2 反复重启
（systemd 里表现为 `activating (auto-restart)`，日志里看不到明显错误）。

回到「纯内存」：注释掉 `DATABASE_DSN` 并清空 `.run/log`，或改用 `SNAPSHOT_DIR`
（内存表 + 每次写同步落 JSON 快照，适合单实例演示、不适合多实例）。

## 4.5 数据落库与备份

**结论：全部业务数据都落在 `liveplatform` 库的 `kv_store` 表里，没有任何域只存在内存。**
每个域一张逻辑表（`tbl_name` 区分），共 **41 张**，由各服务启动时 `shared.NewTable` 自动建表：

| 域 | 表 |
|---|---|
| 账号与安全 | `users`、`login_sessions`、`login_nets`、`login_attempts`、`guard_alerts`、`sms_codes`、`export_tickets` |
| 服务者 | `providers`、`portfolios`、`reviews`、`favorites`、`availabilities` |
| 交易 | `orders`、`ledger`、`pay_nonces`、`money_jobs`、`idem_keys` |
| 连线 | `sessions`、`bookings`、`broadcasts`、`invitations`、`calls`、`call_gates`、`compensations`、`consents`、`materials`、`summaries`、`mood_checks`、`messages` |
| 内容安全 | `safety_cases`、`evidence`、`inspection_tasks`、`appeals`、`moderation_shadow`（v3.18 落库） |
| 风控与审计 | `risk_events`、`risk_rules`、`audit_log`、`blacklist` |
| 实时与通知 | `rooms`、`signals`、`notifications` |

**刻意不落库的三类（都不属于业务数据）：**

| 内容 | 为什么不落库 |
|---|---|
| 网关的 token 版本缓存 / 会话吊销缓存、限流令牌桶 | 缓存与瞬时状态，权威数据在 user-svc 的 `users.token_ver` 与 `login_sessions`，重启后回源重建 |
| signaling 的 WebSocket 连接表（hub） | 连接本身是进程资源，断开即失效；房间与信令记录已落库（`rooms` / `signals`） |
| 密码摘要信封密钥（`SECRET_BOX_KEYS`） | 属于配置/密钥，必须在 KMS 或环境变量里，不能与密文同库存放（控制点 60） |

**为什么审计链重启后不会断**：`risk.lastHash` 是内存缓存，但链尾会在下次写审计时
从 `audit_log` 里最大的 `seq` 回填（`risk/service.go` 的 `writeAudit`），所以重启后
链仍然连续。实测：重启前后 `audit_log` 213 条，`GET /api/v1/risk/audit-verify` 重算 `valid=true`。

**MySQL 自身的持久化设置**（已核对）：`datadir=/var/lib/mysql`（`/dev/vda2` 持久盘）、
`innodb_flush_log_at_trx_commit=1`、`sync_binlog=1`、`log_bin=1`、`mysql` 服务开机自启。

### 备份

```bash
sudo /opt/live-platform/backup.sh          # 手动跑一次
cat /etc/cron.d/live-platform-backup       # 每日 02:30 自动跑，保留 7 天
ls -lh /opt/live-platform/.backup/         # 备份产物
```

验证备份可还原（不是"文件存在"，而是"能装回去"）：

```bash
sudo bash /tmp/verify_backup.sh    # 导入临时库 → 比对行数/表数 → 清理
```

实测：原库 694 行 / 39 表 → 还原后 694 行 / 39 表，用户数与审计链条数一致。

还原到生产：

```bash
gunzip -c /opt/live-platform/.backup/liveplatform-YYYY-MM-DD-HHMM.sql.gz \
  | sudo mysql --defaults-file=/etc/mysql/debian.cnf
sudo systemctl restart live-platform
```

## 4.6 无人值守巡检与告警（v3.19 起）

```bash
sudo /opt/live-platform/healthcheck.sh          # 手动跑一次，exit 0=全好 / 1=有异常
cat /etc/cron.d/live-platform-health            # 每 5 分钟自动执行
tail -20 /opt/live-platform/.run/log/health.log   # 正常记录
tail -50 /opt/live-platform/.run/log/alert.log    # 异常记录
```

五项判据（任一不过即写 `alert.log` 并以 `exit 1` 退出）：

| 判据 | 说明 | 可调变量 |
|---|---|---|
| 十端口 healthz | 逐个打，全部 200（不看网关聚合是否 200） | `HEALTH_PORTS` |
| MySQL 可写 | 写探针行再删除 —— 「连得上」不等于「写得进」 | `DATABASE_DSN` |
| 磁盘水位 | 低于阈值 | `DISK_MAX_PCT`（默认 90） |
| 备份新鲜度 | 最近一份备份的年龄 | `BACKUP_MAX_AGE_H`（默认 26，日备份留 2 小时余量） |
| 无存储回退 | 日志里出现 `fallback to memory table` 即告警 | 扫 `$DIR/.run/log/*.log` |

阈值与 webhook 都可以直接写在 `/opt/live-platform/.env` 里 —— cron 的环境是干净的，
脚本启动时会先 `source` 该文件（不这样做，「webhook 配了但从不生效」这种静默故障会一直存在）。

**最后一项最关键**：`DATABASE_DSN` 配错时服务不会崩，它会静默退回内存表 ——
接口全正常、看板全绿、重启才丢数据。所以判据是「有没有回退标记」而不是「有没有报错」。

接 IM / 值班群：

```bash
# /opt/live-platform/.env
ALERT_WEBHOOK="https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=xxx"   # 企微/钉钉文本机器人
# 报文形态：{"msgtype":"text","text":{"content":"live-platform 告警\n<明细>"}}
```

不配 webhook 也不会静默 —— `alert.log` 与 cron 的 syslog 是两条独立通道。
注意：webhook 当前**无重试、无去重**，每 5 分钟一条重复告警会淹群，接真实 IM 前
应在接收侧加抑制窗口（同一告警 N 分钟内只发一条）。

三条自查（部署后建议各跑一次，否则「巡检」可能只是个永远返回 0 的脚本）：

```bash
sudo /opt/live-platform/healthcheck.sh ; echo "exit=$?"                      # 期望 0
sudo DISK_MAX_PCT=1 /opt/live-platform/healthcheck.sh ; echo "exit=$?"       # 期望 1（磁盘告警）
sudo HEALTH_PORTS="18080 19999" /opt/live-platform/healthcheck.sh            # 期望报 19999 异常
```

巡检**只报警、不自动处置**（不重启、不清理、不扩容）—— 自动处置需要「如何判断已恢复」
的判据，当前只有现象没有因果，贸然自动化会把一次磁盘慢放大成一次集群抖动。

### 演示账号口令（v3.19 收尾）

`SEED_ADMIN_PASSWORD` 与 `SEED_DEMO_PASSWORD` **两个都必须配**（`.env` 里已配）。
只配管理员时 `13900000001` / `13900000002` 会用仓库里公开的 `Demo@12345` ——
公网实例上等于两个公开可登录账号。

轮换存量账号（改 `.env` **不会**改已有账号，种子只在空库时执行）：

```bash
# ① 用旧口令登录 → 改密（顺带完成 argon2id 与信封重封）
# ② 新口令写进 .env 的 SEED_DEMO_PASSWORD（保证换库/清库重新种子也一致）
# ③ 双向验证：旧口令必须 401、新口令必须 200
curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:18080/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"phone":"13900000001","password":"Demo@12345"}'          # 期望 401
```

## 5. 冒烟验收

**重跑前先回种子态**（同一 24 小时窗口内冒烟不可重跑：个人数据导出有每日申领配额，
第二轮会卡在配额断言上，报错形态是 `IndexError` 而不是友好的失败提示）：

```bash
sudo mysql --defaults-file=/etc/mysql/debian.cnf -e "DROP TABLE liveplatform.kv_store;"
sudo systemctl restart live-platform
```

```bash
cd /opt/live-platform && set -a && source .env && set +a
python3 scripts/smoke.py        # 需要干净启动（否则注册类断言会 409）
```

本次部署实测：**642 通过 / 0 失败**（含 v3.16 重封覆盖 MFA、密钥治理、两步验证、异地登录、精确吊销等账户安全段，
v3.20 服务者取消、v3.21 改期提议、v3.22 履约质量看板、v3.23 金币钱包（充值入账 / 金币支付邀请 / 拒麦退币 / 余额退现）、
v3.24 券与结算单、v3.25 资金对账自检、v3.26 渠道对账（T+1 导入核销 / 批次幂等 / 脏文件拒绝 / 跨日不误报 / 按日分片）、
v3.27 对账覆盖闭环（session 死信并入 / 渠道对账时效 advisory / 覆盖面自述 / --strict）、
v3.28 差异处置台账（GET 纯读 / 同步幂等 / 处置署名+依据 / 复发自动重开 / 消失自动收口 resolved_stale）、
v3.29 统一告警出口（告警落台账 / webhook best-effort 外推 / 失败与未配置如实标注）；
MySQL 后端清库重启后同样 642/642）。

必须 `source .env`：冒烟要用 `INTERNAL_TOKEN`（读内部端点）和 `SEED_ADMIN_PASSWORD`
（登录管理员）；这两项在部署时都换成了随机值，写死的默认值对不上。

⚠️ **切 MySQL 后冒烟会留下真实数据**（约 20 个账号与一批会话/订单）。验收完想回到干净演示态：

```bash
sudo mysql --defaults-file=/etc/mysql/debian.cnf -e "DROP TABLE liveplatform.kv_store;"
sudo systemctl restart live-platform   # 自动重建表并重新种子
```

注意 `scripts/smoke.py` 会从 `.run/log/user-svc.log` 读验证码（`SMS_PROVIDER=log`），
所以必须放在 `scripts/` 下（脚本用 `../.run/log` 定位日志），且要在重启后立刻跑。

### ⚠️ 静态资源部署的权限坑（2026-11-17 白屏事故）

`web/assets` 曾因用 `sudo cp -r` 部署变成 root:root 700/600，网关（User=ubuntu）
读不了静态文件，把所有 `/assets/*` 请求回退成 index.html —— 浏览器拿到 HTML
当 JS 解析，**整站白屏但 healthz 全绿**（HTML fallback 也是 200，健康检查查不出）。

正确的静态资源部署命令（替换后必须执行）：

```bash
sudo -n find /opt/live-platform/web -name "._*" -delete   # macOS AppleDouble
sudo -n chmod 755 /opt/live-platform/web/assets
sudo -n chmod 644 /opt/live-platform/web/assets/*
sudo -n chown -R ubuntu:ubuntu /opt/live-platform/web/assets
```

验证不能只看 200：**必须核对 JS 的 size_download**（应 ≈ 400KB；如果只有
559 字节，说明拿到的是 index.html 回退，白屏即此原因）：

```bash
curl -s -o /dev/null -w "js=%{http_code} size=%{size_download}\n" \
  http://82.156.54.232:18080/assets/<bundle>.js
```

**事故次生坑（2026-11-17 复盘补充）：** 故障期间浏览器缓存了「HTML 当 JS」的坏响应
（当时响应没有缓存头，浏览器会启发式缓存），权限修好后用户端**仍然白屏**——需要一次
强制刷新（Ctrl+Shift+R / 清站点缓存）。为此网关已加缓存策略（v3.29a）：

- `index.html`（含 SPA 回退）：`Cache-Control: no-cache`——每次使用前重验证，发版即生效；
- `/assets/*`（哈希文件名）：`public, max-age=31536000, immutable`——安全长缓存。

验证缓存头：

```bash
curl -sI http://82.156.54.232:18080/ | grep -i cache-control          # 应为 no-cache
curl -sI http://82.156.54.232:18080/assets/<bundle>.js | grep -i cache-control   # 应为 immutable
```

**属主一次性规范化**：历次 `sudo cp` 累积下来 bin/ 全是 root、web/ 是上传机的
uid（501:staff）、`.run/log` 部分文件是 root（巡检写不进日志）。替换二进制或静态
资源后应把整个部署目录（`.backup` 除外，那是 root 备份 cron 的领地）归正：

```bash
sudo -n chown -R ubuntu:ubuntu /opt/live-platform/bin /opt/live-platform/web \
  /opt/live-platform/.run /opt/live-platform/moderation
sudo -n chown ubuntu:ubuntu /opt/live-platform/*.sh /opt/live-platform/live-platform.service
```

注意：手动跑 `healthcheck.sh` 必须用 `sudo`（脚本读 `/etc/mysql/debian.cnf`，
该文件 600 root:root，只有 cron 的 root 身份和 sudo 能读；否则会误报
「MySQL ping 失败」）。

### 每日资金对账

```bash
cd /opt/live-platform && set -a && source .env && set +a
python3 scripts/reconcile.py                    # 本地自洽自检：0 一致 / 1 有差异 / 2 调用失败
                                                # 同时打印覆盖面（session 任务队列快照）与流程缺口（advisory）
python3 scripts/reconcile.py self --strict      # 流程缺口也按失败处理（严格模式）
python3 scripts/reconcile.py self --sync        # 同步差异进处置台账（幂等；处置在管理端署名+依据）
python3 scripts/reconcile.py self --since 2026-11-16 --until 2026-11-16   # 按日分片
python3 scripts/reconcile.py channel import /path/stmt_20261116.csv \
    --channel wechat_pay --date 2026-11-16      # 渠道对账（T+1 核销）
python3 scripts/reconcile.py channel list       # 历史批次（有差异退 1）
python3 scripts/reconcile.py channel show rc_xxxxxxxx
```

cron 建议每天上午（机构对账单 T+1 到账后）跑一次，用退出码接告警：

```cron
30 9 * * * cd /opt/live-platform && set -a && . ./.env && set +a && \
  python3 scripts/reconcile.py channel import /var/lib/live-platform/stmt_$(date -d yesterday +\%Y\%m\%d).csv \
    --channel wechat_pay --date $(date -d yesterday +\%Y-\%m-\%d) || /path/to/your-alert.sh
```

对账单 CSV 表头必须含 `trade_no` 与 `amount_fen`（或 `amount_yuan`），认不出列名直接拒——
列名猜错会让金额全变成 0，而这种错只有事后核账才会发现。`--channel` 与 `--date` 必须显式给出，
否则结论无法追溯。差异处置：`missing_local` 补单或退款、`missing_in_channel` 查伪造或漏导、
长短款走冲正，**不要直接改账**（自动改账等于伪造凭证）。同一份文件重复导入只会命中同一批结论，
可以放心重跑。

对账分级：`issue`（账本不一致 / 任务死信）退出码 1；`advisory`（流程缺口：渠道对账单漏导
`channel_statement_gap`、任务滞留 `money_job_backlog`）只提示不失败，`--strict` 时也退 1。
建议 cron 默认不带 `--strict`（周末/节假日没有 T+1 文件是正常的），另起一条
每周一的 strict 检查兜底。每日 cron 建议**带 `--sync`**：差异自动落进处置台账
（管理端「资金对账」屏可见），处置在页面上署名 + 写依据；差异消失会自动收口为
`resolved_stale`（消失 ≠ 有人签字，审计上与人工处置可区分）。

### 告警出口（ALERT_WEBHOOK_URL）

资金域的「必须有人被叫醒」事件（对账有差异 / 渠道漏单 / 资金任务死信）
统一走 notify-svc：落告警台账（管理端「资金对账」屏可见）并 best-effort
外推 webhook。当前**未配置** `ALERT_WEBHOOK_URL`，告警只落台账
（`webhook_state=disabled`）——事件不丢，但不会主动叫人。

上线值班前必须配置（`.env` 追加后 `systemctl restart live-platform`）：

```bash
# 企业微信群机器人示例（钉钉/飞书同理，POST JSON 即可）
ALERT_WEBHOOK_URL=https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=xxxx
```

外推报文：`{sev, source, kind, title, body, ref, at}`，3 秒超时、失败重试一次；
失败与未配置都在告警台账上如实可见（`GET /api/v1/admin/alerts`），
外推失败绝不阻塞业务主流程。

## 6. 为什么是 development（以及上线前必须做什么）

`APP_ENV=production` 会触发 `shared.ValidateProductionConfig`，强制要求真实 KMS 密钥、
`turns:` TLS 中继、内容安全厂商 endpoint+secret、短信通道、`PAY_SECRET`、
`ALLOW_MOCK_PAY=false` 等外部依赖。这些在当前机器上没有真实凭据，硬凑只会让守卫变成摆设。

上线到真实域名 + 真实厂商之前，至少补齐：

1. `APP_ENV=production`，并逐项满足守卫清单（缺一项就拒绝启动，这是设计意图）。
2. `SECRET_BOX_KEYS` 改由 KMS / Vault 下发，支持轮换：轮换后执行
   `POST /api/v1/admin/password-reseal`，确认 `GET /api/v1/admin/password-sealing`
   的 `old_key_removable=true` 再删旧密钥（**只看口令侧 stale 会锁死所有 MFA 用户**）。
3. `MFA_REQUIRED_ROLES=admin`：先用种子管理员在账户页绑定 TOTP 并保存恢复码，再开启。
4. `TURN_URLS` 与 `TURN_SECRET`（coturn REST 凭证），否则对称 NAT 下连麦不通。
5. `SMS_PROVIDER=http` + 真实通道；`MODERATION_PROVIDER=http` + 厂商 endpoint（fail-closed）。
6. HTTPS 前置：nginx 反代 `127.0.0.1:18080`（见 `nginx-live-platform.conf.example`），
   别把 18080 直接暴露在公网明文上。

## 7. 已知边界

- 无 TLS：公网访问是明文 HTTP，口令与 token 会以明文过网。要上 TLS 需要一个解析到本机的域名 +
  `nginx-live-platform.conf.example`（注意：本机 `api.succ.online` 的证书已于 2026-07-20 过期）。
- 支付为演示直付（`ALLOW_MOCK_PAY=true`），不接真实资金链路。
- 演示用户 / 服务者口令：2026-12-15 起为 `Demo@12345`（用户决定，见 §3；存量账号经改密接口轮换，
  `.env` 的 `SEED_DEMO_PASSWORD` 保持随机值不动）；管理员口令已随机化。
- 验证码走日志通道（`SMS_PROVIDER=log`），生产必须换 http 通道，否则等于把验证码发给所有能看日志的人。
- 没有 TURN 中继：跨运营商/对称 NAT 场景 WebRTC 连不通（同局域网可用）。
- 已启用 MySQL 持久化（单库单实例，无主从/备份策略）；无真实 KMS；无限速网关之外的 WAF。
- 私有衣橱照片（v3.33 起）落在本机目录：未配置 `UPLOAD_DIR` 时为 `./data/uploads`（systemd 下即
  `/opt/live-platform/data/uploads`）。`backup.sh` 只导出数据库，**不含这个目录**。

## 8. 版本升级

### 标准步骤

原则：先传到暂存目录并校验，确认无误后才替换线上文件；`.env` 不动；回滚副本不放在 `bin/`
（`run.sh` 会执行 `bin/` 下的每个文件）。

```bash
# ① 本机交叉编译（项目根目录），产物为静态链接的 linux/amd64
cd backend && for d in cmd/*/; do \
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" \
    -o "../.run/release/bin/$(basename "$d")" "./$d"; done
#    前端：cd web && npm run build（产物在 web/dist）

# ② 打包 bin/、web/dist/、scripts/smoke.py，COPYFILE_DISABLE=1 避免带入 macOS 的 ._ 文件，
#    连同 sha256 清单传到 /opt/live-platform/.incoming/<版本>/，解包后 sha256sum -c 清单

# ③ 服务器上执行（中断约数秒）
sudo systemctl stop live-platform
sudo /opt/live-platform/backup.sh                       # 升级前的全库备份
mkdir -p /opt/live-platform/.rollback/<日期> && cd /opt/live-platform \
  && cp -a bin web scripts .rollback/<日期>/            # 回滚副本
rsync -a --delete .incoming/<版本>/bin/ bin/
rsync -a --delete .incoming/<版本>/web/ web/
cp .incoming/<版本>/scripts/smoke.py scripts/smoke.py
find bin web scripts -name '._*' -delete
chmod 755 bin/* web/assets && chmod 644 web/index.html web/assets/*   # 从 macOS 传来的文件常是 700
sudo systemctl start live-platform && bash status.sh
```

升级后核对：`status.sh` 十个端口与聚合状态、JS 的下载大小与缓存头（见 §5）、
`kv_store` 行数与升级前一致、日志里没有 `fallback to memory table`、一次登录。

### 回滚

回滚会把数据库恢复到升级前的备份，**升级之后写入的数据会丢失**。

```bash
sudo systemctl stop live-platform
cd /opt/live-platform
rsync -a --delete .rollback/<日期>/bin/ bin/ && rsync -a --delete .rollback/<日期>/web/ web/
gunzip -c .backup/liveplatform-<升级前备份时间>.sql.gz | sudo mysql --defaults-file=/etc/mysql/debian.cnf
sudo systemctl start live-platform
```

### 记录

| 日期 | 从 → 到 | 结果 |
|---|---|---|
| 2026-12-14 | 2026-11-17 构建的版本（本文档记载至 v3.29a）→ v3.71 | 存量数据直接升级，未清库。停服到十端口全部 200 约 2 秒；升级前后 854 行 / 46 张逻辑表一致；管理员与演示用户用原口令登录成功；审计链 267 条校验完整；管理端只读接口均 200，普通用户访问管理端 403；`healthcheck.sh` 退出码 0。回滚副本在 `.rollback/20261214-pre-v3.71/`，升级前备份为 `liveplatform-2026-12-14-1755.sql.gz`。未在服务器上重跑冒烟（需清库）；公网 18080 是否可达未从服务器外部确认 |

## 9. APP 分发（APK 托管与二维码下载入口，2026-12-14）

**公网下载页**：`http://82.156.54.232/app-download/`（落地页 + `qr.png` 二维码 + `live-platform.apk`）。

- 静态目录：`/opt/app-downloads/`（ubuntu 属主，文件 644）。
- nginx：`location /app-download/ { alias /opt/app-downloads/; }` 加在**两处**——
  `sites-enabled/geckokeeper.conf`（`server_name 82.156.54.232` 的精确匹配块，**80 端口上
  直接用 IP 访问的流量全部进它**，不加在这里二维码扫出来就是 404；这是本次踩到的坑）
  和 `sites-enabled/gaokao-api`（`default_server` 兜底）。修改前各自备份为
  `sites-available/*.bak.appdownload-20261214`。
- 二维码：内容为下载页 URL `http://82.156.54.232/app-download/`（指向落地页而不是直链 APK，
  微信内置浏览器打不开 APK 时还能引导用户跳系统浏览器）。本机 `npm i qrcode` 生成，
  `jsqr` 回读验证可解码；生成物与落地页收在仓库 `deploy/app-download/`。
- **应用内入口（2026-12-15 起，v3.73）**：连线平台**主页**（未登录的登录页，`http://82.156.54.232:18080/`）
  左侧平台描述（`hero-desc`）下方直接展示二维码（132px + 说明文字），任何打开主页的人都能扫。
  二维码图片收在 `web/public/qr.png`，构建产物落在站点根，由网关同源提供
  （`http://82.156.54.232:18080/qr.png`）；网关静态分支按请求读盘，**发前端无需重启**。
  （v3.72 曾把入口放在主播端工作台页头，2026-12-15 按用户决定移到主页。）
- MIS 入口：曾短暂加在 gaokao 管理平台顶栏（2026-12-14），**2026-12-15 按用户决定撤掉**，
  页面已从备份 `index.html.bak.appdownload-20261214` 恢复原状（备份保留在原目录）。

**换新 APK**：本机 `android/dist/live-platform.apk` 覆盖 `/opt/app-downloads/live-platform.apk`
即可，二维码与落地页不用动（注意 APK 是 gitignore 的构建产物，不入库）。
