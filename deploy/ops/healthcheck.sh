#!/usr/bin/env bash
# live-platform 无值守巡检：每 5 分钟由 cron 跑一次（见 /etc/cron.d/live-platform-health）。
#
# 为什么需要它：systemd 只保证「进程活着」，不保证「服务能用」。下面四类故障
# systemd 都不会报，但每一类都会让线上静默变坏：
#   1) 进程活着但端口不响应（死锁、上游连接池耗尽）
#   2) MySQL 挂了 → 服务会静默回退内存表（NewTable 的 fallback 只写一行日志），
#      于是「一切正常」地开始丢数据——这是最危险的一种
#   3) 磁盘写满 → 备份与写库同时失败
#   4) 备份停了 → 等到要恢复时才发现最新的备份是两周前的
#
# 输出：正常时只写一行到 health.log；异常时写 alert.log（并可选推 webhook）。
set -uo pipefail

DIR=/opt/live-platform
LOG="$DIR/.run/log/health.log"
ALERT="$DIR/.run/log/alert.log"
CNF=/etc/mysql/debian.cnf
# cron 的环境是干净的：部署配置（ALERT_WEBHOOK、阈值等）必须自己读，
# 否则「webhook 配了但从不生效」这种静默故障会一直存在。
if [[ -f "$DIR/.env" ]]; then
  set -a; . "$DIR/.env" >/dev/null 2>&1 || true; set +a
fi
PORTS=${HEALTH_PORTS:-"18080 18101 18102 18103 18104 18105 18106 18107 18108 18109"}
DISK_MAX_PCT=${DISK_MAX_PCT:-90}
BACKUP_MAX_AGE_H=${BACKUP_MAX_AGE_H:-26}
MYSQL_DB=${MYSQL_DB:-liveplatform}

problems=()

# 1) 网关与各服务健康检查
down=()
for p in $PORTS; do
  code=$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' --max-time 3 "http://127.0.0.1:$p/healthz")
  [[ "$code" == "200" ]] || down+=("$p($code)")
done
[[ ${#down[@]} -eq 0 ]] || problems+=("healthz 异常: ${down[*]}")

# 2) MySQL 可达 + 可写（只 ping 不够：磁盘满时 ping 仍通但写入失败）
if ! mysqladmin --defaults-file=$CNF ping >/dev/null 2>&1; then
  problems+=("MySQL ping 失败")
elif ! mysql --defaults-file=$CNF -e "CREATE TABLE IF NOT EXISTS $MYSQL_DB.kv_store (tbl_name VARCHAR(64) NOT NULL, id VARCHAR(96) NOT NULL, payload JSON NOT NULL, updated_at DATETIME(3) NOT NULL, PRIMARY KEY (tbl_name,id)) ENGINE=InnoDB;" >/dev/null 2>&1; then
  problems+=("MySQL 不可写（连接通但写入失败，常见原因：磁盘满 / 表损坏）")
fi

# 3) 磁盘水位
pct=$(df --output=pcent / | tail -1 | tr -dc '0-9')
[[ -n "$pct" && "$pct" -lt "$DISK_MAX_PCT" ]] || problems+=("根分区使用率 ${pct:-?}% ≥ ${DISK_MAX_PCT}%")

# 4) 备份新鲜度（备份脚本自己失败时不会有人知道，只能靠这里反查）
newest=$(find "$DIR/.backup" -name 'liveplatform-*.sql.gz' -type f -printf '%T@\n' 2>/dev/null | sort -n | tail -1)
if [[ -z "$newest" ]]; then
  problems+=("没有任何备份文件")
else
  age_h=$(( ( $(date +%s) - ${newest%.*} ) / 3600 ))
  [[ "$age_h" -le "$BACKUP_MAX_AGE_H" ]] || problems+=("最新备份已 ${age_h} 小时（阈值 ${BACKUP_MAX_AGE_H}h）")
fi

# 5) 服务有没有偷偷回退到内存表（本工程最危险的静默降级）
if grep -q "fallback to memory table" "$DIR"/.run/log/*.log 2>/dev/null; then
  problems+=("检测到存储回退内存表的日志（应检查 DATABASE_DSN / MySQL 权限）")
fi

ts=$(date -Is)
if [[ ${#problems[@]} -eq 0 ]]; then
  echo "$ts OK ports=$(echo $PORTS | wc -w) disk=${pct}%" >> "$LOG"
  exit 0
fi

msg="$ts ALERT $(printf '%s; ' "${problems[@]}")"
echo "$msg" >> "$ALERT"
echo "$msg" >> "$LOG"

# 可选 webhook（企业微信/钉钉/Slack 的文本机器人都是这个形状）：配了才推，失败不影响巡检
if [[ -n "${ALERT_WEBHOOK:-}" ]]; then
  curl -s --noproxy '*' -m 5 -X POST "$ALERT_WEBHOOK" \
    -H 'Content-Type: application/json' \
    -d "$(printf '{"msgtype":"text","text":{"content":"live-platform 告警\\n%s"}}' "$msg")" >/dev/null 2>&1 || true
fi
exit 1
