#!/usr/bin/env bash
# 每日全库备份：mysqldump 单事务一致性快照 + gzip，保留 7 天。
#
# 为什么用 debian.cnf 而不是应用账号：应用账号只有 liveplatform 库的读写权限，
# 做逻辑备份够用，但 debian-sys-maint 是 Debian 包自带的管理账号，权限稳定、
# 不随业务账号轮换而失效——备份脚本最怕的就是「某次改密码后备份静默失败」。
# 本脚本由 root 的 cron 调用（见 /etc/cron.d/live-platform-backup），无需 sudo。
set -euo pipefail

DIR=/opt/live-platform/.backup
mkdir -p "$DIR"
STAMP="$(date +%F-%H%M)"
OUT="$DIR/liveplatform-$STAMP.sql.gz"

mysqldump --defaults-file=/etc/mysql/debian.cnf \
  --single-transaction --quick --routines --events --databases liveplatform \
  | gzip -6 > "$OUT.tmp"

# 空文件说明导出中途失败：宁可留 .tmp 让人看见，也不要把坏备份当好的
if [[ ! -s "$OUT.tmp" ]]; then
  echo "[backup] 导出为空，放弃：$OUT.tmp" >&2
  exit 1
fi
mv "$OUT.tmp" "$OUT"

# 保留 7 天；用 -mtime 而不是「删最老的 N 个」，避免某天多跑几次把历史挤掉
find "$DIR" -name 'liveplatform-*.sql.gz' -type f -mtime +7 -delete
echo "[backup] $(date -Is) -> $OUT ($(du -h "$OUT" | cut -f1))"
