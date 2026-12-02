#!/usr/bin/env bash
# 停全部服务：先按 pid 文件优雅终止，再兜底扫同名进程（用方括号模式防自匹配）。
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUN="$ROOT/.run"

for f in "$RUN"/pid/*; do
  [[ -f "$f" ]] || continue
  name="$(basename "$f")"
  pid="$(cat "$f" 2>/dev/null || true)"
  if [[ -n "${pid}" ]] && kill -0 "$pid" 2>/dev/null; then
    kill "$pid" 2>/dev/null || true
    for _ in $(seq 1 20); do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.1
    done
    kill -9 "$pid" 2>/dev/null || true
    echo "已停止 $name (pid=$pid)"
  fi
  rm -f "$f"
done

# 兜底：pid 文件丢了（比如被 systemd 重启过）也要收干净
for name in gateway admin-svc billing-svc notify-svc provider-svc risk-svc safety-svc session-svc signaling-svc user-svc; do
  pkill -f "$ROOT/bin/[${name:0:1}]${name:1}" 2>/dev/null || true
done
echo "完成。日志保留在 $RUN/log"
