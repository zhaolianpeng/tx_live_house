#!/usr/bin/env bash
# 前台监督进程：把所有服务拉起来后 wait 住。
# systemd 以 Type=simple 运行本脚本，因此「杀 cgroup」= 停全部服务，
# 「脚本退出」= 有服务异常，systemd 会按 Restart 策略重启整套。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUN="$ROOT/.run"
mkdir -p "$RUN/log" "$RUN/pid"

# shellcheck disable=SC1091
set -a; source "$ROOT/.env"; set +a
# PORT 一旦被设成全局值，所有服务都会抢同一个端口（每个服务有自己的默认端口）。
unset PORT || true
export WEB_DIST="${WEB_DIST:-$ROOT/web}"
export MODERATION_LEXICON="${MODERATION_LEXICON:-$ROOT/moderation/lexicon.json}"

pids=()
cleanup() {
  for p in "${pids[@]:-}"; do
    kill "$p" 2>/dev/null || true
  done
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

for b in "$ROOT"/bin/*; do
  name="$(basename "$b")"
  "$b" >> "$RUN/log/$name.log" 2>&1 &
  pid=$!
  pids+=("$pid")
  echo "$pid" > "$RUN/pid/$name"
  echo "[run] $name -> pid $pid"
done

wait
