#!/usr/bin/env bash
# 一眼看全：进程、端口、健康、版本。运维排障第一条命令。
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUN="$ROOT/.run"

printf '%-16s %-8s %-10s %s\n' 服务 PID 端口 健康
for f in "$RUN"/pid/*; do
  [[ -f "$f" ]] || continue
  name="$(basename "$f")"; pid="$(cat "$f" 2>/dev/null)"
  kill -0 "$pid" 2>/dev/null && st=running || st=dead
  printf '%-16s %-8s %-10s %s\n' "$name" "$pid" "$st" ""
done
echo
for p in 18101 18102 18103 18104 18105 18106 18107 18108 18109 18080; do
  printf 'port %-6s -> %s\n' "$p" "$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:$p/healthz")"
done
echo
curl -s --noproxy '*' http://127.0.0.1:18080/healthz | head -c 800; echo
