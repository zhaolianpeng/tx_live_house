#!/usr/bin/env bash
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUN="$ROOT/.run"
if [[ ! -d "$RUN/pid" ]]; then
  echo "没有运行中的服务"
  exit 0
fi
for f in "$RUN"/pid/*; do
  [[ -f "$f" ]] || continue
  name="$(basename "$f")"
  pid="$(cat "$f")"
  if kill -0 "$pid" 2>/dev/null; then
    kill "$pid" 2>/dev/null || true
    echo "已停止 $name (pid=$pid)"
  fi
  rm -f "$f"
done
echo "完成。日志保留在 $RUN/log"
