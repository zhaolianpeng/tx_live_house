#!/usr/bin/env bash
# 手动/运维用：脱离终端拉起全部服务（不依赖 systemd），并等健康检查通过。
# 日常应优先用 `systemctl start live-platform`（见 live-platform.service）。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUN="$ROOT/.run"
mkdir -p "$RUN/log" "$RUN/pid"

# shellcheck disable=SC1091
set -a; source "$ROOT/.env"; set +a
unset PORT || true
export WEB_DIST="${WEB_DIST:-$ROOT/web}"
export MODERATION_LEXICON="${MODERATION_LEXICON:-$ROOT/moderation/lexicon.json}"

for b in "$ROOT"/bin/*; do
  name="$(basename "$b")"
  if [[ -f "$RUN/pid/$name" ]] && kill -0 "$(cat "$RUN/pid/$name")" 2>/dev/null; then
    echo "  $name 已在运行，跳过"
    continue
  fi
  nohup setsid "$b" >> "$RUN/log/$name.log" 2>&1 &
  echo $! > "$RUN/pid/$name"
  echo "  $name -> pid $(cat "$RUN/pid/$name")"
done

PORTS=(18101 18102 18103 18104 18105 18106 18107 18108 18109 18080)
ready=0
for _ in $(seq 1 60); do
  ready=1
  for p in "${PORTS[@]}"; do
    if ! curl -sf --noproxy '*' --max-time 1 "http://127.0.0.1:$p/healthz" >/dev/null 2>&1; then
      ready=0
      break
    fi
  done
  [[ $ready -eq 1 ]] && break
  sleep 0.25
done
if [[ $ready -ne 1 ]]; then
  echo "部分服务未就绪，请检查 $RUN/log/*.log" >&2
  exit 1
fi
echo "全部服务已就绪：http://127.0.0.1:18080/healthz"
