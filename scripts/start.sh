#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUN="$ROOT/.run"
mkdir -p "$RUN/bin" "$RUN/log" "$RUN/pid"

echo "[1/3] 构建微服务二进制 ..."
cd "$ROOT/backend"
for d in "$ROOT"/backend/cmd/*; do
  name="$(basename "$d")"
  go build -o "$RUN/bin/$name" "./cmd/$name"
done

echo "[2/3] 启动服务 ..."
unset PORT || true
# v3.2 内容安全词表：默认加载示例外置词表（可热加载、含 shadow 灰度规则）。
# 显式设置 MODERATION_LEXICON=builtin 可强制使用编译进二进制的内置词表。
if [[ -z "${MODERATION_LEXICON:-}" && -f "$ROOT/deploy/moderation/lexicon.json" ]]; then
  export MODERATION_LEXICON="$ROOT/deploy/moderation/lexicon.json"
  echo "  审核词表:  $MODERATION_LEXICON"
fi
# v3.11 密码摘要信封加密：本地开发用固定密钥（base64(32B)），
# 方便冒烟覆盖「加密后仍能登录」这条路径。生产必须换成 KMS 下发的密钥，
# 且生产守卫在缺 SECRET_BOX_KEYS 时拒绝启动。
if [[ -z "${SECRET_BOX_KEYS:-}" ]]; then
  export SECRET_BOX_KEY_ID="${SECRET_BOX_KEY_ID:-dev-k1}"
  export SECRET_BOX_KEYS="dev-k1:bGl2ZXBsYXRmb3JtLWRldi1zZWNyZXQtYm94LWtleSE="
  echo "  摘要加密:  dev-k1（本地开发密钥，生产用 KMS）"
fi
for b in "$RUN"/bin/*; do
  name="$(basename "$b")"
  if [[ -f "$RUN/pid/$name" ]] && kill -0 "$(cat "$RUN/pid/$name")" 2>/dev/null; then
    echo "  $name 已在运行，跳过"
    continue
  fi
  "$b" > "$RUN/log/$name.log" 2>&1 &
  echo $! > "$RUN/pid/$name"
  echo "  $name -> pid $(cat "$RUN/pid/$name")"
done

echo "[3/3] 等待健康检查 ..."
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
  echo "部分服务未就绪，请检查日志：$RUN/log"
  exit 1
fi
echo "全部服务已就绪"
echo "  网关:      http://127.0.0.1:18080"
echo "  健康检查:  http://127.0.0.1:18080/healthz"
echo "  日志目录:  $RUN/log"
echo "  停止命令:  bash $ROOT/scripts/stop.sh"
