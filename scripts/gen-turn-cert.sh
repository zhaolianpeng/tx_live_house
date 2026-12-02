#!/usr/bin/env bash
# 生成本地自签 TURN TLS 证书（v2.4），仅用于本机验证 turns: 链路。
# 生产必须替换为正式签发的证书，并由密钥管理注入。
#
#   bash scripts/gen-turn-cert.sh [额外 SAN，例如 192.168.1.10]
#
# 产物：deploy/turn/certs/cert.pem、deploy/turn/certs/pkey.pem（已在 .gitignore 中忽略）
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CERT_DIR="$ROOT/deploy/turn/certs"
mkdir -p "$CERT_DIR"

EXTRA_SAN="${1:-}"
SAN="DNS:localhost,IP:127.0.0.1"
if [[ -n "$EXTRA_SAN" ]]; then
  if [[ "$EXTRA_SAN" =~ ^[0-9.]+$ ]]; then
    SAN="$SAN,IP:$EXTRA_SAN"
  else
    SAN="$SAN,DNS:$EXTRA_SAN"
  fi
fi

openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout "$CERT_DIR/pkey.pem" -out "$CERT_DIR/cert.pem" \
  -subj "/CN=liveplatform-turn" \
  -addext "subjectAltName=$SAN" >/dev/null 2>&1

chmod 644 "$CERT_DIR/cert.pem"
chmod 600 "$CERT_DIR/pkey.pem"

echo "已生成自签证书："
echo "  证书: $CERT_DIR/cert.pem"
echo "  私钥: $CERT_DIR/pkey.pem"
echo "  SAN : $SAN"
echo
echo "本地验证 TLS 中继："
echo "  TURN_CONF=./turn/turnserver-tls.conf docker compose -f deploy/docker-compose.yml up -d turn"
echo "  export TURN_URLS='turn:localhost:3478?transport=udp,turns:localhost:5349?transport=tcp'"
echo "  export TURN_SECRET=liveplatform-turn-rest-secret"
echo "  bash scripts/start.sh"
