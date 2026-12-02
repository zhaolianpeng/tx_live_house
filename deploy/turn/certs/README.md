# TURN TLS 证书目录

`docker-compose.yml` 把本目录挂载到 coturn 容器的 `/etc/coturn/certs`。

- **不要提交真实证书与私钥**（`certs/*.pem` 已在 `.gitignore` 中忽略）。
- 本地验证 TLS 链路：`bash scripts/gen-turn-cert.sh`（生成自签 `cert.pem` / `pkey.pem`）。
- 启用 TLS 配置：`TURN_CONF=./turn/turnserver-tls.conf docker compose -f deploy/docker-compose.yml up turn`。
- 生产：使用正式签发的证书，`tls-listening-port` 改 443，并通过密钥管理注入 `static-auth-secret`。
