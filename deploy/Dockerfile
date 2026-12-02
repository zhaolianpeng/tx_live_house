# 构建上下文为项目根目录：
# docker build -f deploy/Dockerfile --build-arg SERVICE=user-svc -t liveplatform/user-svc .
FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY backend/ ./
ARG SERVICE=gateway
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -o /out/service "./cmd/${SERVICE}"

FROM alpine:3.20
RUN adduser -D -u 10001 app && mkdir -p /app && chown app:app /app
COPY --from=builder /out/service /usr/local/bin/service
USER app
WORKDIR /app
ENV PORT=""
EXPOSE 18080
ENTRYPOINT ["/usr/local/bin/service"]
