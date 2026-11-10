# MR.Right 沙箱镜像: 同时构建 runner 与 egress 两个二进制。
# - runner: 跑在一次性沙箱内执行意图(entrypoint)
# - egress: 作为常驻代理容器运行(compose 用同镜像 command 覆盖启动)
# 安全基线(架构版 §5.3): 非 root, 无宿主设备; 网络层 deny-all 在 Phase 2 用 network policy 落实。

FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download 2>/dev/null || true
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/runner ./cmd/runner && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/egress ./cmd/egress

FROM debian:stable-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl wget python3 netcat-openbsd dnsutils nmap iputils-ping jq \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 1000 runner
COPY --from=build /out/runner /usr/local/bin/runner
COPY --from=build /out/egress /usr/local/bin/egress
USER runner
WORKDIR /home/runner
EXPOSE 8791
ENTRYPOINT ["/usr/local/bin/runner"]
