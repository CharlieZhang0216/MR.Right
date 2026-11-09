# MR.Right 沙箱镜像: 多阶段构建 runner + 渗透工具链。
# 安全基线(架构版 §5.3): 非 root 运行, 只读根 FS 由运行时挂载, 无宿主设备。
# Phase 0 工具集: curl/wget/python3/netcat/dig/nmap(轻量) —— tools.manifest 锁版本在 Phase 1 补。

# ---- build stage ----
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download 2>/dev/null || true
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/runner ./cmd/runner

# ---- runtime stage ----
FROM debian:stable-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl wget python3 python3-pip \
      netcat-openbsd dnsutils nmap iputils-ping \
      jq git \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 1000 runner
COPY --from=build /out/runner /usr/local/bin/runner
USER runner
WORKDIR /home/runner
# 出网强制经 egress(server 注入 HTTP(S)_PROXY); runner 为 entrypoint
ENTRYPOINT ["/usr/local/bin/runner"]
