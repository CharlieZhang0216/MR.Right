# MR.Right 控制面镜像(ADR-015c: 全栈容器化)。
# server = HTTP API + 内嵌前端 + planner 编排 + 沙箱调度(经 docker.sock)。
# 安全说明: docker.sock 挂载是沙箱调度的既定信任边界——控制面本就持有
# 起容器的全权(等价宿主 root)。此镜像只跑控制面, 不执行任何攻击命令(ADR-001)。
FROM golang:1.26.11 AS build
WORKDIR /src
COPY go.mod go.sum* ./
ARG GOPROXY=https://proxy.golang.org,direct
RUN GOPROXY="$GOPROXY" go mod download
COPY . .
# 版本注入与 dev.sh 同源: VERSION 文件为单一事实来源
ARG MRR_VERSION=dev
ARG MRR_COMMIT=unknown
ARG MRR_BUILT_AT=unknown
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
      -ldflags="-s -w -X github.com/charliezhang0216/mr.right/internal/version.Version=${MRR_VERSION} -X github.com/charliezhang0216/mr.right/internal/version.Commit=${MRR_COMMIT} -X github.com/charliezhang0216/mr.right/internal/version.BuiltAt=${MRR_BUILT_AT}" \
      -o /out/server ./cmd/server

# docker CLI 静态二进制(官方分发): 沙箱调度用, 不装发行版 docker.io 全家桶
FROM docker:29-cli AS dockercli

FROM debian:stable-slim
# curl: compose healthcheck 探测 /api/version
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 1000 mrright
COPY --from=build /out/server /usr/local/bin/server
COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker
COPY web /app/web
WORKDIR /app
# data 目录(jwt.key 等)由 compose 卷挂载持久化; 预建并授权
RUN mkdir -p /app/data && chown -R mrright:mrright /app
# ★ docker.sock 属主为 root:daemon(gid 不固定, OrbStack/Linux 各异),
#   compose 用 group_add 传入宿主 socket 的 GID; 这里保底加常见 gid。
USER mrright
EXPOSE 8790
ENTRYPOINT ["/usr/local/bin/server"]
CMD ["-addr", ":8790", "-data", "/app/data"]
