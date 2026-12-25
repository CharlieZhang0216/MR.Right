# MR.Right 沙箱镜像: 同时构建 runner 与 egress 两个二进制。
# - runner: 跑在一次性沙箱内执行意图(entrypoint)
# - egress: 作为常驻代理容器运行(compose 用同镜像 command 覆盖启动)
# 安全基线(架构版 §5.3): 非 root, 无宿主设备; 网络层 deny-all 在 Phase 2 用 network policy 落实。

FROM golang:1.26.12 AS build
WORKDIR /src
COPY go.mod go.sum* ./
ARG GOPROXY=https://proxy.golang.org,direct
RUN GOPROXY="$GOPROXY" go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/runner ./cmd/runner && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/egress ./cmd/egress

FROM debian:stable-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl wget python3 python3-requests python3-pip netcat-openbsd dnsutils nmap iputils-ping jq \
      proxychains4 \
      chromium fonts-liberation \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 1000 runner
COPY --from=build /out/runner /usr/local/bin/runner
COPY --from=build /out/egress /usr/local/bin/egress
# ★ Phase 3-A: 内置端点枚举工具 + 通用字典(发现前端零引用的隐蔽端点)
COPY sandbox/tools/enum-endpoints.py /usr/local/bin/enum-endpoints
COPY sandbox/tools/endpoints.txt /usr/local/share/mrright/endpoints.txt
# ★ ADR-013: 隐藏入口探测工具(发现主 UI 零链接的 admin/管理/调试页面)
COPY sandbox/tools/entry-probe.py /usr/local/bin/entry-probe
# ★ #196: headless 浏览器探针(JS 渲染面 DOM/路由抽取 + 截图存证)。
#   chromium 出网经 --proxy-server 指向 egress(同一套 scope ACL 与留痕)。
COPY sandbox/tools/browser-probe.py /usr/local/bin/browser-probe
# ★ 外网扫描: nmap 等不读 HTTP_PROXY 的工具经 proxychains 走 egress SOCKS5,
#   纳入同一套 scope ACL 与留痕。配置由 runner 启动时按实际代理地址生成
#   (/tmp/proxychains.conf, 经 PROXYCHAINS_CONF_FILE 暴露给子进程)。
RUN chmod +x /usr/local/bin/enum-endpoints /usr/local/bin/entry-probe /usr/local/bin/browser-probe && head -1 /usr/local/bin/enum-endpoints | grep -q python3 && head -1 /usr/local/bin/entry-probe | grep -q python3 && head -1 /usr/local/bin/browser-probe | grep -q python3 && command -v chromium >/dev/null
# ★ 建模豁免前提: 空的 CURL_HOME 目录, 使 curl 读不到任何用户 .curlrc,
#   命令字面量即真实请求(见 server/sandbox.go 注入 CURL_HOME)。
#   目录不可写, worker 无法往里塞配置。
RUN mkdir -p /etc/mrright-no-curlrc && chmod 555 /etc/mrright-no-curlrc
USER runner
WORKDIR /home/runner
EXPOSE 8791
ENTRYPOINT ["/usr/local/bin/runner"]
