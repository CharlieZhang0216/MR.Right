#!/bin/bash
# Mr.Right 开发启动脚本(全栈容器化, ADR-015c)。
# 构建全部镜像 → compose 启动控制面 + pg + egress + 备份(全容器, restart 守护)。
# 演示靶场 mr-range 为可选(profile=demo): 核心引擎零依赖, 评测/演示才需要。
#
# 用法:
#   ./dev.sh up              # 构建并启动核心栈(不含靶场)
#   ./dev.sh up --demo       # 连同演示靶场 mr-range 一起启动
#   ./dev.sh down | build | logs
#
# 环境变量(均可选):
#   MRRIGHT_PG_PASSWORD   PostgreSQL 密码(默认 mrright-dev, 仅开发用)
#   MRRIGHT_LISTEN_ADDR   控制面监听地址(默认 127.0.0.1:8790 仅本机;
#                         远程访问需自配 TLS/前置认证, 见 SECURITY.md)
#   GOPROXY               Go 模块代理(默认 https://proxy.golang.org,direct;
#                         中国大陆可用 https://goproxy.cn,direct)
#   MRR_BUILD_PROXY       传给 docker build 的 HTTP(S) 代理(如宿主代理注入
#                         ~/.docker/config.json 导致构建容器内拉包失败, 可指向
#                         容器内可达的代理, 如 OrbStack 的 http://proxy.orb.internal:8305)
set -e
cd "$(dirname "$0")"
export GOPROXY=${GOPROXY:-https://proxy.golang.org,direct}

export BUILDX_CONFIG=${BUILDX_CONFIG:-/tmp/mrr-buildx}; mkdir -p "$BUILDX_CONFIG"
BUILD_ARGS=()
if [ -n "$MRR_BUILD_PROXY" ]; then
  # bash 数组: 避免字符串展开在 buildx 下参数错乱
  BUILD_ARGS=(
    --build-arg "http_proxy=$MRR_BUILD_PROXY"  --build-arg "https_proxy=$MRR_BUILD_PROXY"
    --build-arg "HTTP_PROXY=$MRR_BUILD_PROXY"  --build-arg "HTTPS_PROXY=$MRR_BUILD_PROXY"
  )
fi
export COMPOSE_HTTP_TIMEOUT=120

COMPOSE="docker compose -f deploy/compose/docker-compose.yml"
# --demo: 把可选靶场(profile=demo)纳入本次 compose 操作
DEMO=0
for a in "$@"; do [ "$a" = "--demo" ] && DEMO=1; done
[ "$DEMO" = "1" ] && COMPOSE="$COMPOSE --profile demo"
BIN=./bin
mkdir -p $BIN data logs

# 网络属性变更迁移: runner-net 从普通 bridge 改为 internal 后, 已存在的旧网络
# 会与 compose 定义冲突(属性不可变), 检测到属性不符时先删旧网(容器会被断开, 无数据损失)。
ensure_network() { # $1=网络名 $2=期望internal(true/false)
  local cur=$(docker network inspect "$1" --format '{{.Internal}}' 2>/dev/null)
  if [ -n "$cur" ] && [ "$cur" != "$2" ]; then
    echo "==> 网络 $1 属性变更 (internal: $cur → $2), 重建..."
    docker ps -q --filter "network=$1" | xargs -r docker rm -f >/dev/null 2>&1 || true
    docker network rm "$1" >/dev/null 2>&1 || true
  fi
}
ensure_network mrright-runner-net true
ensure_network mrright-range-net true
ensure_network mrright-egress-net false

PG_PASSWORD="${MRRIGHT_PG_PASSWORD:-mrright-dev}"
export MRRIGHT_PG_PASSWORD="$PG_PASSWORD"

# 内部 API token: server 与 egress 共享, 持久化到 data/.internal_token(不入库)
if [ ! -f data/.internal_token ]; then
  openssl rand -hex 24 > data/.internal_token 2>/dev/null || head -c 24 /dev/urandom | xxd -p | tr -d '\n' > data/.internal_token
  chmod 600 data/.internal_token
fi
INTERNAL_TOKEN=$(cat data/.internal_token)
export MRRIGHT_INTERNAL_TOKEN="$INTERNAL_TOKEN"

# Independent traffic credential: never injected into task runners. Existing
# files are read only; exclusive creation avoids overwriting a saved secret.
if [ -z "$MRRIGHT_EGRESS_TOKEN" ]; then
  MRRIGHT_EGRESS_TOKEN=$(python3 -c '
import os, secrets
path = "data/.egress_token"
try:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
except FileExistsError:
    pass
else:
    with os.fdopen(fd, "w") as f:
        f.write(secrets.token_hex(32) + "\n")
with open(path) as f:
    print(f.read().strip())
')
fi
if [ ${#MRRIGHT_EGRESS_TOKEN} -lt 32 ] || [ "$MRRIGHT_EGRESS_TOKEN" = "$INTERNAL_TOKEN" ]; then
  printf '%s\n' 'A distinct MRRIGHT_EGRESS_TOKEN of at least 32 characters is required.' >&2
  exit 1
fi
export MRRIGHT_EGRESS_TOKEN

build_images() {
  # 版本注入: VERSION 文件是单一事实来源, git commit/时间戳构建时固化进二进制
  local ver commit built
  ver=$(tr -d '[:space:]' < VERSION)
  commit=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)
  built=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  echo "==> [1/3] 构建沙箱镜像 mrright-runner(含 runner + egress)..."
  docker build "${BUILD_ARGS[@]}" -t mrright-runner:latest -f sandbox/Dockerfile .
  if [ "$DEMO" = "1" ]; then
    echo "==> [2/3] 构建靶场镜像 mrright-range(--demo)..."
    docker build "${BUILD_ARGS[@]}" -t mrright-range:latest -f range/Dockerfile .
  else
    echo "==> [2/3] 跳过靶场镜像(可选; 需要时 ./dev.sh up --demo)"
  fi
  echo "==> [3/3] 构建控制面镜像 mrright-server(ADR-015c 全栈容器化)..."
  docker build "${BUILD_ARGS[@]}" -t mrright-server:latest -f deploy/server.Dockerfile \
    --build-arg MRR_VERSION="$ver" --build-arg MRR_COMMIT="$commit" --build-arg MRR_BUILT_AT="$built" .
  echo "==> 构建完成 (Mr.Right v$ver $commit)"
}

up() {
  build_images
  # docker.sock GID: 容器内 server(非 root)经 group_add 获得 socket 访问权。
  # ★ 必须探测「容器内视角」的 GID: OrbStack 把宿主 socket(staff/gid 各异)映射进
  #   容器后属主可能变 root:root(0), 宿主 stat 的 GID 与容器内不一致会导致
  #   permission denied → "docker not available" 全部意图失败。
  if [ -z "$MRRIGHT_DOCKER_GID" ]; then
    MRRIGHT_DOCKER_GID=$(docker run --rm -v "${MRRIGHT_DOCKER_SOCK:-/var/run/docker.sock}:/sock:ro" debian:stable-slim stat -c '%g' /sock 2>/dev/null || echo 0)
  fi
  export MRRIGHT_DOCKER_GID
  # 默认只绑 127.0.0.1: 控制面持有 LLM key 与 JWT 签名密钥, 不应默认暴露到局域网。
  # 需要远程访问时设 MRRIGHT_LISTEN_ADDR (如 0.0.0.0:8790), 并自行加 TLS/前置认证(见 SECURITY.md)。
  export MRRIGHT_LISTEN_ADDR="${MRRIGHT_LISTEN_ADDR:-127.0.0.1:8790}"
  echo "==> 启动核心栈(控制面 + PostgreSQL + egress + 备份, 全部容器, restart 守护)..."
  $COMPOSE up -d
  # 等控制面 ready(healthcheck: /api/version)
  for i in $(seq 1 30); do
    curl -sf "http://${MRRIGHT_LISTEN_ADDR}/api/version" >/dev/null 2>&1 && break
    sleep 1
  done
  echo ""
  echo "✅ Mr.Right 已启动(全容器化, ADR-015c):"
  echo "   控制台   http://localhost:8790"
  echo "   控制面   容器 mrright-server (restart=unless-stopped + healthcheck + 重启恢复)"
  [ "$DEMO" = "1" ] && echo "   靶场     容器 mr-range (仅 internal 网络可达, 沙箱经 egress 代理访问)"
  echo "   egress   容器 mr-egress (runner-net:8791 代理 + :8792 控制面中继→server 容器)"
  echo "   日志     docker logs mrright-server · docker logs mr-egress"
  echo ""
  if [ "$DEMO" = "1" ]; then
    echo "下一步: 打开控制台 → 初始化管理员 → 设置 LLM Key → 新建任务(scope=mr-range)"
  else
    echo "下一步: 打开控制台 → 初始化管理员 → 设置 LLM Key → 新建任务(scope=你的授权目标)"
    echo "        需要演示靶场/跑回归评测: ./dev.sh up --demo"
  fi
}

down() {
  echo "==> 停止..."
  # 兼容旧版宿主 server 残留
  [ -f logs/server.pid ] && kill $(cat logs/server.pid) 2>/dev/null || true
  # 清理可能残留的沙箱
  docker ps -q --filter "name=mrr-" | xargs -r docker rm -f 2>/dev/null || true
  # down 总是带 demo profile: 确保靶场若在运行也一并停掉
  docker compose -f deploy/compose/docker-compose.yml --profile demo down
  echo "已停止"
}

case "${1:-up}" in
  up) up ;;
  down) down ;;
  build) build_images ;;
  logs) docker logs -f mrright-server ;;
  *) echo "usage: ./dev.sh [up|down|build|logs] [--demo]"; exit 1 ;;
esac
