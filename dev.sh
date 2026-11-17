#!/bin/bash
# Mr.Right 开发启动脚本。
# 顺序: 基础设施(pg+靶场+egress) → 构建沙箱镜像 → 控制面 server(宿主机)。
#
# 用法:
#   ./dev.sh up              # 构建并启动(内置 mr-range 靶场)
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

build_images() {
  echo "==> [1/3] 构建沙箱镜像 mrright-runner(含 runner + egress)..."
  docker build "${BUILD_ARGS[@]}" -t mrright-runner:latest -f sandbox/Dockerfile .
  echo "==> [2/3] 构建靶场镜像 mrright-range..."
  docker build "${BUILD_ARGS[@]}" -t mrright-range:latest -f range/Dockerfile .
  echo "==> [3/3] 编译控制面 server(宿主机运行)..."
  # 版本注入: VERSION 文件是单一事实来源, git commit/时间戳构建时固化进二进制
  local ver commit built ldflags
  ver=$(tr -d '[:space:]' < VERSION)
  commit=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)
  built=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  ldflags="-s -w"
  ldflags="$ldflags -X github.com/charliezhang0216/mr.right/internal/version.Version=$ver"
  ldflags="$ldflags -X github.com/charliezhang0216/mr.right/internal/version.Commit=$commit"
  ldflags="$ldflags -X github.com/charliezhang0216/mr.right/internal/version.BuiltAt=$built"
  go build -trimpath -ldflags "$ldflags" -o $BIN/server ./cmd/server
  echo "==> 构建完成 (Mr.Right v$ver $commit)"
}

up() {
  build_images
  echo "==> 启动 PostgreSQL + 靶场 + egress 代理(容器)..."
  $COMPOSE up -d
  # 等 DB ready
  for i in $(seq 1 30); do
    docker exec mrright-pg pg_isready -U mrright >/dev/null 2>&1 && break
    sleep 1
  done
  # 默认只绑 127.0.0.1: 控制面持有 LLM key 与 JWT 签名密钥, 不应默认暴露到局域网。
  # 需要远程访问时设 MRRIGHT_LISTEN_ADDR (如 0.0.0.0:8790), 并自行加 TLS/前置认证(见 SECURITY.md)。
  LISTEN_ADDR="${MRRIGHT_LISTEN_ADDR:-127.0.0.1:8790}"
  echo "==> 启动控制面 server (${LISTEN_ADDR}, 宿主机)..."
  MRRIGHT_PG_DSN="postgres://mrright:${PG_PASSWORD}@127.0.0.1:5434/mrright?sslmode=disable" \
  MRRIGHT_INTERNAL_TOKEN="$INTERNAL_TOKEN" \
  MRRIGHT_NET=mrright-runner-net \
    nohup $BIN/server -addr "$LISTEN_ADDR" -data data > logs/server.log 2>&1 &
  echo $! > logs/server.pid
  sleep 2
  echo ""
  echo "✅ Mr.Right 已启动:"
  echo "   控制台   http://localhost:8790"
  echo "   靶场     容器 mr-range (仅 internal 网络可达, 沙箱经 egress 代理访问)"
  echo "   egress   容器 mr-egress (runner-net:8791 代理 + :8792 控制面中继; 唯一外网出口)"
  echo "   日志     logs/server.log · docker logs mr-egress"
  echo ""
  echo "下一步: 打开控制台 → 初始化管理员 → 设置 LLM Key → 新建任务(scope=mr-range)"
}

down() {
  echo "==> 停止..."
  [ -f logs/server.pid ] && kill $(cat logs/server.pid) 2>/dev/null || true
  # 清理可能残留的沙箱
  docker ps -q --filter "name=mrr-" | xargs -r docker rm -f 2>/dev/null || true
  docker compose -f deploy/compose/docker-compose.yml down
  echo "已停止"
}

case "${1:-up}" in
  up) up ;;
  down) down ;;
  build) build_images ;;
  logs) tail -f logs/server.log ;;
  *) echo "usage: ./dev.sh [up|down|build|logs]"; exit 1 ;;
esac
