#!/bin/bash
# MR.Right Phase 0 开发启动脚本。
# 顺序: 基础设施(pg+靶场+egress) → 构建沙箱镜像 → 控制面 server(宿主机)。
# 用法: ./dev.sh [up|down|build|logs]
set -e
cd "$(dirname "$0")"
export PATH=$PATH:/usr/local/go/bin
export GOPROXY=${GOPROXY:-https://goproxy.cn,direct}

# --- Docker 构建网络修正(OrbStack + 宿主代理环境) ---
# ~/.docker/config.json 若硬编码 127.0.0.1:7890 会导致构建容器内 apt 拉不到包
# (容器内 127.0.0.1 ≠ 宿主)。构建时统一走 OrbStack 智能代理(仅容器内可解析),
# 以 build-arg 数组传入, 不污染宿主环境(宿主 go build 仍用 GOPROXY)。
export BUILDX_CONFIG=${BUILDX_CONFIG:-/tmp/mrr-buildx}; mkdir -p "$BUILDX_CONFIG"
ORB_PROXY="http://proxy.orb.internal:8305"
# bash 数组: 避免字符串展开在 buildx 下参数错乱
BUILD_ARGS=(
  --build-arg "http_proxy=$ORB_PROXY"  --build-arg "https_proxy=$ORB_PROXY"
  --build-arg "HTTP_PROXY=$ORB_PROXY"  --build-arg "HTTPS_PROXY=$ORB_PROXY"
)
export COMPOSE_HTTP_TIMEOUT=120

COMPOSE="docker compose -f deploy/compose/docker-compose.yml"
BIN=./bin
mkdir -p $BIN data logs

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
  go build -o $BIN/server ./cmd/server
  echo "==> 构建完成"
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
  echo "==> 启动控制面 server (:8790, 宿主机)..."
  MRRIGHT_PG_DSN="postgres://mrright:mrright-dev@127.0.0.1:5434/mrright?sslmode=disable" \
  MRRIGHT_INTERNAL_TOKEN="$INTERNAL_TOKEN" \
  MRRIGHT_NET=mrright-runner-net \
    nohup $BIN/server -addr :8790 -data data > logs/server.log 2>&1 &
  echo $! > logs/server.pid
  sleep 2
  echo ""
  echo "✅ MR.Right Phase 0 已启动:"
  echo "   控制台   http://localhost:8790"
  echo "   靶场     http://localhost:8792  (容器内 mr-range:8080)"
  echo "   egress   容器 mr-egress (mrright-net:8791)"
  echo "   日志     logs/server.log · docker logs mr-egress"
  echo ""
  echo "下一步: 打开控制台 → 初始化管理员 → 设置 LLM Key → 新建任务(scope=mr-range)"
}

down() {
  echo "==> 停止..."
  [ -f logs/server.pid ] && kill $(cat logs/server.pid) 2>/dev/null || true
  # 清理可能残留的沙箱
  docker ps -q --filter "name=mrr-" | xargs -r docker rm -f 2>/dev/null || true
  $COMPOSE down
  echo "已停止"
}

case "${1:-up}" in
  up) up ;;
  down) down ;;
  build) build_images ;;
  logs) tail -f logs/server.log ;;
  *) echo "usage: ./dev.sh [up|down|build|logs]"; exit 1 ;;
esac
