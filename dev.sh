#!/bin/bash
# Mr.Right 开发启动脚本(全栈容器化, ADR-015c)。
# 用法: ./dev.sh [up|down|build|logs] [--demo] (默认 up)
# --demo 可选构建/启动演示靶场; down 总是包含已经运行的 demo 服务。
# 环境变量: MRRIGHT_PG_PASSWORD (默认 mrright-dev, 仅开发用)、
# MRRIGHT_LISTEN_ADDR (默认 127.0.0.1:8790; 远程访问需自配 TLS/认证)、
# MRRIGHT_INTERNAL_TOKEN / MRRIGHT_EGRESS_TOKEN (非空、不同、各至少 32 字符)、
# GOPROXY (默认 https://proxy.golang.org,direct)、MRR_BUILD_PROXY (构建代理)。
# 仅 up 初始化凭据与 data/logs; 其他命令不读取凭据文件或旧 PID。
set -eo pipefail
cd "$(dirname "$0")"

COMMAND="${1:-up}"
DEMO=0
if [ "$#" -gt 0 ]; then shift; fi
for arg in "$@"; do
  case "$arg" in
    --demo) DEMO=1 ;;
    *) printf '%s\n' 'usage: ./dev.sh [up|down|build|logs] [--demo]' >&2; exit 1 ;;
  esac
done
COMPOSE=(docker compose -f deploy/compose/docker-compose.yml)
if [ "$DEMO" = 1 ]; then COMPOSE+=(--profile demo); fi

# 只检查现有网络。缺失网络由 compose 创建; 无法查询或属性冲突时拒绝启动。
ensure_network() { # $1=网络名 $2=期望 internal $3=已查询的网络名列表
  local name current
  while IFS= read -r name; do
    if [ "$name" = "$1" ]; then
      current=$(docker network inspect "$1" --format '{{.Driver}} {{.Internal}}')
      if [ "$current" != "bridge $2" ]; then
        printf '网络 %s 属性不符(期望 bridge/internal=%s)，需要人工迁移; 未修改网络或容器。\n' "$1" "$2" >&2
        return 1
      fi
      return 0
    fi
  done <<< "$3"
  return 0
}

check_networks() {
  local networks
  networks=$(docker network ls --format '{{.Name}}')
  ensure_network mrright-runner-net true "$networks"
  ensure_network mrright-range-net true "$networks"
  ensure_network mrright-control-net true "$networks"
  ensure_network mrright-egress-net false "$networks"
}

init_credentials() {
  # 环境覆盖(包括空值)优先; 已有文件只读。新文件 O_EXCL、0600。
  # 只捕获 Python 已验证的值，不重开路径，也不向终端输出凭据。
  local credentials name value
  credentials=$(python3 - <<'PY'
import os
import secrets
import stat
import sys


class CredentialError(Exception):
    pass


def validate(name, value):
    if len(value) < 32 or any(ord(c) < 33 or ord(c) > 126 for c in value):
        raise CredentialError(name + " 必须非空且至少包含 32 个非空白 ASCII 字符。")


def read_secret(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "r", encoding="ascii", newline="") as file:
        if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
            raise CredentialError("凭据路径必须是普通文件。")
        return file.read().rstrip("\n")


def validate_pair(values):
    for name, value in values.items():
        if value is not None:
            validate(name, value)
    present = [value for value in values.values() if value is not None]
    if len(present) == 2 and present[0] == present[1]:
        raise CredentialError("内部与 egress 凭据必须不同。")


try:
    os.umask(0o077)
    paths = {"MRRIGHT_INTERNAL_TOKEN": "data/.internal_token",
             "MRRIGHT_EGRESS_TOKEN": "data/.egress_token"}
    values = {name: os.environ[name] if name in os.environ else read_secret(path)
              for name, path in paths.items()}
    validate_pair(values)
    for name, path in paths.items():
        if values[name] is not None:
            continue
        candidate = secrets.token_hex(32)
        # 极端情况下随机源重复也拒绝，不写入相同的第二个凭据。
        if candidate in values.values():
            raise CredentialError("未能生成不同的凭据，请重试。")
        validate(name, candidate)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            values[name] = read_secret(path)
        else:
            with os.fdopen(fd, "w", encoding="ascii") as file:
                file.write(candidate + "\n")
            values[name] = candidate
        validate_pair(values)
    if any(value is None for value in values.values()):
        raise CredentialError("凭据在初始化期间消失，请重试。")
    validate_pair(values)
    for name in paths:
        print(name + "=" + values[name])
except CredentialError as error:
    print(str(error), file=sys.stderr)
    sys.exit(1)
except (OSError, UnicodeError, ValueError):
    print("无法安全读取或创建凭据; 未覆盖已有文件。", file=sys.stderr)
    sys.exit(1)
PY
)
  while IFS='=' read -r name value; do
    case "$name" in
      MRRIGHT_INTERNAL_TOKEN|MRRIGHT_EGRESS_TOKEN) export "$name=$value" ;;
      *) printf '%s\n' '凭据初始化结果无效。' >&2; return 1 ;;
    esac
  done <<< "$credentials"
}

build_images() {
  # 构建配置仅在构建时设置; 不创建 data/logs 或读取凭据。
  export GOPROXY="${GOPROXY:-https://proxy.golang.org,direct}"
  export BUILDX_CONFIG="${BUILDX_CONFIG:-/tmp/mrr-buildx}"
  local BUILD_ARGS=(--build-arg "GOPROXY=$GOPROXY")
  if [ -n "${MRR_BUILD_PROXY:-}" ]; then
    BUILD_ARGS+=(
      --build-arg "http_proxy=$MRR_BUILD_PROXY" --build-arg "https_proxy=$MRR_BUILD_PROXY"
      --build-arg "HTTP_PROXY=$MRR_BUILD_PROXY" --build-arg "HTTPS_PROXY=$MRR_BUILD_PROXY"
    )
  fi
  local ver commit built
  ver=$(tr -d '[:space:]' < VERSION)
  commit=$(git rev-parse --short HEAD 2>/dev/null || printf '%s\n' unknown)
  built=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  printf '%s\n' '==> [1/3] 构建沙箱镜像 mrright-runner(含 runner + egress)...'
  docker build "${BUILD_ARGS[@]}" -t mrright-runner:latest -f sandbox/Dockerfile .
  if [ "$DEMO" = 1 ]; then
    printf '%s\n' '==> [2/3] 构建靶场镜像 mrright-range(--demo)...'
    docker build "${BUILD_ARGS[@]}" -t mrright-range:latest -f range/Dockerfile .
  else
    printf '%s\n' '==> [2/3] 跳过靶场镜像(可选; 需要时 ./dev.sh up --demo)'
  fi
  printf '%s\n' '==> [3/3] 构建控制面镜像 mrright-server(全栈容器化)...'
  docker build "${BUILD_ARGS[@]}" -t mrright-server:latest -f deploy/server.Dockerfile \
    --build-arg "MRR_VERSION=$ver" --build-arg "MRR_COMMIT=$commit" --build-arg "MRR_BUILT_AT=$built" .
  printf '==> 构建完成 (Mr.Right v%s %s)\n' "$ver" "$commit"
}

up() {
  check_networks
  mkdir -p data logs
  init_credentials
  export MRRIGHT_PG_PASSWORD="${MRRIGHT_PG_PASSWORD:-mrright-dev}"
  build_images
  # 探测容器内 socket GID; 探测失败不假定为 root，不探测宿主 PID。
  if [ -z "${MRRIGHT_DOCKER_GID:-}" ]; then
    MRRIGHT_DOCKER_GID=$(docker run --rm -v "${MRRIGHT_DOCKER_SOCK:-/var/run/docker.sock}:/sock:ro" debian:stable-slim stat -c '%g' /sock)
  fi
  case "$MRRIGHT_DOCKER_GID" in
    ''|*[!0-9]*) printf '%s\n' '无法确定 docker socket GID。' >&2; return 1 ;;
  esac
  export MRRIGHT_DOCKER_GID
  export MRRIGHT_LISTEN_ADDR="${MRRIGHT_LISTEN_ADDR:-127.0.0.1:8790}"
  export COMPOSE_HTTP_TIMEOUT=120
  printf '%s\n' '==> 启动核心栈(控制面 + PostgreSQL + egress + 备份)...'
  "${COMPOSE[@]}" up -d
  local i ready=0
  for ((i=0; i<30; i++)); do
    if curl -sf --connect-timeout 2 --max-time 2 "http://${MRRIGHT_LISTEN_ADDR}/api/version" >/dev/null 2>&1; then
      ready=1
      break
    fi
    if [ "$i" -lt 29 ]; then sleep 1; fi
  done
  if [ "$ready" != 1 ]; then
    printf '%s\n' '控制面健康检查超时; 容器可能仍在运行，请用 ./dev.sh logs 查看日志。' >&2
    return 1
  fi
  printf '\n%s\n' 'Mr.Right 已启动(全容器化):'
  printf '%s\n' '   控制台   http://localhost:8790' \
    '   控制面   容器 mrright-server (restart + healthcheck + 重启恢复)' \
    '   egress   容器 mr-egress (代理与控制面中继)' \
    '   日志     docker logs mrright-server · docker logs mr-egress'
  if [ "$DEMO" = 1 ]; then
    printf '%s\n' '   靶场     容器 mr-range (仅 internal 网络可达)' \
      '下一步: 打开控制台 → 初始化管理员 → 设置 LLM Key → 新建任务(scope=mr-range)'
  else
    printf '%s\n' '下一步: 打开控制台 → 初始化管理员 → 设置 LLM Key → 新建任务(scope=你的授权目标)' \
      '        需要演示靶场/跑回归评测: ./dev.sh up --demo'
  fi
}

down() {
  printf '%s\n' '==> 停止当前 compose 服务与已验证的 runner(保留容器、网络和卷)...'
  local stop_compose=(docker compose -f deploy/compose/docker-compose.yml --profile demo)
  export COMPOSE_HTTP_TIMEOUT=120
  # compose stop 仍解析必填变量; 惰性占位值仅供解析，不读取密钥，
  # stop 不创建/更新容器，因此不会改变正在运行的服务凭据。
  MRRIGHT_INTERNAL_TOKEN=unused-internal-for-stop MRRIGHT_EGRESS_TOKEN=unused-egress-for-stop \
    "${stop_compose[@]}" stop
  local listing id name extra verified
  local runners=()
  listing=$(docker ps --filter 'name=^/mrr-' --format '{{.ID}} {{.Names}}')
  while read -r id name extra; do
    case "$name" in
      mrr-*)
        case "$id" in
          ''|*[!0-9a-fA-F]*) printf '%s\n' 'runner 容器 ID 无效，拒绝停止。' >&2; return 1 ;;
        esac
        if [ -n "$extra" ]; then
          printf '%s\n' 'runner 容器信息无效，拒绝停止。' >&2
          return 1
        fi
        runners+=("$id")
        ;;
    esac
  done <<< "$listing"
  if [ "${#runners[@]}" -gt 0 ]; then
    # inspect 的完整 Env(含代理凭据)只存在 Python 内存中; Bash 仅捕获 ID。
    # 固定身份来自 server/sandbox.go 与沙箱镜像，不信任调用者环境覆盖。
    verified=$(python3 - "${runners[@]}" <<'PY'
import json
import re
import subprocess
import sys
import uuid


def is_runner(container):
    config = container.get("Config")
    settings = container.get("NetworkSettings")
    if not isinstance(config, dict) or not isinstance(settings, dict):
        return False
    networks = settings.get("Networks")
    if (config.get("Image") != "mrright-runner:latest"
            or config.get("Entrypoint") != ["/usr/local/bin/runner"]
            or not isinstance(networks, dict)
            or set(networks) != {"mrright-runner-net"}):
        return False
    env = config.get("Env")
    if not isinstance(env, list) or any(not isinstance(item, str) for item in env):
        return False
    values = {"MRRIGHT_TASK_ID": [], "MRRIGHT_SERVER": []}
    for item in env:
        name, separator, value = item.partition("=")
        if name in values:
            if not separator:
                return False
            values[name].append(value)
    if any(len(value) != 1 for value in values.values()):
        return False
    task_id = values["MRRIGHT_TASK_ID"][0]
    if not re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", task_id):
        return False
    uuid.UUID(task_id)
    return (container.get("Name") == "/mrr-" + task_id.replace("-", "")[:12]
            and values["MRRIGHT_SERVER"][0] == "http://egress:8792")


try:
    verified = []
    for candidate in sys.argv[1:]:
        result = subprocess.run(["docker", "inspect", "--type", "container", candidate],
                                check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                encoding="utf-8")
        containers = json.loads(result.stdout)
        if not isinstance(containers, list) or len(containers) != 1 or not isinstance(containers[0], dict):
            raise ValueError("invalid inspection")
        container = containers[0]
        container_id = container.get("Id")
        if (not isinstance(container_id, str) or not re.fullmatch(r"[0-9a-f]{64}", container_id)
                or not container_id.startswith(candidate.lower())):
            raise ValueError("invalid container ID")
        if is_runner(container):
            verified.append(container_id)
    if verified:
        print("\n".join(verified))
except subprocess.CalledProcessError as error:
    print("无法查询 runner 容器身份; 未停止候选容器。", file=sys.stderr)
    sys.exit(error.returncode if error.returncode > 0 else 1)
except (OSError, UnicodeError, ValueError):
    print("无法安全验证 runner 容器身份; 未停止候选容器。", file=sys.stderr)
    sys.exit(1)
PY
)
    runners=()
    while IFS= read -r id; do
      if [ -n "$id" ]; then runners+=("$id"); fi
    done <<< "$verified"
    if [ "${#runners[@]}" -gt 0 ]; then docker stop "${runners[@]}"; fi
  fi
  printf '%s\n' '已停止(容器与卷保留)'
}

case "$COMMAND" in
  up) up ;;
  down) down ;;
  build) build_images ;;
  logs) docker logs -f mrright-server ;;
  *) printf '%s\n' 'usage: ./dev.sh [up|down|build|logs] [--demo]' >&2; exit 1 ;;
esac
