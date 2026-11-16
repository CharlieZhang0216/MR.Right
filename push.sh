#!/bin/bash
# 推送到 GitHub 私有仓库。
# token 从 .git/gh_token 读取(位于 .git 内, 永不被提交/推送)。
# 用法: ./push.sh [branch]   默认 main
set -e
REPO_DIR="$(cd "$(dirname "$0")" && pwd)"
TOKEN=$(cat "$REPO_DIR/.git/gh_token" 2>/dev/null)
if [ -z "$TOKEN" ]; then echo "no token in .git/gh_token"; exit 1; fi
USER="CharlieZhang0216"
URL="https://${USER}:${TOKEN}@github.com/${USER}/Mr.Right.git"
git -C "$REPO_DIR" push "$URL" "${@:-main}"
