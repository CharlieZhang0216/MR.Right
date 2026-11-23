#!/bin/sh
# Mr.Right DB 定时备份(ADR-015d): pg_dump 自定义格式(-Fc, 可并行恢复/选择性恢复)
# + 保留策略 + 完整性自检。由 compose backup 服务循环调度, 也可手动执行一次。
#
# 环境变量:
#   PGHOST/PGPORT/PGUSER/PGPASSWORD/PGDB  连接参数(compose 注入)
#   BACKUP_DIR       备份目录(默认 /backups, compose 卷挂载)
#   BACKUP_INTERVAL  循环间隔秒(默认 86400=每日; 0=只跑一次)
#   BACKUP_KEEP      保留份数(默认 14)
set -eu

BACKUP_DIR="${BACKUP_DIR:-/backups}"
BACKUP_INTERVAL="${BACKUP_INTERVAL:-86400}"
BACKUP_KEEP="${BACKUP_KEEP:-14}"
PGDB="${PGDB:-mrright}"
mkdir -p "$BACKUP_DIR"

backup_once() {
  ts=$(date -u +%Y%m%dT%H%M%SZ)
  out="$BACKUP_DIR/mrright-$ts.dump"
  tmp="$out.tmp"
  echo "[backup] $ts start -> $out"
  # -Fc: 自定义格式, pg_restore 可并行/按表恢复; 先写 .tmp 成功后改名(半成品不可见)
  pg_dump -h "$PGHOST" -p "${PGPORT:-5432}" -U "$PGUSER" -Fc -f "$tmp" "$PGDB"
  mv "$tmp" "$out"
  # 完整性自检: pg_restore --list 能读出 TOC 才算有效备份
  pg_restore --list "$out" >/dev/null
  size=$(wc -c < "$out" | tr -d ' ')
  echo "[backup] $ts ok ($size bytes, TOC verified)"
  # 保留策略: 只保留最新 BACKUP_KEEP 份(按文件名时间序), 其余删除
  ls -1 "$BACKUP_DIR"/mrright-*.dump 2>/dev/null | sort | head -n -"$BACKUP_KEEP" | while read -r old; do
    echo "[backup] prune $old"
    rm -f "$old"
  done
}

if [ "$BACKUP_INTERVAL" = "0" ]; then
  backup_once
  exit 0
fi

echo "[backup] scheduler started: interval=${BACKUP_INTERVAL}s keep=$BACKUP_KEEP dir=$BACKUP_DIR"
while :; do
  backup_once || echo "[backup] FAILED (will retry next cycle)"
  sleep "$BACKUP_INTERVAL"
done
