#!/bin/sh
# Mr.Right DB 备份: 独占写入私有暂存文件, TOC 校验后原子、无覆盖发布。
# 所有暂存文件和旧备份均保留; BACKUP_KEEP 仅为建议保留份数的提醒阈值。
# 环境变量: PGHOST/PGPORT/PGUSER/PGPASSWORD/PGDB,
# BACKUP_DIR (默认 /backups), BACKUP_INTERVAL (默认 86400; 0=一次),
# BACKUP_KEEP (默认 14; 正整数)。失败即非零退出, 由调用方决定重试。
set -eu
umask 077
LC_ALL=C
export LC_ALL

BACKUP_DIR="${BACKUP_DIR:-/backups}"
BACKUP_INTERVAL="${BACKUP_INTERVAL:-86400}"
BACKUP_KEEP="${BACKUP_KEEP:-14}"
PGDB="${PGDB:-mrright}"
: "${PGHOST:?PGHOST is required}" "${PGUSER:?PGUSER is required}"

for value in "$BACKUP_INTERVAL" "$BACKUP_KEEP"; do
  case "$value" in
    ''|*[!0-9]*)
      printf '%s\n' '[backup] interval and keep must be decimal integers' >&2
      exit 1
      ;;
  esac
done
if [ "${#BACKUP_INTERVAL}" -gt 9 ] || [ "${#BACKUP_KEEP}" -gt 9 ] ||
   [ "$BACKUP_KEEP" -eq 0 ]; then
  printf '%s\n' '[backup] interval must be 0..999999999; keep must be 1..999999999' >&2
  exit 1
fi
case "$BACKUP_DIR" in
  /*) ;;
  *) BACKUP_DIR="$PWD/$BACKUP_DIR" ;;
esac
mkdir -p "$BACKUP_DIR"
BACKUP_DIR=$(CDPATH= cd "$BACKUP_DIR" && pwd -P)

backup_once() {
  if ! ts=$(date -u +%Y%m%dT%H%M%SZ); then
    printf '%s\n' '[backup] could not obtain timestamp' >&2
    return 1
  fi
  # 私有目录提供唯一命名空间; 成功或失败均不移除暂存内容。
  if ! staging=$(mktemp -d "$BACKUP_DIR/.mrright-$ts.XXXXXXXX"); then
    printf '%s\n' '[backup] could not create exclusive staging directory' >&2
    return 1
  fi
  name="mrright-$ts-${staging##*.}.dump"
  tmp="$staging/$name"
  out="$BACKUP_DIR/$name"
  printf '[backup] %s start -> %s\n' "$ts" "$out"
  # noclobber 独占打开新文件; 显式检查每一步, 不依赖 || 上下文中的 set -e。
  if ! (set -C; pg_dump -w -h "$PGHOST" -p "${PGPORT:-5432}" \
      -U "$PGUSER" -Fc "$PGDB" > "$tmp"); then
    printf '[backup] dump failed; unpublished staging retained: %s\n' "$tmp" >&2
    return 1
  fi
  if ! pg_restore --list "$tmp" >/dev/null; then
    printf '[backup] TOC validation failed; unpublished staging retained: %s\n' "$tmp" >&2
    return 1
  fi
  # 同文件系统硬链接是原子发布, 不使用覆盖选项。目标为目录, 链接名取源 basename;
  # 即使同名文件/目录/符号链接已存在也失败, 不会写入该目录或覆盖文件。
  if ! ln "$tmp" "$BACKUP_DIR/"; then
    printf '[backup] publication failed; unpublished staging retained: %s\n' "$tmp" >&2
    return 1
  fi
  printf '[backup] ok (TOC verified): %s; staging retained: %s\n' "$out" "$tmp"
  count=0
  for archive in "$BACKUP_DIR"/mrright-*.dump; do
    [ -f "$archive" ] || continue
    count=$((count + 1))
  done
  if [ "$count" -gt "$BACKUP_KEEP" ]; then
    printf '[backup] advisory: %s backups exceed suggested retention count %s; all backups retained\n' \
      "$count" "$BACKUP_KEEP"
  fi
}

printf '[backup] interval=%ss suggested_keep=%s dir=%s\n' \
  "$BACKUP_INTERVAL" "$BACKUP_KEEP" "$BACKUP_DIR"
while :; do
  if ! backup_once; then
    printf '%s\n' '[backup] FAILED; existing backups and staging retained' >&2
    exit 1
  fi
  [ "$BACKUP_INTERVAL" -eq 0 ] && break
  sleep "$BACKUP_INTERVAL"
done
