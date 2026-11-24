#!/bin/sh
# Mr.Right DB 恢复演练: 仅恢复到显式指定、尚不存在的新测试库。
# 用法: sh restore.sh <backup-basename.dump> <mrr_restore_test_SUFFIX>
# 目标名仅允许 ASCII 字母/数字/下划线, 最长 63 字节, 后缀非空。
# BACKUP_DIR 默认 /backups; 连接参数使用 PGHOST/PGPORT/PGUSER/PGPASSWORD。
# 恢复失败保留新建数据库, 非零退出; 不回退到生产库。
set -eu
umask 077
LC_ALL=C
export LC_ALL

fail() {
  printf '[restore] %s\n' "$*" >&2
  exit 1
}

[ "$#" -eq 2 ] || fail 'usage: restore.sh <backup-basename.dump> <mrr_restore_test_SUFFIX>'
file="$1"
target="$2"
case "$file" in
  ''|*[!A-Za-z0-9._-]*|[!A-Za-z0-9]*) fail 'backup must be a plain ASCII basename ending in .dump' ;;
esac
case "$file" in
  *.dump) ;;
  *) fail 'backup must end in .dump' ;;
esac
[ "${#file}" -le 255 ] || fail 'backup basename is too long'
case "$target" in
  mrr_restore_test_?*) ;;
  *) fail 'target must be an explicit new mrr_restore_test_SUFFIX database' ;;
esac
case "$target" in
  *[!A-Za-z0-9_]*) fail 'target may contain only ASCII letters, digits and underscores' ;;
esac
[ "${#target}" -le 63 ] || fail 'target exceeds the PostgreSQL identifier length limit'

BACKUP_DIR="${BACKUP_DIR:-/backups}"
case "$BACKUP_DIR" in
  /*) ;;
  *) BACKUP_DIR="$PWD/$BACKUP_DIR" ;;
esac
[ -d "$BACKUP_DIR" ] || fail 'backup directory does not exist'
if ! BACKUP_DIR=$(CDPATH= cd "$BACKUP_DIR" && pwd -P); then
  fail 'cannot resolve backup directory'
fi
path="$BACKUP_DIR/$file"
[ ! -L "$path" ] || fail 'symlink backups are not accepted'
[ -f "$path" ] && [ -r "$path" ] && [ -s "$path" ] || fail 'backup must be a readable, nonempty regular file'
if ! pg_restore --list "$path" >/dev/null; then
  fail 'backup TOC validation failed; no database created'
fi
: "${PGHOST:?PGHOST is required}" "${PGUSER:?PGUSER is required}"

# 名称已严格限定 ASCII 且无引号, 可安全用于此只读查询。
# 禁用 psqlrc, 遇 SQL/连接错误立即失败, 不把查询失败误判为数据库不存在。
if ! exists=$(psql -X -w -h "$PGHOST" -p "${PGPORT:-5432}" -U "$PGUSER" \
    -d postgres -v ON_ERROR_STOP=1 -tAc \
    "SELECT 1 FROM pg_database WHERE datname = '$target';"); then
  fail 'maintenance connection or existence query failed; no database created'
fi
case "$exists" in
  '') ;;
  1) fail 'target database already exists; refusing to restore' ;;
  *) fail 'unexpected existence query result; refusing to restore' ;;
esac

# createdb 正确引用 identifier; 并发创建导致失败时同样拒绝继续恢复。
if ! createdb -w -h "$PGHOST" -p "${PGPORT:-5432}" -U "$PGUSER" \
    --maintenance-db=postgres --template=template0 -- "$target"; then
  fail 'creation failed; refusing to restore; any existing database retained'
fi
if ! connected=$(psql -X -w -h "$PGHOST" -p "${PGPORT:-5432}" -U "$PGUSER" \
    -d "$target" -v ON_ERROR_STOP=1 -tAc 'SELECT 1;'); then
  fail 'new database connection failed; new database retained'
fi
[ "$connected" = 1 ] || fail 'unexpected connection check result; new database retained'
printf '[restore] %s -> new db=%s\n' "$file" "$target"
if ! pg_restore -w -h "$PGHOST" -p "${PGPORT:-5432}" -U "$PGUSER" \
    -d "$target" --exit-on-error --no-owner "$path"; then
  fail 'restore failed; new database retained for inspection'
fi
printf '[restore] done: %s (source backup retained)\n' "$target"
