#!/bin/sh
# Mr.Right DB 恢复(ADR-015d): 把备份恢复到指定库。
# 用法(宿主):
#   docker exec -i mrright-backup sh /restore.sh <备份文件名> [目标库]
#   例: docker exec mrright-backup sh /restore.sh mrright-20261123T010000Z.dump mrright_restore_test
# 目标库不存在则创建; 恢复用 --clean --if-exists(幂等, 可重复演练)。
# ⚠️ 对生产库执行会覆盖现有数据 —— 恢复演练务必用独立目标库。
set -eu

file="${1:?usage: restore.sh <backup-file> [target-db]}"
target="${2:-mrright}"
path="/backups/$file"
[ -f "$path" ] || { echo "[restore] not found: $path"; exit 1; }

echo "[restore] $file -> db=$target"
# 目标库不存在则建(连 maintenance 库 postgres)
psql -h "$PGHOST" -U "$PGUSER" -d postgres -tAc \
  "SELECT 1 FROM pg_database WHERE datname='$target'" | grep -q 1 || \
  psql -h "$PGHOST" -U "$PGUSER" -d postgres -c "CREATE DATABASE \"$target\""

pg_restore -h "$PGHOST" -U "$PGUSER" -d "$target" --clean --if-exists --no-owner "$path"
echo "[restore] done. 核对计数:"
psql -h "$PGHOST" -U "$PGUSER" -d "$target" -c \
  "SELECT 'tasks' t, count(*) FROM tasks UNION ALL SELECT 'findings', count(*) FROM findings UNION ALL SELECT 'traffic', count(*) FROM traffic UNION ALL SELECT 'intents', count(*) FROM intents UNION ALL SELECT 'approvals', count(*) FROM approvals;"
