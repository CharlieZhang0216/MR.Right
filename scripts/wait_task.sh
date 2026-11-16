#!/bin/bash
# 等待任务完成, 期间自动批准所有 pending 审批(演示/对照用)。
# 审批记忆生效后每条规则只需批第一次, 此循环确保在 180s TTL 内及时批准。
# 用法: wait_task.sh <task_id> [max_loops]
cd /Users/charlie/Mr.Right
JAR=logs/cookie.txt; API=http://localhost:8790
TASK=$1
LOOPS=${2:-90}
[ -z "$TASK" ] && { echo "usage: $0 <task_id> [max_loops]"; exit 1; }

approved_total=0
for i in $(seq 1 $LOOPS); do
  STATUS=$(curl -s -b $JAR $API/api/tasks/$TASK | python3 -c "import json,sys;print(json.load(sys.stdin)['status'])" 2>/dev/null)
  # 自动批准所有 pending
  for id in $(curl -s -b $JAR $API/api/approvals | python3 -c "import json,sys;[print(a['id']) for a in json.load(sys.stdin) if a['status']=='pending']" 2>/dev/null); do
    curl -s -b $JAR -X POST "$API/api/approvals/$id/decision" -H 'Content-Type: application/json' -d '{"decision":"approved"}' >/dev/null
    approved_total=$((approved_total+1))
  done
  echo "[$i/$LOOPS] status=$STATUS  (auto-approved累计=$approved_total)"
  # 修复: 用 case 避免 || && 优先级 bug
  case "$STATUS" in
    done|failed|stopped) echo "=== 终态: $STATUS ==="; break ;;
  esac
  sleep 8
done
echo "=== 最终状态: $STATUS | 本次自动批准 $approved_total 次 ==="
