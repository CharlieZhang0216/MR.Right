#!/bin/bash
# 等待任务完成, 期间自动批准所有审批请求(演示用)。
cd /Users/charlie/MR.Right
JAR=logs/cookie.txt; API=http://localhost:8790
TASK=$1
[ -z "$TASK" ] && { echo "usage: $0 <task_id>"; exit 1; }

for i in $(seq 1 40); do
  STATUS=$(curl -s -b $JAR $API/api/tasks/$TASK | python3 -c "import json,sys;print(json.load(sys.stdin)['status'])" 2>/dev/null)
  # 自动批准 pending
  for id in $(curl -s -b $JAR $API/api/approvals | python3 -c "import json,sys;[print(a['id']) for a in json.load(sys.stdin) if a['status']=='pending']" 2>/dev/null); do
    curl -s -b $JAR -X POST "$API/api/approvals/$id/decision" -H 'Content-Type: application/json' -d '{"decision":"approved"}' >/dev/null
    echo "  [auto-approved $id]"
  done
  echo "[$i] status=$STATUS"
  [ "$STATUS" = "done" ] || [ "$STATUS" = "failed" ] || [ "$STATUS" = "stopped" ] && break
  sleep 10
done
echo "=== 最终状态: $STATUS ==="
