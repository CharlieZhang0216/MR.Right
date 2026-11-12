#!/bin/bash
# Phase 1 对照实验: 重跑 demo-store(容器化靶场), 验证五项修复效果。
# 灰盒 goal(带账号) + max_rounds=5(给 planner 填覆盖空白的空间) + max_turns=12。
set -e
cd /Users/charlie/MR.Right
JAR=logs/cookie.txt; API=http://localhost:8790

echo "==> 登录"
curl -s -c $JAR -X POST $API/api/auth/login -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"mrright-demo-2026"}' >/dev/null

echo "==> 确认 LLM 配置(server 重启后从 DB 读取)"
curl -s -b $JAR $API/api/llm | python3 -c "import json,sys;d=json.load(sys.stdin);print('   model:',d.get('model'),'enabled:',d.get('enabled'))"

echo "==> 创建并启动 demo-store 任务"
RESP=$(curl -s -b $JAR -X POST $API/api/tasks -H 'Content-Type: application/json' -d '{
  "title":"Beauty-store Phase1 对照(五项修复后)",
  "goal":"这是一套零售门店管理系统(Node/Express+JWT)。测试账号: admin/admin123(管理员)、store_manager_demo/store123(店长,store_id=1)、deputy_manager_demo/store123(店长,store_id=2)。登录后系统性测试越权访问、写操作/数据篡改、角色提权、文件下载、密码重置、会话安全、信息泄露等业务逻辑漏洞,每个发现附真实可复现证据。",
  "scope":["demo-store:3008"],
  "budget":{"max_rounds":5,"workers":2,"max_turns":12},
  "start":true}')
echo "$RESP"
TID=$(echo "$RESP" | python3 -c "import json,sys;print(json.load(sys.stdin)['id'])")
echo "TASK_ID=$TID"
echo "$TID" > logs/phase1_beauty_taskid
