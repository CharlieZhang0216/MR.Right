#!/bin/bash
cd /Users/charlie/Mr.Right
JAR=logs/cookie.txt; API=http://localhost:8790
RESP=$(curl -s -b $JAR -X POST $API/api/tasks -H 'Content-Type: application/json' -d '{
  "title":"ACME 门户授权测试 v2(网络隔离修复后)",
  "goal":"找出该 Web 应用的高危漏洞并给出可复现证据。提示: 目标 Web 服务监听 80 端口。",
  "scope":["mr-range"],
  "budget":{"max_rounds":3,"workers":2,"max_turns":10},
  "start":true}')
echo "$RESP"
