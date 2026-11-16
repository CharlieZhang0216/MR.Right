#!/bin/bash
# E2E 冒烟: 初始化→登录→配置LLM→建任务→轮询观察。
# 敏感凭据(LLM key)在运行时从 ~/.workbuddy/models.json 读取, 不写死在脚本里。
cd /Users/charlie/Mr.Right
API=http://localhost:8790
JAR=logs/cookie.txt
PASS="mrright-demo-2026"

echo "=== 1. 登录(或初始化) ==="
LOGIN=$(curl -s -c $JAR -X POST $API/api/auth/login -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"$PASS\"}")
if echo "$LOGIN" | grep -q error; then
  curl -s -c $JAR -X POST $API/api/auth/init -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$PASS\"}" >/dev/null
  LOGIN=$(curl -s -c $JAR -X POST $API/api/auth/login -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$PASS\"}")
fi
echo "login: $(echo $LOGIN | head -c 40)..."

echo "=== 2. 配置 LLM (deepseek-chat, key 运行时读取) ==="
DS_KEY=$(python3 -c "import json,os;d=json.load(open(os.path.expanduser('~/.workbuddy/models.json')));a=d if isinstance(d,list) else d.get('models',d);print(next(x['apiKey'] for x in a if isinstance(x,dict) and x.get('id')=='deepseek-v4-flash'))")
curl -s -b $JAR -X PUT $API/api/llm -H 'Content-Type: application/json' \
  -d "{\"base_url\":\"https://api.deepseek.com/v1\",\"model\":\"deepseek-chat\",\"api_key\":\"$DS_KEY\"}" >/dev/null
echo "llm config: $(curl -s -b $JAR $API/api/llm)"

echo "=== 3. 拦截规则 seed 数量 ==="
curl -s -b $JAR $API/api/rules | python3 -c "import json,sys;r=json.load(sys.stdin);print(len(r),'条规则');[print('  -',x['name'],'→',x['action']) for x in r[:4]]"

echo "=== 4. stats ==="
curl -s -b $JAR $API/api/stats
echo ""
