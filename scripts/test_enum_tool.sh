#!/bin/bash
# 本地验证 enum-endpoints 工具: 能否发现 demo-store 的隐蔽端点(V3 reset-password / V5 schedule)。
# 在 runner 镜像内跑(有 python3), 挂 range-net 经真实网络路径访问靶机。
set -e
cd /Users/charlie/MR.Right

echo "=== 1. 在靶机内用 node 取一个合法 token ==="
TOK=$(docker exec mr-beauty node -e '
const http=require("http");
const d=JSON.stringify({username:"store_manager_demo",password:"store123"});
const req=http.request({host:"localhost",port:3008,path:"/auth/login",method:"POST",
  headers:{"Content-Type":"application/json","Content-Length":d.length}},res=>{
  let b="";res.on("data",c=>b+=c);res.on("end",()=>{try{console.log(JSON.parse(b).token||"")}catch(e){console.log("")}});});
req.end(d);' 2>/dev/null)
echo "token len=${#TOK}"
if [ ${#TOK} -lt 20 ]; then echo "!! token 获取失败, 中止"; exit 1; fi

echo ""
echo "=== 2. runner 容器内跑枚举(模拟真实沙箱: runner-net + egress 代理) ==="
# 真实沙箱路径: runner 在 mrright-runner-net, 出网强制经 HTTP_PROXY=egress:8791,
# egress 双挂 range-net 才能解析 demo-store。工具用 urllib(遵循环境代理), 故必须
# 显式设 HTTP_PROXY 指向 egress —— 否则会继承宿主 docker config 的 127.0.0.1:7890 死代理。
# 注意: 挂载名不能用 enum.py(会遮蔽 Python 标准库 enum 模块导致循环导入)。
docker run --rm --network mrright-runner-net \
  -e HTTP_PROXY=http://egress:8791 -e http_proxy=http://egress:8791 \
  -e HTTPS_PROXY=http://egress:8791 -e https_proxy=http://egress:8791 \
  -v "$PWD/sandbox/tools/enum-endpoints.py:/tmp/tool.py:ro" \
  -v "$PWD/sandbox/tools/endpoints.txt:/tmp/wl.txt:ro" \
  --entrypoint python3 mrright-runner:latest /tmp/tool.py \
  --base http://demo-store:3008 --prefix /auth --prefix /api/employees \
  --wordlist /tmp/wl.txt --token "$TOK" \
  --timeout 6 --concurrency 6 --max-requests 500 2>&1

echo ""
echo "=== 3. 关键断言: 是否发现 reset-password(V3) 与 schedule(V5) ==="
