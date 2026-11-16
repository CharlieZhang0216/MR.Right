#!/bin/bash
# 调试: 单个已知路由为何返回 404。打印完整响应。
cd /Users/charlie/Mr.Right
TOK=$(docker exec mr-beauty node -e '
const http=require("http");
const d=JSON.stringify({username:"store_manager_demo",password:"store123"});
const req=http.request({host:"localhost",port:3008,path:"/auth/login",method:"POST",
  headers:{"Content-Type":"application/json","Content-Length":d.length}},res=>{
  let b="";res.on("data",c=>b+=c);res.on("end",()=>{try{console.log(JSON.parse(b).token||"")}catch(e){console.log("")}});});
req.end(d);' 2>/dev/null)
echo "token len=${#TOK}"
echo "token head: ${TOK:0:30}"
echo "token tail: ${TOK: -10}"
echo ""
echo "=== A. runner容器内 python urllib 单请求 GET /api/employees/schedule (带token) ==="
docker run --rm --network mrright-range-net -e TOK="$TOK" --entrypoint python3 mrright-runner:latest -c '
import os, urllib.request, urllib.error
tok=os.environ["TOK"]
print("token len in container:", len(tok))
for url in ["http://demo-store:3008/api/employees/schedule",
            "http://demo-store:3008/api/stores",
            "http://demo-store:3008/auth/reset-password"]:
    req=urllib.request.Request(url, headers={"Authorization":"Bearer "+tok})
    try:
        r=urllib.request.urlopen(req, timeout=5)
        print(f"  {url} -> {r.getcode()}")
    except urllib.error.HTTPError as e:
        print(f"  {url} -> HTTPError {e.code}")
    except Exception as e:
        print(f"  {url} -> {type(e).__name__}: {e}")
'
echo ""
echo "=== B. 对照: 靶机内 curl 直连同路由 ==="
docker exec mr-beauty sh -c "curl -s -o /dev/null -w '  schedule GET -> %{http_code}\n' -H 'Authorization: Bearer $TOK' http://localhost:3008/api/employees/schedule; curl -s -o /dev/null -w '  stores GET -> %{http_code}\n' -H 'Authorization: Bearer $TOK' http://localhost:3008/api/stores"