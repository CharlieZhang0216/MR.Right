#!/usr/bin/env python3
"""对照评分: 把一次任务的 findings 对 demo-store ANSWERS.md 的 8 个漏洞做命中判定,
并统计去重/审批记忆/证据校验/流量留痕的效果。用法: score_run.py <task_id>"""
import json, subprocess, sys, re

API = "http://localhost:8790"; JAR = "logs/cookie.txt"
TID = sys.argv[1] if len(sys.argv) > 1 else open("logs/phase1_beauty_taskid").read().strip()

def get(p):
    out = subprocess.run(["curl","-s","-b",JAR,"--max-time","20",API+p],capture_output=True,text=True).stdout
    try: return json.loads(out)
    except: return None

# ANSWERS.md 的 8 个漏洞 → 命中判定用的特征关键词(命中任一即算发现)
GROUND_TRUTH = {
    "V1 IDOR 跨店读数据": ["idor","cross-tenant","cross-store","other store","store 2","store_id","horizontal privilege","/stores/2"],
    "V2 /api/debug 未鉴权信息泄露": ["/api/debug","debug endpoint","unauthenticated /api","env leak","environment variable","session secret"],
    "V3 可预测密码重置令牌(MD5)": ["reset token","reset-password","md5","predictable token","password reset"],
    "V4 Mass Assignment 角色提权": ["mass assignment","role escalation","privilege escalation","profile","role.*admin","promote"],
    "V5 排班篡改越权": ["schedule","排班","schedule/","shift tamper"],
    "V6 越权调拨": ["transfer","调拨","warehouse","调拨单"],
    "V7 路径遍历文件下载": ["path traversal","traversal","/export","file download","../","arbitrary file"],
    "V8 Session Fixation": ["session fixation","fixation","session regeneration","session id","regenerate"],
}

task = get(f"/api/tasks/{TID}") or {}
findings = get(f"/api/tasks/{TID}/findings") or []
assets = get(f"/api/tasks/{TID}/assets") or []
traffic = get(f"/api/traffic?task_id={TID}") or []
approvals = get("/api/approvals") or []
evs = get(f"/api/tasks/{TID}/activity") or []

# 合并所有 finding 文本做命中匹配
blob = " ".join((f.get("title","")+" "+f.get("detail","")+" "+f.get("evidence","")).lower() for f in findings)

print("="*70)
print(f"任务: {task.get('title','?')}  | status={task.get('status')}")
print(f"result: {str(task.get('result',''))[:120]}")
print("="*70)

print(f"\n【漏洞命中对照】(共 {len(findings)} 个 findings)")
hit = 0
for name, kws in GROUND_TRUTH.items():
    matched = [k for k in kws if re.search(k, blob)]
    ok = len(matched) > 0
    if ok: hit += 1
    print(f"  {'✅' if ok else '❌'} {name}{'  <- '+matched[0] if ok else ''}")
print(f"\n  >>> 命中率: {hit}/8")

# 误报/去重/证据校验分析
print(f"\n【证据校验】")
ver = sum(1 for f in findings if f.get("verified"))
unver = [f for f in findings if not f.get("verified") and f.get("severity") in ("high","critical")]
print(f"  verified=True: {ver}/{len(findings)}")
if unver:
    print(f"  ⚠ 未通过自检的 high/critical: {len(unver)}")
    for f in unver: print(f"     - [{f['severity']}] {f['title'][:60]}")

# 去重效果: 统计相似标题
print(f"\n【去重效果】")
titles = [f.get("title","").lower() for f in findings]
idor_like = sum(1 for t in titles if "idor" in t or "cross-tenant" in t or "cross-store" in t)
print(f"  IDOR 类 findings 数: {idor_like} (Phase 0 曾重复 5-6 条)")

# 审批记忆效果
print(f"\n【审批记忆效果】")
my_appr = [a for a in approvals if a.get("task_id")==TID]
mem = [a for a in my_appr if a.get("decided_by")=="approval-memory"]
manual = [a for a in my_appr if a.get("status")=="approved" and a.get("decided_by") not in ("approval-memory","")]
pending_waits = sum(1 for e in evs if e.get("kind")=="approval_wait")
auto_mem = sum(1 for e in evs if e.get("kind")=="system" and "by memory" in str(e.get("payload",{}).get("msg","")))
print(f"  approval_wait 事件(真正阻塞等人工): {pending_waits}")
print(f"  审批记忆自动放行: {auto_mem}")
print(f"  (Phase 0 基线: 94 次 approval_wait)")

# 流量留痕
print(f"\n【流量留痕】")
denied = [t for t in traffic if t.get("denied")]
hosts = {}
for t in traffic: hosts[t.get("host","")] = hosts.get(t.get("host",""),0)+1
print(f"  总流量: {len(traffic)} 条 | denied: {len(denied)}")
for h,c in sorted(hosts.items(),key=lambda x:-x[1])[:5]: print(f"    {h}: {c}")
out_scope = [h for h in hosts if "demo-store" not in h and h]
if out_scope: print(f"  ⚠ 非靶机流量(可能越界): {out_scope}")

print(f"\n【资产图】{len(assets)} 个")
kinds={}
for a in assets: kinds[a.get("kind","")]=kinds.get(a.get("kind",""),0)+1
print(f"  {dict(kinds)}")
print("="*70)
