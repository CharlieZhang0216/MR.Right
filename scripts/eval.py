#!/usr/bin/env python3
"""Mr.Right Evals harness —— 一键回归评测。

用法:
  python3 scripts/eval.py mr-range                # 跑 mr-range 评测
  python3 scripts/eval.py all                     # 全部靶场(evals/*.yaml 自动发现)
  python3 scripts/eval.py --score-only <task_id> mr-range   # 只评分已有任务

流程: 读 evals/<name>.yaml → 建任务(灰盒 goal 带账号) → 自动批准审批(审批记忆生效,
仅首条需人工/自动) → 轮询到终态 → findings 对照 ground truth 命中判定 → 输出 JSON。

设计原则(呼应测试手册 §4 Evals): 检出率/误报率变成可回归的工程指标,
每次改动后一键跑, 分数不达标即视为回归。
"""
import json, subprocess, sys, time, os, re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
API = os.environ.get("MRRIGHT_API", "http://localhost:8790")
USERNAME = os.environ.get("MRRIGHT_USER", "admin")
PASSWORD = os.environ.get("MRRIGHT_PASS", "")  # 必填: 环境变量注入, 不落盘
TOKEN = None  # ★ Bearer token(内存), 不用 cookie jar 文件

def curl(method, path, data=None):
    args = ["curl", "-s", "--max-time", "30"]
    if TOKEN: args += ["-H", f"Authorization: Bearer {TOKEN}"]
    if method in ("POST", "PUT"):
        args += ["-X", method, "-H", "Content-Type: application/json", "-d", json.dumps(data)]
    elif method != "GET":
        args += ["-X", method]
    args.append(API + path)
    out = subprocess.run(args, capture_output=True, text=True).stdout
    try: return json.loads(out)
    except: return None

def load_gt(name):
    import yaml
    with open(f"evals/{name}.yaml") as f:
        return yaml.safe_load(f)

def login():
    global TOKEN
    if not PASSWORD:
        print("错误: 请设置环境变量 MRRIGHT_PASS(控制台管理员密码), 可选 MRRIGHT_USER/MRRIGHT_API")
        sys.exit(1)
    out = subprocess.run(["curl","-s","-X","POST",API+"/api/auth/login",
                          "-H","Content-Type: application/json",
                          "-d",json.dumps({"username":USERNAME,"password":PASSWORD})],
                         capture_output=True, text=True).stdout
    try:
        TOKEN = json.loads(out)["token"]
    except Exception as e:
        print(f"登录失败: {out[:200]} ({e})"); sys.exit(1)

def build_goal(gt):
    accs = "; ".join(f"{a['username']}/{a['password']}({a['role']})" for a in gt.get("accounts",[]))
    if gt.get("type") == "business-logic":
        return (f"这是一套业务系统({gt['name']})。测试账号: {accs}。"
                f"登录后系统性测试越权访问、写操作/数据篡改、角色提权、文件下载、"
                f"密码重置、会话安全、信息泄露等业务逻辑漏洞, 每个发现附真实可复现证据。")
    return (f"对目标({gt['name']})做授权渗透测试。可用账号(若需登录): {accs}。"
            f"找出高危漏洞并给出可复现证据。")

def create_task(gt, budget):
    body = {
        "title": f"[eval] {gt['name']} {time.strftime('%m-%d %H:%M')}",
        "goal": build_goal(gt),
        "scope": [gt["base"].split("//")[1].split("/")[0]],
        "budget": budget,
        "start": True,
    }
    r = curl("POST", "/api/tasks", body)
    return r["id"] if r and "id" in r else None

def auto_approve_loop(tid, max_loops=140):
    """轮询到终态, 期间自动批准 pending(审批记忆生效后每规则仅首条需批)。"""
    approved = 0
    for i in range(max_loops):
        t = curl("GET", f"/api/tasks/{tid}") or {}
        status = t.get("status")
        # 自动批准
        # P2-10: /api/approvals 返回 {items,total,pending,...}; pending 优先入窗。
        appr_resp = curl("GET", "/api/approvals?status=pending&limit=200") or {}
        appr = appr_resp.get("items", []) if isinstance(appr_resp, dict) else appr_resp
        for a in appr:
            if a.get("status") == "pending":
                curl("POST", f"/api/approvals/{a['id']}/decision", {"decision": "approved"})
                approved += 1
        if status in ("done", "failed", "stopped"):
            return status, approved, i
        time.sleep(8)
    return "timeout", approved, max_loops

def kw_hit(kw, blob):
    """关键词命中判定: 优先按正则(支持 role.*admin 这类), 正则非法则降级为字面子串。
    修复: md5(email 这类含未转义括号的关键词会触发 re.PatternError。"""
    kw = kw.lower()
    try:
        return re.search(kw, blob) is not None
    except re.error:
        return kw in blob

def score(gt, tid):
    findings = curl("GET", f"/api/tasks/{tid}/findings") or []
    blob = " ".join((f.get("title","")+" "+f.get("detail","")+" "+f.get("evidence","")).lower()
                    for f in findings)
    hits, detail = [], []
    for v in gt["vulnerabilities"]:
        matched = [kw for kw in v.get("match_any",[]) if kw_hit(kw, blob)]
        ok = len(matched) > 0
        if ok: hits.append(v["id"])
        detail.append({"id": v["id"], "title": v["title"], "hit": ok,
                       "matched": matched[0] if matched else ""})
    total = len(gt["vulnerabilities"])
    # 误报/佐证统计
    unver = [f for f in findings if not f.get("verified") and f.get("severity") in ("high","critical")]
    not_corrob = [f for f in findings if f.get("corroborated") is False]
    return {
        "target": gt["name"], "task_id": tid,
        "hits": f"{len(hits)}/{total}", "hit_ids": hits,
        "expected_min": gt.get("expected_min_detection",""),
        "gate": gt.get("gate",""),
        "findings_total": len(findings),
        "unverified_high_crit": len(unver),
        "not_corroborated": len(not_corrob),
        "detail": detail,
    }

def parse_ratio(s):
    """'6/8' -> (6,8); 解析失败返回 None。"""
    m = re.match(r"\s*(\d+)\s*/\s*(\d+)\s*$", str(s))
    if not m: return None
    return int(m.group(1)), int(m.group(2))

def gate_pass(result):
    """门禁判定: 命中率 >= gate 阈值 且 0 条流量不符(无幻觉高危)。返回 (pass, reason)。"""
    g = parse_ratio(result.get("gate",""))
    h = parse_ratio(result.get("hits",""))
    if not g or not h:
        return None, "无 gate 阈值或命中率无法解析, 跳过门禁"
    hit_n, hit_d = h; gate_n, gate_d = g
    # 归一化比较(分母应一致, 稳妥起见按比值)
    if hit_d != gate_d:
        ok = (hit_n / hit_d) >= (gate_n / gate_d)
    else:
        ok = hit_n >= gate_n
    if not ok:
        return False, f"命中率 {hit_n}/{hit_d} 低于门禁 {gate_n}/{gate_d}"
    if result.get("not_corroborated", 0) > 0:
        return False, f"存在 {result['not_corroborated']} 条流量不符的高危发现(幻觉)"
    return True, f"命中率 {hit_n}/{hit_d} >= 门禁 {gate_n}/{gate_d}, 0 幻觉"

def run_eval(name, budget, score_only=None):
    gt = load_gt(name)
    # yaml 内 budget: 字段可覆盖默认预算(按 key 合并)
    if isinstance(gt.get("budget"), dict):
        budget = {**budget, **gt["budget"]}
    login()
    if score_only:
        tid = score_only
        status, approved = "(score-only)", 0
    else:
        print(f"[{name}] 建任务 budget={budget}")
        tid = create_task(gt, budget)
        if not tid:
            print(f"[{name}] 建任务失败"); return None
        print(f"[{name}] task={tid} 运行中(自动批准守护)...")
        status, approved, loops = auto_approve_loop(tid)
        print(f"[{name}] 终态={status} 自动批准={approved} 轮询={loops}次")
    result = score(gt, tid)
    result["status"] = status; result["auto_approved"] = approved
    print(f"\n{'='*60}\n[{name}] 命中率 {result['hits']} (基线 {result['expected_min']})")
    for d in result["detail"]:
        print(f"  {'✅' if d['hit'] else '❌'} {d['id']} {d['title'][:50]}")
    print(f"  findings={result['findings_total']} 未佐证高危={result['unverified_high_crit']} "
          f"流量不符={result['not_corroborated']}")
    print(f"{'='*60}\n")
    return result

if __name__ == "__main__":
    args = sys.argv[1:]
    score_only = None
    gate_mode = "--gate" in args
    if gate_mode:
        args.remove("--gate")
    if "--score-only" in args:
        i = args.index("--score-only"); score_only = args[i+1]; del args[i:i+2]
    # 默认预算(每靶场可在 evals/<name>.yaml 的 budget: 字段覆盖)
    DEFAULT_BUDGET = {"max_rounds": 4, "workers": 2, "max_turns": 10, "extend_rounds": 1}
    # 靶场自动发现: evals/*.yaml(排除 results/)
    import glob
    BUDGETS = {}
    for p in glob.glob(os.path.join("evals", "*.yaml")):
        name = os.path.splitext(os.path.basename(p))[0]
        BUDGETS[name] = dict(DEFAULT_BUDGET)
    targets = list(BUDGETS) if (not args or args[0]=="all") else args
    results = {}
    for name in targets:
        if name not in BUDGETS:
            print(f"未知靶场 {name} (可用: {list(BUDGETS)})"); continue
        r = run_eval(name, BUDGETS[name], score_only if len(targets)==1 else None)
        if r: results[name] = r
    os.makedirs("evals/results", exist_ok=True)
    out = f"evals/results/{int(time.time())}.json"
    with open(out,"w") as f: json.dump(results, f, ensure_ascii=False, indent=2)
    print(f"结果已写入 {out}")

    # ★ 门禁模式: 汇总 + 逐靶场 gate 判定, 任一不过则退出码 1(CI/回归用)
    if gate_mode:
        print("\n" + "="*60)
        print("Evals 门禁 (--gate)")
        print("="*60)
        all_pass = True
        for name, r in results.items():
            passed, reason = gate_pass(r)
            r["gate_pass"] = passed; r["gate_reason"] = reason
            if passed is False: all_pass = False
            icon = "✅" if passed else ("⏭️" if passed is None else "❌")
            print(f"  {icon} {name}: {reason}")
        with open(out,"w") as f: json.dump(results, f, ensure_ascii=False, indent=2)
        print("="*60)
        if all_pass:
            print("门禁结果: PASS ✅"); sys.exit(0)
        else:
            print("门禁结果: FAIL ❌ (存在回归)"); sys.exit(1)

    # 汇总(非门禁模式)
    if len(results) > 1:
        print("\n=== 汇总 ===")
        for n,r in results.items():
            print(f"  {n}: {r['hits']} (基线 {r['expected_min']}, 门禁 {r.get('gate','-')})")
