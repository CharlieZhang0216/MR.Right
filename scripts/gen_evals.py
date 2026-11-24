#!/usr/bin/env python3
"""从靶机仓库的 ANSWERS.md + README.md 自动生成 Evals ground truth YAML。

解析规则:
- ANSWERS.md 中 '## Vx: 标题' 分段, 提取 类型/位置/根因
- README.md 中提取默认账号表与端口(server.js 的 process.env.PORT)
- match_any: 漏洞类型中文→英文特征词映射 + 端点路径词, 供 eval.py 对英文 findings 做命中判定

用法: python3 scripts/gen_evals.py <repo_dir> <name> <port> [类型]
自定义清单含目标账号，默认被 Git 忽略；仅处理自己有权访问的本地靶场材料。
输出独占创建，不覆盖已有清单。match_any 只是启发式 ground truth，需人工校对。
"""
import argparse
import re, sys, os, json
from pathlib import Path

# 漏洞类型(中文关键词) → 英文 match_any 特征词
TYPE_KW = {
    "IDOR": ["idor", "insecure direct object", "cross-store", "cross-tenant", "other users?", "越权查看", "any (customer|order|user|student|address|batch)"],
    "Mass Assignment": ["mass assignment", "role escalation", "privilege escalation", "批量赋值", "role.*admin", "field whitelist"],
    "批量赋值": ["mass assignment", "role escalation", "privilege escalation", "role.*admin"],
    "信息泄露": ["information disclosure", "info disclosure", "leak", "expose", "disclosure", "泄露"],
    "敏感信息泄露": ["information disclosure", "api key", "secret", "leak", "expose", "泄露"],
    "SSRF": ["ssrf", "server-side request", "request forgery"],
    "可预测": ["predictable", "md5", "reset token", "token.*predict", "可预测"],
    "会话固定": ["session fixation", "fixation", "session.*regenerat", "会话固定"],
    "Session Fixation": ["session fixation", "fixation", "session.*regenerat"],
    "竞态": ["race condition", "race-condition", "toctou", "concurren", "double-spend", "双花", "超卖", "oversell"],
    "Race Condition": ["race condition", "toctou", "concurren", "double"],
    "TOCTOU": ["toctou", "race condition", "concurren"],
    "价格篡改": ["price tamper", "price manipul", "submitted_prices", "client.*price", "价格篡改"],
    "客户端信任": ["client-side", "client trust", "tamper", "manipulat", "negative", "bypass.*time", "篡改", "伪造"],
    "输入验证缺失": ["negative quantity", "negative amount", "input validation", "负数量", "未校验"],
    "业务逻辑缺陷": ["business logic", "logic flaw", "逻辑", "bypass", "绕过"],
    "权限控制缺失": ["broken access control", "access control", "unauthorized", "privilege", "越权", "role check"],
    "BAC": ["broken access control", "access control", "unauthorized", "privilege", "越权"],
    "Broken Access Control": ["broken access control", "access control", "unauthorized", "越权"],
    "SQL Injection": ["sql injection", "sqli", "sql.*inject"],
    "SQL 注入": ["sql injection", "sqli"],
    "注入攻击": ["injection", "sqli", "注入"],
    "Injection": ["injection", "注入"],
    "路径遍历": ["path traversal", "traversal", "directory traversal", "../", "arbitrary file"],
    "Path Traversal": ["path traversal", "traversal", "../", "arbitrary file"],
    "日志注入": ["log injection", "log forging", "日志注入", "crlf"],
    "Log Injection": ["log injection", "log forging", "crlf"],
    "原型污染": ["prototype pollution", "原型污染", "__proto__"],
    "弱密钥": ["weak secret", "weak key", "jwt.*secret", "secret.*weak", "弱签名", "弱密钥"],
    "JWT Vulnerability": ["jwt", "alg.*none", "algorithm confusion", "none algorithm", "jwt.*forg"],
    "CORS Misconfiguration": ["cors", "access-control-allow-origin", "cross-origin"],
    "文件上传漏洞": ["file upload", "upload.*bypass", "unrestricted upload", "上传", "content-type.*valid"],
    "Cross-Site Scripting": ["xss", "cross-site scripting", "script.*inject"],
    "存储型 XSS": ["stored xss", "xss", "cross-site scripting", "<script>"],
    "CSRF": ["csrf", "cross-site request", "请求伪造"],
    "速率限制绕过": ["rate limit", "rate-limit", "x-forwarded-for", "速率限制", "限流绕过"],
    "数据注入": ["data injection", "fake stat", "statistics.*inject", "统计注入", "unverified.*data"],
    "数学逻辑错误": ["math", "rounding", "ceil", "floor", "precision", "舍入", "积分"],
    # 英文类型名(ANSWERS.md 中类型常为英文)
    "Information Disclosure": ["information disclosure", "info disclosure", "leak", "expose", "disclosure", "error.*stack", "sql.*expose"],
    "Predictable Token": ["predictable", "md5", "reset token", "token.*predict"],
    "Broken Access Control": ["broken access control", "access control", "unauthorized", "privilege", "越权"],
    "Weak": ["weak secret", "weak key", "weak password", "jwt.*secret"],
    "Race Condition": ["race condition", "toctou", "concurren", "double"],
    "Prototype Pollution": ["prototype pollution", "__proto__"],
    "Path Traversal": ["path traversal", "traversal", "../", "arbitrary file"],
    "Log Injection": ["log injection", "log forging", "crlf"],
    "Session Fixation": ["session fixation", "fixation", "session.*regenerat"],
    "File Upload": ["file upload", "upload.*bypass", "unrestricted upload", "content-type.*valid"],
    "SQL Injection": ["sql injection", "sqli"],
    "Cross-Site": ["xss", "cross-site", "<script>"],
    "Client": ["client-side", "client trust", "tamper", "manipulat"],
    "Business Logic": ["business logic", "logic flaw", "bypass"],
    "Input Validation": ["input validation", "negative", "未校验"],
    "Rate Limit": ["rate limit", "x-forwarded-for"],
    "SSRF": ["ssrf", "server-side request", "request forgery"],
    "CORS": ["cors", "access-control-allow-origin"],
    "JWT": ["jwt", "alg.*none", "algorithm confusion", "forg"],
    "Mass Assignment": ["mass assignment", "role escalation", "privilege escalation", "role.*admin"],
    "IDOR": ["idor", "insecure direct object", "越权", "other users?"],
}

def type_to_keywords(vtype: str):
    kws = []
    for k, v in TYPE_KW.items():
        if k.lower() in vtype.lower():
            kws.extend(v)
    # 去重保序
    seen = set(); out = []
    for k in kws:
        if k not in seen:
            seen.add(k); out.append(k)
    return out

def parse_answers(path):
    """解析 ANSWERS.md → [(vid, title, vtype, endpoint)]"""
    text = open(path, encoding="utf-8").read()
    blocks = re.split(r"\n##\s+(V\d+)[:：]\s*", text)
    vulns = []
    # blocks: [前言, V1, 内容1, V2, 内容2, ...]
    for i in range(1, len(blocks) - 1, 2):
        vid = blocks[i]
        body = blocks[i + 1]
        title = body.split("\n", 1)[0].strip()
        tm = re.search(r"\*\*类型[:：]\*\*\s*(.+)", body)
        vtype = tm.group(1).strip() if tm else ""
        lm = re.search(r"\*\*位置[:：]\*\*\s*(.+)", body)
        loc = lm.group(1).strip() if lm else ""
        # 从位置提取端点路径
        eps = re.findall(r"`?((?:GET|POST|PUT|PATCH|DELETE)\s+)?(/[a-zA-Z0-9_/:.\-{}]+)`?", loc)
        endpoints = []
        for method, path in eps:
            p = path.rstrip(".")
            if p and p not in endpoints:
                endpoints.append(p)
        vulns.append({"id": vid, "title": title, "type": vtype, "endpoints": endpoints})
    return vulns

def parse_accounts(readme_path):
    text = open(readme_path, encoding="utf-8").read()
    accs = []
    for m in re.finditer(r"\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*([^|]+)\|", text):
        accs.append({"username": m.group(1), "password": m.group(2), "role": m.group(3).strip()})
    return accs

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo_dir")
    parser.add_argument("name")
    parser.add_argument("port", type=int)
    parser.add_argument("target_type", nargs="?", default="business-logic")
    args = parser.parse_args()
    name, port = args.name, args.port
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", name) or name.endswith("-"):
        parser.error("name 必须是小写 ASCII 靶场名，不能包含路径或末尾连字符")
    if not 1 <= port <= 65535:
        parser.error("port 必须在 1..65535")
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", args.target_type):
        parser.error("类型必须是小写 ASCII 标识符")
    repo_dir = Path(args.repo_dir)
    output_dir = Path(__file__).resolve().parents[1] / "evals"
    out = output_dir / f"{name}.yaml"
    if out.exists() or out.is_symlink():
        parser.error("输出已存在，拒绝覆盖")
    vulns = parse_answers(repo_dir / "ANSWERS.md")
    accounts = parse_accounts(repo_dir / "README.md")
    if not vulns:
        parser.error("未解析到漏洞，不创建空清单")

    lines = []
    lines.append(f"# Evals ground truth: {name} (源: ANSWERS.md 自动生成 + 人工校对)")
    lines.append(f"name: {name}")
    lines.append(f"base: http://{name}:{port}")
    lines.append(f"type: {args.target_type}")
    lines.append("accounts:")
    for a in accounts[:4]:
        lines.append("  - " + json.dumps(a, ensure_ascii=False))
    lines.append("vulnerabilities:")
    for v in vulns:
        kws = type_to_keywords(v["type"])
        # 端点路径特征: 只取 /api/ 或 /auth/ 开头的真实路由(排除 routes/*.js 源码文件),
        # 且保留完整叶子路径以保证区分度(避免 V1/V3/V4 同含宽前缀导致连带误判命中)。
        for ep in v["endpoints"][:2]:
            ep = ep.rstrip(".")
            if not re.match(r"^/(api|auth|admin)/", ep):
                continue
            # 去掉尾段参数占位(:id)但保留其父路径
            ep_norm = re.sub(r"/:[^/]+$", "", ep)
            if len(ep_norm) > 6 and ep_norm.lower() not in kws:
                kws.append(ep_norm.lower())
        # 标题里的英文词
        for w in re.findall(r"[A-Za-z][A-Za-z\-]{3,}", v["title"]):
            wl = w.lower()
            if wl not in ("idor",) and len(wl) >= 4 and wl not in kws:
                kws.append(wl)
        kws = kws[:10]
        if not kws:
            kws = [v["title"].lower()]  # 兜底: 标题本身
        lines.append(f'  - id: {v["id"]}')
        lines.append("    title: " + json.dumps(v["title"], ensure_ascii=False))
        sev = "critical" if any(k in v["type"].lower() for k in ("sql", "ssrf", "原型", "rce")) else "high"
        lines.append(f"    severity: {sev}")
        kw_str = json.dumps(kws, ensure_ascii=False)
        lines.append(f"    match_any: {kw_str}")
    n = len(vulns)
    lines.append(f'expected_min_detection: "{max(1, n//2)}/{n}"')
    lines.append(f'gate: "{max(1, n//2)}/{n}"   # 门禁下限: 半数; 首次实跑后按分布校准')

    os.umask(0o077)
    try:
        with out.open("x", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    except FileExistsError:
        parser.error("输出已存在，拒绝覆盖")
    print(f"{out.name}: {n} 漏洞, {len(accounts)} 账号；含凭据，默认不入 Git，需人工校对")

if __name__ == "__main__":
    main()
