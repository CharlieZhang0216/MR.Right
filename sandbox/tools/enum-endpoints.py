#!/usr/bin/env python3
"""enum-endpoints —— MR.Right 沙箱内置端点枚举工具 (Phase 3-A)

用途: 发现「前端零引用的隐蔽端点」(如 POST-only 的密码重置、排班管理接口)。
策略: 已知前缀 × 通用字典 交叉探测; GET 先扫, 404 的词再试 POST(捕获 POST-only 路由)。

★ 关键: 若目标对某前缀挂了「前置鉴权中间件」, 未带凭据时不存在的路径也会返回 401,
  导致"路由存在性"信号失效。因此对受保护前缀必须带凭据枚举 —— 用 --token 或 --cookie。
  凭据可从已知账号登录获取(资产图 credential)。

出网遵循沙箱 HTTP_PROXY(egress 强制留痕), 本工具不绕过代理。

用法:
  enum-endpoints --base http://host:port [--prefix /api --prefix /auth ...]
                 [--token <jwt>] [--cookie <header>] [--wordlist <file>]
                 [--no-post-scan] [--max-requests N] [--timeout S] [--concurrency N]
"""
import argparse, os, sys, json
from concurrent.futures import ThreadPoolExecutor
import urllib.request, urllib.error

DEFAULT_WORDLIST = "/usr/local/share/mrright/endpoints.txt"
# 405 = 路由存在但方法不对(强信号); 401/403 = 存在需授权; 302 = 可能鉴权跳转
ABSENT = {"404", "000"}

def http_code(url, method="GET", headers=None, timeout=6, data=None):
    """返回 HTTP 状态码字符串; 连接错误返回 '000'。走环境代理(不绕过)。"""
    req = urllib.request.Request(url, method=method)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    req.add_header("Accept", "application/json, text/html;q=0.9")
    try:
        with urllib.request.urlopen(req, timeout=timeout, data=data) as r:
            return str(r.getcode())
    except urllib.error.HTTPError as e:
        return str(e.code)   # 401/403/404/405 等都能拿到
    except Exception:
        return "000"

def load_words(path):
    if not os.path.exists(path):
        sys.stderr.write(f"ERROR: wordlist not found: {path}\n"); sys.exit(2)
    out = []
    with open(path) as f:
        for line in f:
            w = line.strip()
            if w and not w.startswith("#"):
                out.append(w)
    return out

def main():
    ap = argparse.ArgumentParser(add_help=True)
    ap.add_argument("--base", required=True)
    ap.add_argument("--prefix", action="append", default=[])
    ap.add_argument("--token", default="")
    ap.add_argument("--cookie", default="")
    ap.add_argument("--wordlist", default=DEFAULT_WORDLIST)
    ap.add_argument("--no-post-scan", action="store_true")
    ap.add_argument("--max-requests", type=int, default=1500)
    ap.add_argument("--timeout", type=float, default=6)
    ap.add_argument("--concurrency", type=int, default=8)
    a = ap.parse_args()

    base = a.base.rstrip("/")
    words = load_words(a.wordlist)
    prefixes = a.prefix if a.prefix else ["", "/api", "/auth", "/admin"]
    headers = {}
    if a.token: headers["Authorization"] = "Bearer " + a.token
    if a.cookie: headers["Cookie"] = a.cookie

    # 生成候选
    cands = []
    for p in prefixes:
        p = "/" + p.lstrip("/")
        if p == "/": p = ""
        for w in words:
            cands.append(f"{base}{p}/{w}")
    auth = "yes" if (a.token or a.cookie) else "no"
    print(f"# enum-endpoints: base={base} prefixes={len(prefixes)} words={len(words)} "
          f"candidates={len(cands)} auth={auth} post_scan={0 if a.no_post_scan else 1}")
    if auth == "no":
        print("# WARN: 未带凭据。若目标有前置鉴权中间件, 401/302 会掩盖路由存在性 —— "
              "建议登录后用 --token/--cookie 重跑。")

    total = 0
    found, notfound = [], []

    def do_get(u):
        return u, http_code(u, "GET", headers, a.timeout)

    # ---- GET 扫描 ----
    with ThreadPoolExecutor(max_workers=a.concurrency) as ex:
        for u, code in ex.map(do_get, cands):
            total += 1
            if total > a.max_requests:
                break
            if code in ABSENT:
                notfound.append(u)
            else:
                found.append((code, u))

    print("\n== GET 命中(非404) ==")
    if found:
        for code, u in sorted(found, key=lambda x: x[1]):
            tag = ""
            if code == "405": tag = "  <- 路由存在,方法不对(试POST/PUT)"
            elif code in ("401","403"): tag = "  <- 存在,需授权"
            elif code == "302": tag = "  <- 可能鉴权跳转"
            print(f"  [{code}] {u}{tag}")
    else:
        print("  (none)")

    # ---- POST 补扫: 对 GET 404 的词试 POST, 捕获 POST-only 路由 ----
    post_hits = []
    if not a.no_post_scan and notfound:
        budget = min(len(notfound), a.max_requests // 2)
        targets = notfound[:budget]
        def do_post(u):
            return u, http_code(u, "POST", headers, a.timeout, data=b"{}")
        with ThreadPoolExecutor(max_workers=a.concurrency) as ex:
            for u, code in ex.map(do_post, targets):
                if code not in ABSENT:
                    post_hits.append((code, u))
        print(f"\n== POST-only 端点(GET 404 但 POST 非404) == [候选 {len(notfound)}, 已扫 {budget}]")
        if post_hits:
            for code, u in sorted(post_hits, key=lambda x: x[1]):
                print(f"  [{code}] {u}")
        else:
            print("  (none)")

    # ---- 汇总 + 鉴权中间件检测 ----
    print("\n== 汇总 ==")
    print(f"  GET 非404: {len(found)} | GET 404: {len(notfound)} | POST-only: {len(post_hits)}")
    codes = {}
    for c, _ in found: codes[c] = codes.get(c, 0) + 1
    if codes:
        print(f"  GET 命中状态码分布: {json.dumps(codes)}")
    auth_like = sum(codes.get(c, 0) for c in ("401", "403", "302"))
    if found and auth_like >= 0.8 * len(found):
        print(f"  ⚠ {auth_like}/{len(found)} 命中是 401/403/302 —— 该目标很可能有前置鉴权中间件。")
        print(f"    当前 auth={auth}。若为 no, 请登录后带 --token/--cookie 重跑以获得真实存在性信号。")
    print("# 状态码语义: 200=可访问 401/403=存在需授权 405=存在但方法不对 302=鉴权跳转 404=不存在")

if __name__ == "__main__":
    main()
