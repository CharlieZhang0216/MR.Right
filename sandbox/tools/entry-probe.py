#!/usr/bin/env python3
"""entry-probe —— Mr.Right 沙箱内置隐藏入口探测工具 (ADR-013)

用途: 发现「主 UI 零链接但真实存在」的页面/路由 —— 典型如 admin 面板、
运营后台、控制台。这些入口往往不在根页面 HTML 里引用, 前端爬取永远发现
不了, 但字典探测可以。命中 2xx 的入口经 egress 留痕自动入库为 entry 资产,
planner/worker 后续会去爬它的 HTML/JS 提取凭据与 API。

★ 通用性: 字典是跨应用通用的管理/调试/文档入口词, 不含任何特定靶机词汇。
★ 出网遵循沙箱 HTTP_PROXY(egress 强制留痕), 本工具不绕过代理。

用法:
  entry-probe --base http://host:port [--cookie <header>] [--token <jwt>]
              [--wordlist <file>] [--max-requests N] [--timeout S] [--concurrency N]

输出: 每行 "STATUS PATH" (仅非 404); 末尾 JSON 汇总 hits。
"""
import argparse, os, sys, json
from concurrent.futures import ThreadPoolExecutor
import urllib.request, urllib.error

DEFAULT_WORDLIST = "/usr/local/share/mrright/entries.txt"
ABSENT = {"404", "000"}

# 通用管理/调试/文档入口字典(跨应用, 无靶机特化)
BUILTIN_ENTRIES = [
    "/admin", "/admin/", "/admin.html", "/admin/login", "/admin/index.html",
    "/administrator", "/manage", "/management", "/manager", "/console",
    "/dashboard", "/panel", "/control", "/controlpanel", "/cp", "/backend",
    "/backoffice", "/staff", "/staff.html", "/operator", "/ops", "/operations",
    "/portal", "/internal", "/system", "/sys", "/root", "/supervisor",
    "/moderator", "/mod", "/webadmin", "/siteadmin", "/adm", "/admin.php",
    "/admin.jsp", "/admin.aspx", "/wp-admin", "/wp-login.php",
    "/phpmyadmin", "/pma", "/adminer.php", "/adminer",
    "/debug", "/debug/", "/trace", "/actuator", "/actuator/health", "/actuator/env",
    "/metrics", "/health", "/status", "/server-status", "/server-info",
    "/info", "/env", "/config", "/settings", "/setup", "/install",
    "/swagger", "/swagger-ui.html", "/swagger-ui/", "/api-docs", "/openapi.json",
    "/docs", "/doc", "/documentation", "/redoc", "/graphql", "/graphiql",
    "/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/security.txt",
    "/crossdomain.xml", "/clientaccesspolicy.xml", "/.git/HEAD", "/.env",
    "/backup", "/backups", "/dump", "/export", "/test", "/test.html",
    "/dev", "/dev.html", "/staging", "/demo", "/demo.html", "/preview",
    "/login", "/signin", "/auth", "/auth/login", "/user/login", "/account/login",
    "/register", "/signup", "/forgot", "/reset", "/password-reset",
    "/api", "/api/", "/api/v1", "/api/v2", "/api/health", "/api/status",
    "/api/admin", "/api/docs", "/api/swagger.json", "/api/openapi.json",
    "/static/", "/assets/", "/public/", "/uploads/", "/files/", "/media/",
    "/js/", "/css/", "/img/", "/images/", "/dist/", "/build/",
    "/app.js", "/main.js", "/admin.js", "/bundle.js", "/vendor.js",
    "/manifest.json", "/package.json", "/composer.json", "/web.config",
    "/.htaccess", "/.DS_Store", "/Thumbs.db", "/error", "/404", "/500",
]


def http_code(url, headers=None, timeout=6):
    req = urllib.request.Request(url, method="GET")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    req.add_header("Accept", "text/html,application/json;q=0.9,*/*;q=0.8")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return str(r.getcode())
    except urllib.error.HTTPError as e:
        return str(e.code)
    except Exception:
        return "000"


def load_words(path):
    if not path or not os.path.exists(path):
        return list(BUILTIN_ENTRIES)
    out = []
    with open(path) as f:
        for line in f:
            w = line.strip()
            if w and not w.startswith("#"):
                out.append(w if w.startswith("/") else "/" + w)
    return out or list(BUILTIN_ENTRIES)


def main():
    ap = argparse.ArgumentParser(description="Generic hidden-entry prober (Mr.Right sandbox)")
    ap.add_argument("--base", required=True, help="target base URL, e.g. http://host:port")
    ap.add_argument("--cookie", default="", help="Cookie header for authenticated probing")
    ap.add_argument("--token", default="", help="Bearer token for authenticated probing")
    ap.add_argument("--wordlist", default=DEFAULT_WORDLIST)
    ap.add_argument("--max-requests", type=int, default=120)
    ap.add_argument("--timeout", type=float, default=6)
    ap.add_argument("--concurrency", type=int, default=8)
    args = ap.parse_args()

    base = args.base.rstrip("/")
    headers = {}
    if args.cookie:
        headers["Cookie"] = args.cookie
    if args.token:
        headers["Authorization"] = "Bearer " + args.token

    words = load_words(args.wordlist)[: args.max_requests]
    hits = []

    def probe(path):
        code = http_code(base + path, headers, args.timeout)
        return path, code

    with ThreadPoolExecutor(max_workers=args.concurrency) as ex:
        for path, code in ex.map(probe, words):
            if code not in ABSENT:
                print(f"{code} {path}", flush=True)
                if code.startswith("2"):
                    hits.append({"path": path, "status": int(code)})

    print(json.dumps({"base": base, "probed": len(words), "hits_2xx": hits}, ensure_ascii=False))


if __name__ == "__main__":
    main()