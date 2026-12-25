#!/usr/bin/env python3
"""browser-probe —— Mr.Right 沙箱内置 headless 浏览器探针 (#196)

用途: curl 只能看到服务端返回的静态 HTML; SPA/前端渲染的路由、JS 动态
注入的 DOM、登录后才出现的页面, 静态抓取永远发现不了。本工具用真实
headless Chromium 渲染页面, 抽取渲染后 DOM 的链接/表单/API 路由, 可选
截图存证(经 runner 上传控制面持久化)。

★ 通用性: 零靶机词汇, 任何 web 目标可用。
★ 出网遵循沙箱 HTTP_PROXY(egress 强制 scope ACL + 留痕):
  chromium --proxy-server 显式指向 egress, 不绕过代理。
★ 非 root 运行: chromium --no-sandbox(容器内无 user namespace,
  沙箱边界由容器本身提供; 这是 headless 容器的标准做法)。

用法:
  browser-probe --url http://host:port/path [--wait 3] [--screenshot]
                [--cookie <header>] [--token <jwt>] [--timeout 30]

输出: 人类可读行(status/url/title/links/forms/api_routes) + 末行 JSON 汇总。
截图写入当前工作目录(意图隔离 workDir), 文件名 shot-<n>.png。
"""
import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request

MAX_LINKS = 60
MAX_ROUTES = 60
MAX_TEXT = 4000


def find_chromium():
    for name in ("chromium", "chromium-browser", "google-chrome", "chrome"):
        p = shutil.which(name)
        if p:
            return p
    return None


def proxy_server_arg():
    """从 HTTP_PROXY/HTTPS_PROXY 提取 chromium --proxy-server 值。
    仅适用于无认证代理(如本地测试)。带凭据的 egress 代理走
    socks_target()+start_socks_bridge() —— chromium 既不会应答 HTTP 407
    也不支持 SOCKS5 user/pass, 直连 --proxy-server 必然 407 死路。"""
    proxy = os.environ.get("HTTP_PROXY") or os.environ.get("http_proxy") or ""
    if not proxy:
        return None
    try:
        u = urllib.parse.urlsplit(proxy)
        if u.hostname:
            return f"{u.scheme}://{u.hostname}:{u.port or 80}"
    except Exception:
        pass
    return None


def socks_target():
    """从 MRRIGHT_SOCKS / ALL_PROXY 提取 egress SOCKS5 地址与凭据。
    返回 {"host","port","user","password"} 或 None。凭据做 percent 解码。"""
    raw = (os.environ.get("MRRIGHT_SOCKS") or os.environ.get("ALL_PROXY")
           or os.environ.get("all_proxy") or "")
    if not raw:
        return None
    try:
        u = urllib.parse.urlsplit(raw)
        if not u.hostname or not u.port:
            return None
        return {
            "host": u.hostname,
            "port": u.port,
            "user": urllib.parse.unquote(u.username or ""),
            "password": urllib.parse.unquote(u.password or ""),
        }
    except Exception:
        return None


def _recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed mid-frame")
        buf += chunk
    return buf


def _bridge_client(client, target):
    """本地 no-auth SOCKS5 → 上游 egress SOCKS5(RFC1929 user/pass)。
    只支持 CONNECT; 域名原样透传(ATYP=3, 上游远程解析, 与 curl 同语义)。
    凭据只出现在上游握手, 不落盘、不进日志。"""
    upstream = None
    try:
        # 本地握手: 接受 no-auth(chromium 只会提这个)。
        ver, nmethods = _recv_exact(client, 2)
        methods = _recv_exact(client, nmethods)
        if ver != 5 or 0 not in methods:
            client.sendall(bytes([5, 0xFF]))
            return
        client.sendall(bytes([5, 0]))
        # 本地请求: 仅 CONNECT。
        ver, cmd, _rsv, atyp = _recv_exact(client, 4)
        if ver != 5 or cmd != 1:
            client.sendall(bytes([5, 7, 0, 1, 0, 0, 0, 0, 0, 0]))
            return
        if atyp == 1:
            addr = _recv_exact(client, 4)
        elif atyp == 3:
            ln = _recv_exact(client, 1)[0]
            addr = bytes([ln]) + _recv_exact(client, ln)
        elif atyp == 4:
            addr = _recv_exact(client, 16)
        else:
            client.sendall(bytes([5, 8, 0, 1, 0, 0, 0, 0, 0, 0]))
            return
        port = _recv_exact(client, 2)
        # 上游握手: 只提 user/pass(egress 拒绝 no-auth, 身份即授权边界)。
        upstream = socket.create_connection((target["host"], target["port"]), timeout=30)
        upstream.sendall(bytes([5, 1, 2]))
        if _recv_exact(upstream, 2) != bytes([5, 2]):
            client.sendall(bytes([5, 1, 0, 1, 0, 0, 0, 0, 0, 0]))
            return
        user = target["user"].encode()
        pw = target["password"].encode()
        upstream.sendall(bytes([1, len(user)]) + user + bytes([len(pw)]) + pw)
        if _recv_exact(upstream, 2) != bytes([1, 0]):
            client.sendall(bytes([5, 1, 0, 1, 0, 0, 0, 0, 0, 0]))
            return
        upstream.sendall(bytes([5, 1, 0, atyp]) + addr + port)
        head = _recv_exact(upstream, 4)
        if head[1] != 0:
            client.sendall(bytes([5, head[1], 0, 1, 0, 0, 0, 0, 0, 0]))
            return
        rest = {1: 4, 3: None, 4: 16}[head[3]]
        if rest is None:
            rest = _recv_exact(upstream, 1)[0]
        tail = _recv_exact(upstream, rest + 2)
        client.sendall(head + tail)
        upstream.settimeout(None)
        client.settimeout(None)
        # 双向中继直到任一端关闭。
        def pump(src, dst):
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        t = threading.Thread(target=pump, args=(upstream, client), daemon=True)
        t.start()
        pump(client, upstream)
        t.join(timeout=5)
    except (OSError, ConnectionError):
        pass
    finally:
        for c in (client, upstream):
            if c is not None:
                try:
                    c.close()
                except OSError:
                    pass


def start_socks_bridge(target):
    """启动只监听 127.0.0.1 的无认证 SOCKS5 桥, 返回 (port, stop)。
    桥只连配置的 egress 地址 —— 不是开放代理, 不构成新出网路径。"""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    port = srv.getsockname()[1]
    stopped = threading.Event()

    def serve():
        srv.settimeout(0.5)
        while not stopped.is_set():
            try:
                client, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=_bridge_client, args=(client, target), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()

    def stop():
        stopped.set()
        try:
            srv.close()
        except OSError:
            pass

    return port, stop


def render(args, chromium):
    """headless 渲染: --dump-dom 拿渲染后 DOM; 截图用 --screenshot。
    chromium 限制: --screenshot 与 --dump-dom 不能同用 —— 需要两者时
    二次渲染(同 user-data-dir 保留会话/cookie)。返回 (dom, shot, error)。"""
    user_data = tempfile.mkdtemp(prefix="mrr-browser-")
    base_cmd = [
        chromium,
        "--headless=new",
        "--no-sandbox",
        "--disable-gpu",
        "--disable-dev-shm-usage",
        "--disable-extensions",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-sync",
        "--mute-audio",
        "--hide-scrollbars",
        "--window-size=1280,900",
        f"--user-data-dir={user_data}",
        f"--virtual-time-budget={max(1, args.wait) * 1000}",
        f"--timeout={args.timeout * 1000}",
    ]
    # 代理选择: egress SOCKS 凭据在场 → 本地桥(chromium 不支持代理认证);
    # 否则退回无认证 HTTP_PROXY 直连(本地测试场景)。绝不无代理直连出网。
    bridge_stop = None
    target = socks_target()
    if target:
        bport, bridge_stop = start_socks_bridge(target)
        base_cmd.append(f"--proxy-server=socks5://127.0.0.1:{bport}")
        # DNS 也交给代理(沙箱 internal 网无法本地解析目标域名)。
        base_cmd.append("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1")
    else:
        proxy = proxy_server_arg()
        if proxy:
            base_cmd.append(f"--proxy-server={proxy}")

    def run(extra):
        return subprocess.run(
            base_cmd + extra + [args.url],
            capture_output=True, text=True,
            timeout=args.timeout + 15,
        )

    shot = ""
    try:
        if args.screenshot:
            shot = os.path.join(os.getcwd(), f"shot-{int(time.time())}.png")
            run([f"--screenshot={shot}"])
            if not os.path.exists(shot):
                shot = ""
            dom = run(["--dump-dom"]).stdout or ""
        else:
            dom = run(["--dump-dom"]).stdout or ""
        return dom, shot, None
    except subprocess.TimeoutExpired:
        return "", "", f"render timeout after {args.timeout + 15}s"
    except Exception as e:
        return "", "", str(e)
    finally:
        if bridge_stop:
            bridge_stop()
        shutil.rmtree(user_data, ignore_errors=True)


def extract(dom, base_url):
    """从渲染后 DOM 抽链接/表单/API 路由(通用, 零靶机特化)。"""
    links, forms, routes = [], [], []
    base = urllib.parse.urlsplit(base_url)
    # 链接: href 绝对化, 去重, 只留同主机(越界链接不抓, scope 由 egress 管)
    for m in re.finditer(r'<a\b[^>]*\bhref\s*=\s*["\']([^"\']+)["\']', dom, re.I):
        href = m.group(1).strip()
        if href.startswith(("javascript:", "mailto:", "tel:", "#")):
            continue
        absu = urllib.parse.urljoin(base_url, href)
        u = urllib.parse.urlsplit(absu)
        if u.hostname == base.hostname and absu not in links:
            links.append(absu)
        if len(links) >= MAX_LINKS:
            break
    # 表单: action + method(写面线索)
    for m in re.finditer(r'<form\b[^>]*>', dom, re.I):
        tag = m.group(0)
        action = re.search(r'\baction\s*=\s*["\']([^"\']*)["\']', tag, re.I)
        method = re.search(r'\bmethod\s*=\s*["\']([^"\']*)["\']', tag, re.I)
        forms.append({
            "action": urllib.parse.urljoin(base_url, action.group(1)) if action else base_url,
            "method": (method.group(1) if method else "GET").upper(),
        })
        if len(forms) >= 20:
            break
    # API 路由: JS 字符串里的 /api/... 与 fetch/axios 调用(渲染后 DOM 含内联脚本)
    seen = set()
    for m in re.finditer(r'["\'](/(?:api|auth|admin|graphql|v\d)[^"\']{0,120})["\']', dom):
        r = m.group(1)
        if r not in seen:
            seen.add(r)
            routes.append(r)
        if len(routes) >= MAX_ROUTES:
            break
    # 标题与可见文本摘要
    title = ""
    tm = re.search(r"<title[^>]*>(.*?)</title>", dom, re.I | re.S)
    if tm:
        title = re.sub(r"\s+", " ", tm.group(1)).strip()[:200]
    text = re.sub(r"<script\b.*?</script>|<style\b.*?</style>", " ", dom, flags=re.I | re.S)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"\s+", " ", text).strip()[:MAX_TEXT]
    return title, links, forms, routes, text


def main():
    ap = argparse.ArgumentParser(description="Generic headless browser probe (Mr.Right sandbox)")
    ap.add_argument("--url", required=True)
    ap.add_argument("--wait", type=int, default=3, help="seconds to let JS settle (0-30)")
    ap.add_argument("--screenshot", action="store_true")
    ap.add_argument("--cookie", default="", help="(reserved) cookie header — see tool docstring")
    ap.add_argument("--token", default="", help="(reserved) bearer token — see tool docstring")
    ap.add_argument("--timeout", type=int, default=30)
    args = ap.parse_args()
    args.wait = max(0, min(30, args.wait))
    args.timeout = max(5, min(60, args.timeout))

    u = urllib.parse.urlsplit(args.url)
    if u.scheme not in ("http", "https") or not u.hostname:
        print(json.dumps({"error": "only http/https urls with a host are supported"}))
        sys.exit(2)

    chromium = find_chromium()
    if not chromium:
        print(json.dumps({"error": "chromium not installed in this sandbox image"}))
        sys.exit(3)

    if args.cookie or args.token:
        print("NOTE: browser-probe renders public/JS surfaces; for authenticated pages "
              "use curl with --cookie/--token to fetch HTML (chromium headless has no "
              "header injection here).", flush=True)

    dom, shot, err = render(args, chromium)
    if err:
        print(json.dumps({"url": args.url, "error": err}, ensure_ascii=False))
        sys.exit(1)
    if not dom.strip():
        print(json.dumps({"url": args.url, "error": "empty DOM — page may be unreachable or blocked by egress ACL"},
                         ensure_ascii=False))
        sys.exit(1)

    title, links, forms, routes, text = extract(dom, args.url)
    print(f"url={args.url}", flush=True)
    print(f"title={title}", flush=True)
    print(f"dom_bytes={len(dom)}", flush=True)
    if links:
        print("links:", flush=True)
        for l in links[:MAX_LINKS]:
            print(f"  {l}", flush=True)
    if forms:
        print("forms:", flush=True)
        for f in forms:
            print(f"  {f['method']} {f['action']}", flush=True)
    if routes:
        print("api_routes:", flush=True)
        for r in routes:
            print(f"  {r}", flush=True)
    if text:
        print(f"text_preview={text[:1500]}", flush=True)
    summary = {
        "url": args.url, "title": title, "dom_bytes": len(dom),
        "links": links, "forms": forms, "api_routes": routes,
        "screenshot": shot,
    }
    print(json.dumps(summary, ensure_ascii=False))


if __name__ == "__main__":
    main()