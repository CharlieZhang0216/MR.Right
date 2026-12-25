#!/usr/bin/env python3
"""browser-probe 工具契约 (#196 headless browser) —— 离线, 零 Docker/网络。

Run: python3 scripts/test_browser_probe.py
锁死:
  1. DOM 抽取通用性: 链接绝对化/去重/越界过滤, 表单 method+action,
     JS 字符串里的 API 路由, 标题与文本摘要(剥 script/style);
  2. 代理不绕过: HTTP_PROXY 存在时 chromium 必须带 --proxy-server;
  3. URL 校验: 非 http/https 拒绝(exit 2);
  4. 诚实降级: chromium 缺失 exit 3 + JSON error, 不伪造渲染结果;
  5. 零靶机特化: 工具源码不含任何特定靶机词汇。
"""

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

REPO = Path(__file__).resolve().parents[1]
TOOL = REPO / "sandbox" / "tools" / "browser-probe.py"

spec = importlib.util.spec_from_file_location("browser_probe", TOOL)
bp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bp)


class ExtractTests(unittest.TestCase):
    DOM = """<html><head><title>  Shop   Admin  </title></head><body>
<script>var routes = ["/api/v1/users", "/api/admin/stats", "/auth/login"];</script>
<style>.x{color:red}</style>
<a href="/admin">admin</a>
<a href="/admin">dup</a>
<a href="https://other.test/out">external</a>
<a href="javascript:void(0)">js</a>
<a href="#frag">frag</a>
<form action="/api/login" method="post"></form>
<form action="/search"></form>
<p>Hello rendered world</p>
</body></html>"""

    def test_links_absolute_dedup_scope(self):
        _, links, _, _, _ = bp.extract(self.DOM, "http://shop.test:8080/index")
        self.assertIn("http://shop.test:8080/admin", links)
        self.assertEqual(len([l for l in links if l.endswith("/admin")]), 1, "must dedup")
        self.assertFalse(any("other.test" in l for l in links), "cross-host links must be filtered")
        self.assertFalse(any(l.startswith(("javascript:", "#")) for l in links))

    def test_forms(self):
        _, _, forms, _, _ = bp.extract(self.DOM, "http://shop.test:8080/")
        self.assertEqual(forms[0], {"action": "http://shop.test:8080/api/login", "method": "POST"})
        self.assertEqual(forms[1]["method"], "GET", "default method GET")

    def test_api_routes_from_js(self):
        _, _, _, routes, _ = bp.extract(self.DOM, "http://shop.test:8080/")
        self.assertIn("/api/v1/users", routes)
        self.assertIn("/api/admin/stats", routes)
        self.assertIn("/auth/login", routes)

    def test_title_and_text(self):
        title, _, _, _, text = bp.extract(self.DOM, "http://shop.test:8080/")
        self.assertEqual(title, "Shop Admin")
        self.assertIn("Hello rendered world", text)
        self.assertNotIn("color:red", text, "style must be stripped")
        self.assertNotIn("var routes", text, "script must be stripped")


class ProxyTests(unittest.TestCase):
    def test_proxy_server_from_env(self):
        old = os.environ.get("HTTP_PROXY")
        try:
            os.environ["HTTP_PROXY"] = "http://task-1.i-1:tok@egress:8791"
            self.assertEqual(bp.proxy_server_arg(), "http://egress:8791")
        finally:
            if old is None:
                os.environ.pop("HTTP_PROXY", None)
            else:
                os.environ["HTTP_PROXY"] = old

    def test_no_proxy_returns_none(self):
        saved = {k: os.environ.pop(k, None) for k in ("HTTP_PROXY", "http_proxy")}
        try:
            self.assertIsNone(bp.proxy_server_arg())
        finally:
            for k, v in saved.items():
                if v is not None:
                    os.environ[k] = v


class CLITests(unittest.TestCase):
    def run_tool(self, *args, env=None):
        e = dict(os.environ)
        e.pop("HTTP_PROXY", None)
        e.pop("http_proxy", None)
        if env:
            e.update(env)
        return subprocess.run(
            [sys.executable, str(TOOL), *args],
            capture_output=True, text=True, timeout=30, env=e,
        )

    def test_rejects_non_http_scheme(self):
        p = self.run_tool("--url", "file:///etc/passwd")
        self.assertEqual(p.returncode, 2)
        self.assertIn("error", json.loads(p.stdout.strip().splitlines()[-1]))

    def test_missing_chromium_honest_error(self):
        # PATH 置空 → find_chromium 找不到 → exit 3 + JSON error(不伪造)。
        p = self.run_tool("--url", "http://x.test/", env={"PATH": "/nonexistent"})
        self.assertEqual(p.returncode, 3)
        out = json.loads(p.stdout.strip().splitlines()[-1])
        self.assertIn("chromium", out["error"])

    def test_wait_clamped(self):
        # --wait 999 不得产生 999s virtual-time-budget(钳制 30)。
        # 无 chromium 时走 exit 3, 但 argparse 钳制先发生 —— 用源码断言。
        src = TOOL.read_text(encoding="utf-8")
        self.assertIn("min(30, args.wait)", src)
        self.assertIn("min(60, args.timeout)", src)


class SocksBridgeTests(unittest.TestCase):
    """chromium 不支持带认证的 HTTP 代理(不会应答 407), 也不支持 SOCKS5
    user/pass。egress 强制认证(身份即授权边界) —— 必须经本地无认证 SOCKS5
    桥接: chromium → 127.0.0.1 桥 → egress SOCKS5(RFC1929 凭据)。
    桥只监听 loopback、只连配置的 egress 地址, 凭据只在上游握手出现。"""

    def test_socks_target_from_env(self):
        saved = {k: os.environ.get(k) for k in ("MRRIGHT_SOCKS", "ALL_PROXY", "all_proxy")}
        try:
            os.environ.pop("ALL_PROXY", None)
            os.environ.pop("all_proxy", None)
            os.environ["MRRIGHT_SOCKS"] = "socks5h://task-1:tok%40x@egress:1080"
            t = bp.socks_target()
            self.assertEqual((t["host"], t["port"]), ("egress", 1080))
            self.assertEqual(t["user"], "task-1")
            self.assertEqual(t["password"], "tok@x", "percent-encoded credentials must decode")
            os.environ.pop("MRRIGHT_SOCKS", None)
            os.environ["ALL_PROXY"] = "socks5://u:p@egress:1080"
            self.assertEqual(bp.socks_target()["host"], "egress")
            os.environ.pop("ALL_PROXY", None)
            self.assertIsNone(bp.socks_target())
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_bridge_handshake_and_relay(self):
        import socket
        import threading

        upstream_seen = {}

        def fake_egress(conn):
            # 上游: 要求 user/pass(0x02), 校验凭据, 应答 CONNECT 成功。
            greeting = conn.recv(2)
            methods = conn.recv(greeting[1])
            upstream_seen["methods"] = methods
            conn.sendall(bytes([5, 2]))
            ver = conn.recv(1)
            ulen = conn.recv(1)[0]
            user = conn.recv(ulen)
            plen = conn.recv(1)[0]
            pw = conn.recv(plen)
            upstream_seen["auth"] = (user, pw)
            conn.sendall(bytes([1, 0]))
            req = conn.recv(4)
            dlen = conn.recv(1)[0]
            domain = conn.recv(dlen)
            port = conn.recv(2)
            upstream_seen["dest"] = (domain, int.from_bytes(port, "big"))
            conn.sendall(bytes([5, 0, 0, 1, 0, 0, 0, 0, 0, 80]))
            upstream_seen["payload"] = conn.recv(64)
            conn.sendall(b"pong-from-upstream")
            conn.close()

        usrv = socket.socket()
        usrv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        usrv.bind(("127.0.0.1", 0))
        usrv.listen(1)
        uport = usrv.getsockname()[1]
        uthread = threading.Thread(target=lambda: fake_egress(usrv.accept()[0]), daemon=True)
        uthread.start()

        port, stop = bp.start_socks_bridge(
            {"host": "127.0.0.1", "port": uport, "user": "task-9", "password": "s3cret"}
        )
        try:
            c = socket.create_connection(("127.0.0.1", port), timeout=5)
            c.sendall(bytes([5, 1, 0]))  # 本地客户端: 只提 no-auth
            self.assertEqual(c.recv(2), bytes([5, 0]), "local bridge must accept no-auth")
            c.sendall(bytes([5, 1, 0, 3, 9]) + b"shop.test" + (80).to_bytes(2, "big"))
            reply = c.recv(10)
            self.assertEqual(reply[1], 0, "connect must succeed via authenticated upstream")
            c.sendall(b"ping-through-bridge")
            self.assertEqual(c.recv(64), b"pong-from-upstream")
            c.close()
            uthread.join(timeout=5)
            self.assertIn(2, upstream_seen["methods"], "upstream must be offered user/pass")
            self.assertEqual(upstream_seen["auth"], (b"task-9", b"s3cret"))
            self.assertEqual(upstream_seen["dest"], (b"shop.test", 80))
            self.assertEqual(upstream_seen["payload"], b"ping-through-bridge")
        finally:
            stop()
            usrv.close()

    def test_bridge_rejects_non_connect(self):
        import socket

        port, stop = bp.start_socks_bridge(
            {"host": "127.0.0.1", "port": 1, "user": "u", "password": "p"}
        )
        try:
            c = socket.create_connection(("127.0.0.1", port), timeout=5)
            c.sendall(bytes([5, 1, 0]))
            c.recv(2)
            c.sendall(bytes([5, 2, 0, 1, 127, 0, 0, 1, 0, 80]))  # CMD=BIND
            reply = c.recv(10)
            self.assertEqual(reply[1], 7, "only CONNECT is allowed")
            c.close()
        finally:
            stop()

    def test_render_uses_bridge_when_credentialed(self):
        # 带凭据 HTTP_PROXY + SOCKS 凭据在场时, render 必须走本地桥,
        # 而不是把不带凭据的 --proxy-server 指向 egress(407 死路)。
        src = TOOL.read_text(encoding="utf-8")
        self.assertIn("start_socks_bridge", src)
        self.assertIn("socks5://127.0.0.1:", src)


class GeneralityTests(unittest.TestCase):
    def test_no_target_specific_vocabulary(self):
        src = TOOL.read_text(encoding="utf-8").lower()
        for word in ("acme", "juice", "dvwa", "bwapp", "crapi", "vampi", "railsgoat", "nodegoat"):
            self.assertNotIn(word, src, f"target-specific vocabulary leaked: {word}")


if __name__ == "__main__":
    unittest.main(verbosity=2)