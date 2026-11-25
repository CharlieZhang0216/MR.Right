#!/usr/bin/env python3
"""线上控制台 UI 截图(只读浏览, 不改数据)。
用法: python3 scripts/ui_shots.py
产物: artifacts/ui-shots-<ts>/ (gitignored)
"""
import base64, hashlib, hmac, json, os, sys, time
from playwright.sync_api import sync_playwright

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE = "http://127.0.0.1:8790"
OUT = os.path.join(ROOT, "artifacts", "ui-shots-" + time.strftime("%H%M%S"))
os.makedirs(OUT, exist_ok=True)

# 本机 jwt.key 自签短期管理员 token(与 dev.sh 同源密钥, 无需密码)
key = open(os.path.join(ROOT, "data", "jwt.key"), "rb").read()
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=")
h = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
now = int(time.time())
p = b64(json.dumps({"sub": "admin", "iat": now, "exp": now + 3600}).encode())
TOKEN = (h + b"." + p + b"." + b64(hmac.new(key, h + b"." + p, hashlib.sha256).digest())).decode()

T_MIXED = "00000000-0000-4000-8000-0000000000a3"   # tested+norole 混合
T_NOROLE = "00000000-0000-4000-8000-0000000000a4"  # 24 norole
T_ACTIVITY = "00000000-0000-4000-8000-0000000000a5"  # 177 条自动放行留痕

errors = []
# 复用本机已安装的 chromium(避免 playwright 版本升级后强制重新下载)
import glob
_candidates = sorted(
    glob.glob(os.path.expanduser("~/Library/Caches/ms-playwright/chromium-*/chrome-mac-arm64/*.app/Contents/MacOS/*"))
    + glob.glob(os.path.expanduser("~/Library/Caches/ms-playwright/chromium_headless_shell-*/chrome-headless-shell-mac-arm64/chrome-headless-shell")))
_exe = _candidates[-1] if _candidates else None
with sync_playwright() as pw:
    b = pw.chromium.launch(executable_path=_exe) if _exe else pw.chromium.launch()
    pg = b.new_page(viewport={"width": 1560, "height": 1000})
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.add_init_script(f"localStorage.setItem('mrright_token','{TOKEN}');localStorage.setItem('mrright_lang','zh');")

    def shot(name):
        pg.screenshot(path=os.path.join(OUT, name + ".png"))
        print("shot:", name)

    pg.goto(BASE, wait_until="networkidle")
    pg.wait_for_selector(".kpis .kpi", timeout=10000)
    shot("01-dashboard")

    # --- 任务详情: 概览(预授权徽章) ---
    pg.evaluate(f"openTask('{T_MIXED}')")
    pg.wait_for_selector("#task-tabs", timeout=10000)
    pg.wait_for_timeout(900)
    shot("02-overview-preauth")

    # --- 模型 Tab: 矩阵四态 ---
    pg.click("#task-tabs .tab[data-tab='model']")
    pg.wait_for_timeout(800)
    pg.locator("#mtx-rows").scroll_into_view_if_needed()
    pg.wait_for_timeout(300)
    shot("03-matrix-mixed")

    # 状态筛选: 仅缺凭据
    pg.click("#task-pane .btn-group .btn:has-text('缺凭据')")
    pg.wait_for_timeout(400)
    shot("04-matrix-filter-norole")
    # 维度筛选: 点第一个维度 chip
    pg.click("#task-pane .btn-group .btn:has-text('全部')")
    pg.wait_for_timeout(300)
    pg.locator("#task-pane .chip").first.click()
    pg.wait_for_timeout(400)
    shot("05-matrix-filter-dim")
    pg.locator("#task-pane .chip.on").first.click()  # 取消筛选
    pg.wait_for_timeout(300)

    # --- 大缺口任务: 24 norole 警示条 ---
    pg.evaluate(f"openTask('{T_NOROLE}')")
    pg.wait_for_selector("#task-tabs", timeout=10000)
    pg.click("#task-tabs .tab[data-tab='model']")
    pg.wait_for_timeout(800)
    pg.locator("#task-pane .sec-t:has-text('编译测试计划')").scroll_into_view_if_needed()
    pg.wait_for_timeout(300)
    shot("06-matrix-24norole")

    # --- 活动流: 系统消息中文化 ---
    pg.evaluate(f"openTask('{T_ACTIVITY}')")
    pg.wait_for_selector("#task-tabs", timeout=10000)
    pg.click("#task-tabs .tab[data-tab='activity']")
    pg.wait_for_timeout(1500)
    # 滚动到含自动放行消息的位置
    pg.evaluate("""() => {
      const box = document.querySelector('#stream');
      const evs = [...box.querySelectorAll('.ev')];
      const hit = evs.find(e => e.innerText.includes('自动放行'));
      if (hit) hit.scrollIntoView({block:'center'});
    }""")
    pg.wait_for_timeout(400)
    shot("07-activity-zh-sysmsg")

    # --- EN 模式矩阵 ---
    pg.evaluate(f"openTask('{T_MIXED}')")
    pg.wait_for_selector("#task-tabs", timeout=10000)
    pg.click("#lang-sw button[aria-label='English']")
    pg.wait_for_timeout(900)
    pg.click("#task-tabs .tab[data-tab='model']")
    pg.wait_for_timeout(800)
    pg.locator("#mtx-rows").scroll_into_view_if_needed()
    pg.wait_for_timeout(300)
    shot("08-matrix-en")
    pg.click("#lang-sw button[aria-label='中文']")
    pg.wait_for_timeout(500)

    b.close()

real = [e for e in errors if "401" not in e and "net::ERR" not in e]
print("JS errors:", real if real else "none")
print("OUT:", OUT)
sys.exit(1 if real else 0)
