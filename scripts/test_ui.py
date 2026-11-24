#!/usr/bin/env python3
"""Mr.Right 控制台 UI 浏览器实测: 页面渲染 / 交互 / i18n / 无 console 错误。

用法:
  MRRIGHT_PASS=<管理员密码> python3 scripts/test_ui.py
环境变量:
  MRRIGHT_API   控制台地址(默认 http://localhost:8790)
  MRRIGHT_USER  管理员用户名(默认 admin)
  MRRIGHT_PASS  管理员密码(必填)
依赖: pip install playwright && playwright install chromium
"""
import os, sys, json, tempfile
from playwright.sync_api import sync_playwright

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE = os.environ.get("MRRIGHT_API", "http://localhost:8790")
USERNAME = os.environ.get("MRRIGHT_USER", "admin")
PASSWORD = os.environ.get("MRRIGHT_PASS", "")
if not PASSWORD:
    print("错误: 请设置环境变量 MRRIGHT_PASS"); sys.exit(1)

# 私有实例截图不得直接写入公开展示目录；每轮独占新目录，保留旧产物。
SHOT_ROOT = os.path.join(ROOT, "artifacts", "ui")
os.makedirs(SHOT_ROOT, exist_ok=True)
SHOT_DIR = tempfile.mkdtemp(prefix="run-", dir=SHOT_ROOT)

results = []
def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print(f"  {'PASS' if ok else 'FAIL'}  {name}" + (f"  [{detail}]" if detail else ""))

def main():
    errors = []
    with sync_playwright() as p:
        b = p.chromium.launch()
        pg = b.new_page(viewport={"width":1440,"height":900})
        pg.on("pageerror", lambda e: errors.append(f"pageerror: {e}"))
        pg.on("console", lambda m: errors.append(f"console.{m.type}: {m.text}") if m.type=="error" else None)

        # --- 登录页 ---
        pg.goto(BASE, wait_until="networkidle")
        pg.wait_for_timeout(500)
        check("登录页渲染", pg.locator("#auth-wrap").is_visible() or pg.locator("#app").is_visible())

        # 若已登录会直接进 app; 否则填表单登录
        if pg.locator("#auth-wrap").is_visible():
            pg.fill("#login-user", USERNAME)
            pg.fill("#login-pass", PASSWORD)
            pg.click("#login-btn")
            pg.wait_for_timeout(1200)
        check("登录后进入主应用", pg.locator("#app").is_visible())

        # --- 仪表盘 ---
        pg.wait_for_selector(".kpis .kpi", timeout=8000)
        kpi_n = pg.locator(".kpis .kpi").count()
        check("仪表盘 KPI 卡片", kpi_n >= 5, f"{kpi_n} 张")
        check("侧边栏导航渲染", pg.locator(".nav-i").count() >= 7)
        check("SVG 图标注入", pg.locator("svg.ic").count() > 10)
        pg.screenshot(path=f"{SHOT_DIR}/ui-01-dashboard.png")

        # --- 主题切换 ---
        theme_before = pg.evaluate("document.documentElement.dataset.theme")
        pg.click(".sb-user")
        pg.wait_for_timeout(400)
        theme_after = pg.evaluate("document.documentElement.dataset.theme")
        check("明暗主题切换", theme_before != theme_after, f"{theme_before}->{theme_after}")
        pg.screenshot(path=f"{SHOT_DIR}/ui-02-light-theme.png")
        pg.click(".sb-user"); pg.wait_for_timeout(300)  # 切回

        # --- 任务页 ---
        pg.click(".nav-i[data-view='tasks']")
        pg.wait_for_selector("#task-rows", timeout=8000)
        pg.wait_for_timeout(600)
        rows = pg.locator("#task-rows tbody tr").count()
        check("任务列表渲染", rows > 0, f"{rows} 行")

        # 新建任务模态(语言无关: 定位 topbar 里的 primary 按钮)
        pg.click("#tb-actions .btn-primary")
        pg.wait_for_timeout(500)
        check("新建任务模态打开", pg.locator(".modal").is_visible())
        check("scope 预设芯片", pg.locator("#nt-presets .chip").count() >= 10)
        # 表单校验
        pg.fill("#nt-title", "")
        pg.click("#nt-submit")
        pg.wait_for_timeout(400)
        check("表单校验提示", pg.locator(".err-msg").count() > 0)
        pg.screenshot(path=f"{SHOT_DIR}/ui-03-new-task-modal.png")
        pg.keyboard.press("Escape")
        pg.wait_for_timeout(300)
        if pg.locator(".modal").count():
            pg.click(".modal-h .btn-ghost")
        pg.wait_for_timeout(300)

        # --- 任务详情 ---
        pg.locator("#task-rows tbody tr td .strong").first.click()
        pg.wait_for_selector("#task-tabs", timeout=8000)
        pg.wait_for_timeout(800)
        tabs = pg.locator("#task-tabs .tab").count()
        check("任务详情 Tab 栏", tabs == 7, f"{tabs} 个 tab")
        check("导出报告菜单存在", pg.locator(".tb-actions .menu").count() > 0)
        pg.screenshot(path=f"{SHOT_DIR}/ui-04-task-overview.png")

        # 概览页有 KPI + severity bar 或空态
        pane_txt = pg.locator("#task-pane").inner_text()
        check("概览 Tab 有内容", len(pane_txt) > 50, f"{len(pane_txt)} 字符")

        # 切到漏洞 Tab
        pg.click("#task-tabs .tab[data-tab='findings']")
        pg.wait_for_timeout(600)
        if pg.locator("#task-pane tbody tr").count() > 0:
            check("漏洞 Tab 表格渲染", True, f"{pg.locator('#task-pane tbody tr').count()} 行")
            # 打开抽屉
            pg.locator("#task-pane tbody tr").first.click()
            pg.wait_for_timeout(600)
            check("漏洞详情抽屉", pg.locator(".drawer").is_visible())
            drawer_txt = pg.locator(".drawer-b").inner_text()
            check("抽屉含证据/可信度", any(k in drawer_txt for k in ("证据","可信度","Evidence","confidence")))
            pg.screenshot(path=f"{SHOT_DIR}/ui-05-finding-drawer.png")
            pg.keyboard.press("Escape")
            pg.wait_for_timeout(400)
        else:
            check("漏洞 Tab 空态", "暂无" in pg.locator("#task-pane").inner_text())

        # 活动流 Tab
        pg.click("#task-tabs .tab[data-tab='activity']")
        pg.wait_for_timeout(500)
        pg.click("#task-pane .card-h .btn:has(svg)")  # 语言无关: 卡片头部的重载按钮
        pg.wait_for_timeout(1200)
        evs = pg.locator("#stream .ev").count()
        check("活动流事件渲染", evs > 0, f"{evs} 条事件")
        pg.screenshot(path=f"{SHOT_DIR}/ui-06-activity-stream.png")

        # 流量 Tab
        pg.click("#task-tabs .tab[data-tab='traffic']")
        pg.wait_for_timeout(700)
        check("流量 Tab 渲染", len(pg.locator("#task-pane").inner_text()) > 50)

        # 审批 Tab
        pg.click("#task-tabs .tab[data-tab='approvals']")
        pg.wait_for_timeout(500)
        check("审批 Tab 渲染", len(pg.locator("#task-pane").inner_text()) > 30)

        # 意图 Tab
        pg.click("#task-tabs .tab[data-tab='intents']")
        pg.wait_for_timeout(500)
        check("意图 Tab 渲染", len(pg.locator("#task-pane").inner_text()) > 30)

        # --- 全局审批页 ---
        pg.click(".nav-i[data-view='approvals']")
        pg.wait_for_timeout(700)
        check("全局审批页", pg.locator("#appr-rows").count() > 0)
        pg.screenshot(path=f"{SHOT_DIR}/ui-07-approvals.png")

        # --- 漏洞库 ---
        pg.click(".nav-i[data-view='findings']")
        pg.wait_for_timeout(700)
        check("漏洞库页", pg.locator("#find-rows").count() > 0)
        pg.screenshot(path=f"{SHOT_DIR}/ui-08-findings-library.png")

        # --- 流量留痕 ---
        pg.click(".nav-i[data-view='traffic']")
        pg.wait_for_timeout(700)
        check("流量留痕页", pg.locator("#tr-rows").count() > 0)

        # --- 规则 ---
        pg.click(".nav-i[data-view='rules']")
        pg.wait_for_timeout(700)
        rules_rows = pg.locator(".card tbody tr").count()
        check("拦截规则页", rules_rows > 0, f"{rules_rows} 条规则")
        pg.screenshot(path=f"{SHOT_DIR}/ui-09-rules.png")

        # --- 设置 ---
        pg.click(".nav-i[data-view='settings']")
        pg.wait_for_timeout(700)
        check("设置页 LLM 表单", pg.locator("#s-url").count() > 0)
        check("设置页审批策略", pg.locator("#s-appr").count() > 0)
        pg.screenshot(path=f"{SHOT_DIR}/ui-10-settings.png")

        # --- 移动端响应式 ---
        pg.set_viewport_size({"width":390,"height":844})
        pg.wait_for_timeout(500)
        check("移动端汉堡菜单可见", pg.locator("#sb-toggle").is_visible())
        pg.click("#sb-toggle")
        pg.wait_for_timeout(400)
        check("移动端侧边栏打开", pg.locator("#sidebar").evaluate("el=>el.classList.contains('open')"))
        pg.screenshot(path=f"{SHOT_DIR}/ui-11-mobile.png")
        pg.set_viewport_size({"width":1440,"height":900})

        # --- i18n: 切换 EN ---
        pg.set_viewport_size({"width":1440,"height":900})
        pg.click(".nav-i[data-view='dashboard']")
        pg.wait_for_timeout(700)
        pg.click("#lang-sw button[aria-label='English']")
        pg.wait_for_timeout(900)
        check("EN: html lang 更新", pg.evaluate("document.documentElement.lang") == "en")
        nav_txt = pg.locator("#sb-nav").inner_text()
        check("EN: 导航已翻译", "Dashboard" in nav_txt and "仪表盘" not in nav_txt, nav_txt.replace("\n","|")[:60])
        body_txt = pg.locator("#content").inner_text().lower()
        # 注: KPI 标签有 CSS text-transform:uppercase, innerText 取出是大写 → 断言用 lower()
        check("EN: 仪表盘 KPI 标签已翻译", all(k in body_txt for k in ("total tasks","findings")), body_txt[:80].replace("\n","|"))
        check("EN: 仪表盘 UI 无关键中文残留", not any(k in body_txt for k in ("任务总数","发现漏洞","最近任务","严重度分布")))
        check("EN: KPI 卡片仍在", pg.locator(".kpis .kpi").count() >= 5)
        # 切到任务页 EN 检查
        pg.click(".nav-i[data-view='tasks']")
        pg.wait_for_timeout(700)
        hdr = pg.locator("#task-rows thead").inner_text().lower()
        check("EN: 任务表头已翻译", "status" in hdr or "created" in hdr, hdr.replace("\n","|")[:60])
        pg.screenshot(path=f"{SHOT_DIR}/ui-13-en-tasks.png")
        # 任务详情 EN
        pg.locator("#task-rows tbody tr td .strong").first.click()
        pg.wait_for_selector("#task-tabs", timeout=8000)
        pg.wait_for_timeout(900)
        tabs_txt = pg.locator("#task-tabs").inner_text()
        check("EN: 任务详情 Tab 已翻译", "Overview" in tabs_txt and "Findings" in tabs_txt, tabs_txt.replace("\n","|")[:70])
        cjk2 = pg.evaluate("""el => (el.innerText.match(/[一-鿿]/g)||[]).length""", pg.locator("#task-tabs").element_handle())
        check("EN: Tab 栏无中文残留", cjk2 == 0)
        pg.screenshot(path=f"{SHOT_DIR}/ui-14-en-task-detail.png")
        # 持久化: 刷新后仍是 EN
        pg.reload(wait_until="networkidle")
        pg.wait_for_timeout(900)
        check("EN: 刷新后语言持久化", pg.evaluate("document.documentElement.lang") == "en")
        # 切回 zh
        pg.click("#lang-sw button[aria-label='中文']")
        pg.wait_for_timeout(800)
        check("切回中文", pg.locator("#sb-nav").inner_text().find("仪表盘") >= 0)

        # --- console 错误 ---
        # 过滤无害告警(EventSource 重连等)
        real_err = [e for e in errors if "401" not in e and "net::ERR" not in e]
        check("无 JS 运行时错误", len(real_err) == 0, "; ".join(real_err[:3]))

        b.close()

    print()
    passed = sum(1 for _,ok,_ in results if ok)
    print(f"===== {passed}/{len(results)} PASS =====")
    return 0 if passed == len(results) else 1

if __name__ == "__main__":
    sys.exit(main())
