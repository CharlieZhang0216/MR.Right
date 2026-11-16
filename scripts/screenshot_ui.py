#!/usr/bin/env python3
"""Web UI 截图: 登录后截取仪表盘/任务详情/审批/流量, 验证前端可用。"""
import os, sys, json, time
from playwright.sync_api import sync_playwright

ROOT = "/Users/charlie/Mr.Right"
EXE = os.path.expanduser("~/Library/Caches/ms-playwright/chromium_headless_shell-1228/chrome-headless-shell-mac-arm64/chrome-headless-shell")
API = "http://localhost:8790"
OUT = os.path.join(ROOT, "docs", "screenshots")
os.makedirs(OUT, exist_ok=True)

# 先用 API 登录拿 token
import urllib.request
body = json.dumps({"username":"admin","password":"mrright-demo-2026"}).encode()
req = urllib.request.Request(API+"/api/auth/login", data=body, headers={"Content-Type":"application/json"})
tok = json.load(urllib.request.urlopen(req, timeout=10))["token"]

# 拿最近任务 id
req = urllib.request.Request(API+"/api/tasks", headers={"Authorization":"Bearer "+tok})
tasks = json.load(urllib.request.urlopen(req, timeout=10))
task_id = tasks[0]["id"] if tasks else None

with sync_playwright() as p:
    b = p.chromium.launch(executable_path=EXE)
    pg = b.new_page(viewport={"width":1280,"height":860})
    pg.goto(API)
    pg.wait_for_timeout(500)
    # 注入 token
    pg.evaluate(f"localStorage.setItem('mrright_token','{tok}')")
    pg.reload(); pg.wait_for_timeout(1200)

    pg.screenshot(path=f"{OUT}/01-dashboard.png")
    print("shot dashboard")

    # 任务列表
    pg.evaluate("nav('tasks')"); pg.wait_for_timeout(1000)
    pg.screenshot(path=f"{OUT}/02-tasks.png"); print("shot tasks")

    # 任务详情(活动流)
    if task_id:
        pg.evaluate(f"openTask('{task_id}')"); pg.wait_for_timeout(1500)
        pg.screenshot(path=f"{OUT}/03-task-detail.png", full_page=True); print("shot task detail")

    # 漏洞
    pg.evaluate("nav('findings')"); pg.wait_for_timeout(1000)
    pg.screenshot(path=f"{OUT}/04-findings.png"); print("shot findings")

    # 流量
    pg.evaluate("nav('traffic')"); pg.wait_for_timeout(1000)
    pg.screenshot(path=f"{OUT}/05-traffic.png"); print("shot traffic")

    # 规则
    pg.evaluate("nav('rules')"); pg.wait_for_timeout(1000)
    pg.screenshot(path=f"{OUT}/06-rules.png"); print("shot rules")

    b.close()
print("DONE ->", OUT)
