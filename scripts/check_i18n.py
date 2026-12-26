#!/usr/bin/env python3
"""i18n 覆盖率检查: 提取 index.html 中全部 t('…') 键与 data-i18n 属性,
核对 web/i18n.js 的 EN 词典是否全覆盖。漏译 = CI 失败。
用法: python3 scripts/check_i18n.py
"""
import re, sys, json, os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HTML = os.path.join(ROOT, "web", "index.html")
I18N = os.path.join(ROOT, "web", "i18n.js")

html = open(HTML, encoding="utf-8").read()
i18n_src = open(I18N, encoding="utf-8").read()

# 提取 t('…') / t("…") 的第一个参数(仅纯字符串字面量, 跳过含变量的模板)
keys = set()
for m in re.finditer(r"\bt\(\s*'((?:[^'\\]|\\.)*)'", html):
    keys.add(m.group(1).replace("\\'", "'"))
for m in re.finditer(r'\bt\(\s*"((?:[^"\\]|\\.)*)"', html):
    keys.add(m.group(1).replace('\\"', '"'))
# data-i18n="…"
for m in re.finditer(r'data-i18n="([^"]+)"', html):
    keys.add(m.group(1))
# t(EXPR || '字面量') 形态: 动态查表 + 字面量兜底。兜底键线上真会用到,
# 必须计入覆盖率, 否则漏译在未知取值时才暴露(见 BLOCK_KIND)。
for m in re.finditer(r"\bt\(\s*[^()'\"]*\|\|\s*'((?:[^'\\]|\\.)*)'", html):
    keys.add(m.group(1).replace("\\'", "'"))
# t(x.label) 形态: TASK_TABS / NAV 等常量表经字段间接引用(如 ${t(tb.label)})。
# 只提取「被 t(标识符.字段) 真正引用」的表, 不放宽为全部 label: 字面量,
# 避免把非 i18n 文案(靶机预设等自带 labelEn 的结构)误计入覆盖率。
# 先红后绿: 该形态曾漏掉 TASK_TABS 的 'LLM 记录'(英文界面回退中文)。
_tab_refs = set(re.findall(r"\bt\(\s*([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)\s*\)", html))
if _tab_refs:
    CJK0 = re.compile(r"[一-鿿]")
    for tbl in ("TASK_TABS", "NAV"):
        m = re.search(r"^const " + tbl + r"\s*=\s*\[", html, re.M)
        if not m:
            continue
        tail = html[m.start():]
        end = re.search(r"^\];", tail, re.M)
        body = tail[: end.end()] if end else tail
        for fld in {f for (_t, f) in _tab_refs}:
            for lm in re.finditer(r"\b" + fld + r":\s*'((?:[^'\\]|\\.)*)'", body):
                s = lm.group(1).replace("\\'", "'")
                if CJK0.search(s):
                    keys.add(s)

# 解析 EN 词典键(逐行 "key": )
en_keys = set()
for m in re.finditer(r'^\s*"((?:[^"\\]|\\.)*)"\s*:', i18n_src, re.M):
    en_keys.add(m.group(1).replace('\\"', '"'))

missing = sorted(k for k in keys if k not in en_keys)

# 未引用统计: 除 t()/data-i18n 外, 还识别经变量动态引用的键。
# 动态引用形态(本代码库固定模式, 逐一定向提取, 不做全局引号配对——
# 注释/字符串中的撇号会破坏全局配对):
#   1. NAV / TASK_TABS:  label:'仪表盘'
#   2. VIEW_TITLES:      dashboard:'仪表盘'
#   3. stLabel / about:  ['待启动','Created']  (zh,en 成对数组)
#   4. 语义映射表:       CELL_KIND / DIM_LABEL / BLOCK_KIND / SYS_MSG / SYS_MSG_PREFIX / Q_STATUS
#      这些表的值在运行时经 t(meta.label) / t(SYS_MSG[s]) 间接引用。
#      不识别它们会把线上真在用的译文误报成「可清理」, 照着删就砸翻译。
CJK = re.compile(r"[一-鿿]")
dynamic = set()
# 映射表内的中文字面量(键或值)一律视为已引用
for tbl in ("CELL_KIND", "DIM_LABEL", "BLOCK_KIND", "EVIDENCE_ROLE", "NOTIFY_KIND_LABEL", "NOTIFY_EVENT_LABEL", "NOTIFY_STATUS_LABEL", "ACT_KIND_LABEL", "GRAPH_REL_LABEL", "GRAPH_STATE_LABEL", "SYS_MSG", "SYS_MSG_ENUM", "SYS_MSG_PREFIX", "SYS_MSG_RES", "Q_STATUS", "NOISE_LABEL", "FIND_STATUS_LABEL"):
    m = re.search(r"^const " + tbl + r"\s*=\s*[\{\[]", html, re.M)
    if not m:
        continue
    # 从表首扫到该字面量的收尾行(顶层 }; 或 ];)
    tail = html[m.start():]
    end = re.search(r"^[\}\]];", tail, re.M)
    body = tail[: end.end()] if end else tail
    for lit in re.finditer(r"'((?:[^'\\]|\\.)*)'", body):
        s = lit.group(1).replace("\\'", "'")
        if CJK.search(s):
            dynamic.add(s)
for pat in (
    r"label:\s*'([^']+)'",
    r"group:\s*'([^']+)'",
    r"(?:dashboard|tasks|task_detail|approvals|questions|findings|traffic|rules|settings):\s*'([^']+)'",
    r"\[\s*'([^']+)'(?:\s*,\s*'[^']*')?\s*\]",
    r",\s*'([^']+)'\s*\]",
    r"\?\s*'([^']+)'\s*:",
):
    for m in re.finditer(pat, html):
        s = m.group(1)
        if CJK.search(s):
            dynamic.add(s)
unused = sorted(k for k in en_keys if k not in keys and k not in dynamic)

print(f"UI 文案键: {len(keys)} | EN 词典: {len(en_keys)}")
if missing:
    print(f"\n!!! EN 漏译 {len(missing)} 条:")
    for k in missing:
        print(f"  - {k}")
if unused:
    print(f"\n(提示) 词典中未被引用的键 {len(unused)} 条(可清理):")
    for k in unused[:20]:
        print(f"  · {k}")
if missing:
    sys.exit(1)
print("\n✓ i18n 覆盖率 100%: 全部 UI 文案键均有 EN 译文")
