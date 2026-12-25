#!/usr/bin/env node
'use strict';
// 控制台视觉友好化契约(通用, 零靶机特化)。
//
// 为什么需要: 「界面活泼、对客户绝对友好」不能靠一次截图验收 —— 主题令牌
// 是全部界面的单一来源, 一旦回退成灰暗平面风、或只在深色主题下加了渐变
// 而浅色主题漏掉, 客户第一眼体验就崩。本测试锁死结构性承诺:
//   1. 双主题都定义品牌渐变与柔和阴影令牌(单一来源, 不许硬编码散落);
//   2. 主按钮/活跃导航/活跃 tab/KPI 卡消费渐变或彩色令牌(活泼不是口号);
//   3. 空态有插画式图标容器(引导感), emptyState 输出该容器;
//   4. 概览页有面向客户的「下一步指引」卡片(不是只有冷冰冰 KPI);
//   5. 语义色令牌(ok/warn/err/crit/high)双主题齐备 —— 活泼不牺牲可读性。

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');

const html = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
const inlineScript = html.match(/<script>([\s\S]*?)<\/script>/)[1];
new vm.Script(inlineScript, { filename: 'index.html' });

const css = html.match(/<style>([\s\S]*?)<\/style>/)[1];
const themeBlock = (name) => {
  const m = css.match(new RegExp(`\\[data-theme="${name}"\\]\\{([\\s\\S]*?)\\n\\}`));
  assert.ok(m, `missing theme block ${name}`);
  return m[1];
};
const lines = inlineScript.split('\n');
function declaration(name) {
  const start = lines.findIndex(line => line.startsWith(`function ${name}(`) || line.startsWith(`async function ${name}(`));
  assert.notEqual(start, -1, `missing production function ${name}`);
  const top = /^(function |async function |const |let |var |\/\*|\/\/)/;
  let end = lines.findIndex((line, i) => i > start && top.test(line));
  if (end === -1) end = lines.length;
  while (end > start + 1 && lines[end - 1].trim() === '') end--;
  return lines.slice(start, end).join('\n');
}

// TH-01: 双主题品牌渐变令牌
test('TH-01 both themes define brand gradient token', () => {
  for (const th of ['dark', 'light']) {
    assert.ok(/--grad-brand:\s*linear-gradient/.test(themeBlock(th)), `${th} missing --grad-brand`);
  }
});

// TH-02: 双主题语义色齐备(活泼不牺牲可读性)
test('TH-02 both themes keep full semantic palette', () => {
  for (const th of ['dark', 'light']) {
    const b = themeBlock(th);
    for (const v of ['--ok:', '--warn:', '--err:', '--crit:', '--high:', '--med:', '--low:', '--pur:']) {
      assert.ok(b.includes(v), `${th} missing ${v}`);
    }
  }
});

// TH-03: 主按钮消费渐变
test('TH-03 primary button uses brand gradient', () => {
  const m = css.match(/\.btn-primary\{[^}]*\}/);
  assert.ok(m, 'missing .btn-primary rule');
  assert.ok(/var\(--grad-brand\)/.test(m[0]), 'primary button must consume --grad-brand');
});

// TH-04: 活跃导航与活跃 tab 有渐变/彩色强调
test('TH-04 active nav and tab carry accent emphasis', () => {
  const nav = css.match(/\.nav-i\.active\{[^}]*\}/);
  assert.ok(nav && /var\(--acc/.test(nav[0]), 'active nav must use accent tokens');
  const tab = css.match(/\.tab\.on\{[^}]*\}/);
  assert.ok(tab && /var\(--acc\)/.test(tab[0]), 'active tab must use accent');
  // tab 底部指示条升级为渐变(活泼细节)
  assert.ok(/\.tab\.on\{[^}]*border-image|\.tab\.on::after/.test(css), 'active tab needs a lively indicator (gradient underline)');
});

// TH-05: KPI 卡有彩色氛围(渐变底晕), 不是平面灰卡
test('TH-05 KPI cards carry color ambience', () => {
  assert.ok(/\.kpi::after\{[^}]*radial-gradient|\.kpi\{[^}]*--grad/.test(css),
    'KPI cards need a soft color glow layer');
});

// TH-06: 空态图标容器(插画感) + emptyState 消费
test('TH-06 empty state has icon bubble container', () => {
  assert.ok(/\.t-empty \.e-ic\{[^}]*background/.test(css), 'missing .t-empty .e-ic bubble style');
  const src = declaration('emptyState');
  assert.ok(src.includes('e-ic'), 'emptyState must render the icon bubble');
  const ctx = vm.createContext({ esc: s => String(s), ic: () => '<svg></svg>' });
  vm.runInContext(src, ctx);
  const out = ctx.emptyState('bug', '标题', '提示');
  assert.ok(out.includes('e-ic') && out.includes('标题') && out.includes('提示'));
});

// TH-07: 概览页客户指引卡(下一步做什么, 人话)
test('TH-07 overview renders customer next-step guide', () => {
  const src = declaration('paneOverview');
  assert.ok(/nextSteps|下一步/.test(src), 'overview must include a plain-language next-step guide');
  assert.ok(/guide-card|guideCard|next-guide/.test(src + css), 'guide needs a dedicated friendly card style');
});

// TH-08: 指引文案随任务状态变化(运行中/终态给不同引导, 不是死文案)
test('TH-08 next-step guide adapts to task status', () => {
  const start = lines.findIndex(l => l.startsWith('function nextStepsGuide('));
  assert.notEqual(start, -1, 'missing nextStepsGuide');
  const src = declaration('nextStepsGuide');
  assert.ok(/running/.test(src) && /done|stopped|failed/.test(src),
    'guide must branch on running vs terminal states');
});

// TH-09: 圆角与柔和阴影令牌升级(活泼但不刺眼)
test('TH-09 radius and shadow tokens stay soft and consistent', () => {
  const root = css.match(/:root\{([\s\S]*?)\n\}/)[1];
  const rlg = root.match(/--r-lg:(\d+)px/);
  assert.ok(rlg && Number(rlg[1]) >= 10, '--r-lg must stay >= 10px');
  for (const th of ['dark', 'light']) {
    assert.ok(/--sh-2:/.test(themeBlock(th)), `${th} missing soft shadow token`);
  }
});