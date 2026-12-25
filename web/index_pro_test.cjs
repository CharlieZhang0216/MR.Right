#!/usr/bin/env node
'use strict';
// 专业化漏洞字段 前端契约(通用, 零靶机特化)。
//
// 为什么需要: 后端 findings 新增 cwe/cvss/remediation(worker 写回, 服务端
// 清洗)。前端抽屉是操作员判断「先修哪个」的第一现场 —— 一旦 UI 编造平台
// 推导分数、把 0 分渲染成「零风险」、或 worker 可控文本未 esc, 操作员会被
// 误导甚至被注入。本测试锁死:
//   1. cvssMeta 只在有值时输出, 0/缺失不渲染(不伪造平台推导 —— 推导只在
//      报告层做, API 原值回传);
//   2. CVSS 定性分级与 v3.1 阈值一致(9.0/7.0/4.0);
//   3. 越界值(>10/负数)不渲染 —— 服务端已清洗, 前端再兜底不盲信;
//   4. 抽屉渲染 worker remediation 与 cwe/cvss, 全部 esc 防注入。

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');

const html = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
const inlineScript = html.match(/<script>([\s\S]*?)<\/script>/)[1];
new vm.Script(inlineScript, { filename: 'index.html' });

const lines = inlineScript.split('\n');

function declaration(name) {
  const start = lines.findIndex(line => line.startsWith(`function ${name}(`) || line.startsWith(`async function ${name}(`));
  assert.notEqual(start, -1, `missing production function ${name}`);
  if (lines[start].trimEnd().endsWith('}')) return lines[start];
  const top = /^(function |async function |const |let |var |\/\*|\/\/)/;
  let end = lines.findIndex((line, i) => i > start && top.test(line));
  if (end === -1) end = lines.length;
  while (end > start + 1 && lines[end - 1].trim() === '') end--;
  const src = lines.slice(start, end).join('\n');
  new vm.Script(src, { filename: `declaration:${name}` });
  return src;
}

function constant(name) {
  const start = lines.findIndex(line => line.startsWith(`const ${name} = `) || line.startsWith(`const ${name}=`));
  assert.notEqual(start, -1, `missing production constant ${name}`);
  const head = lines[start];
  if (/=\s*[\{\[]/.test(head) && /[\}\]];\s*$/.test(head) && (head.match(/[\{\[]/g) || []).length === (head.match(/[\}\]]/g) || []).length) return head;
  const end = lines.findIndex((line, i) => i > start && /^[\}\]];$/.test(line));
  assert.ok(end > start, `missing constant end for ${name}`);
  return lines.slice(start, end + 1).join('\n');
}

function ctxWith(cache = {}, hooks = {}) {
  const calls = { api: [], toast: [] };
  const context = vm.createContext({
    CUR: { cache, taskId: 't-1' },
    LANG: 'zh',
    t: (s, vars) => (vars ? s.replace(/\{(\w+)\}/g, (_, k) => vars[k]) : s),
    ic: () => '',
    $: hooks.$ || (() => ({ innerHTML: '' })),
    api: hooks.api || (async () => []),
    toast: (msg, kind) => calls.toast.push([msg, kind]),
    hydrateIcons: () => {},
    closeOverlay: () => {},
    esc: null, // 由生产源码注入
    sevBadge: () => '<span>SEV</span>',
    trustBadge: () => '<span>TRUST</span>',
    fmtFull: () => '2026-12-25 10:00',
    fmtTime: () => '12-25 10:00',
    renderEvidenceChain: () => '',
    retestNotice: () => 'notice',
    skepticNotice: () => 'notice',
    document: { body: { style: {} } },
    console,
  });
  const src = [declaration('esc'), declaration('cvssBand'), declaration('cvssMeta'),
    constant('FIND_STATUS_LABEL'), constant('FIND_STATUS_CLASS'), declaration('findStatusBadge'),
    declaration('renderFindingDrawer')];
  vm.runInContext(src.join('\n'), context);
  context.__calls = calls;
  return context;
}

const finding = (over = {}) => Object.assign({
  id: 'f-1', task_id: 't-1', title: 'IDOR on /api/orders/{id}', severity: 'high',
  detail: 'other users exposed', evidence: 'GET /api/orders/2 -> 200',
  status: 'open', verified: true, corroborated: true, contradicted: false,
  created_at: '2026-12-25T10:00:00Z', evidence_bindings: [],
}, over);

function drawerHTML(f) {
  let captured = '';
  const ctx = ctxWith({}, { $: () => ({ set innerHTML(v) { captured = v; }, get innerHTML() { return captured; } }) });
  ctx.renderFindingDrawer(f);
  return captured;
}

// PT-01: CVSS 定性分级阈值与 v3.1 一致
test('PT-01 cvssBand thresholds', () => {
  const ctx = ctxWith();
  assert.equal(ctx.cvssBand(9.0), 'critical');
  assert.equal(ctx.cvssBand(8.9), 'high');
  assert.equal(ctx.cvssBand(7.0), 'high');
  assert.equal(ctx.cvssBand(6.9), 'medium');
  assert.equal(ctx.cvssBand(4.0), 'medium');
  assert.equal(ctx.cvssBand(3.9), 'low');
  assert.equal(ctx.cvssBand(0.1), 'low');
  assert.equal(ctx.cvssBand(0), 'none');
});

// PT-02: 缺失/0 分不渲染(不编造)
test('PT-02 cvssMeta absent or zero renders nothing', () => {
  const ctx = ctxWith();
  assert.equal(ctx.cvssMeta(finding()), '');
  assert.equal(ctx.cvssMeta(finding({ cvss: 0 })), '');
});

// PT-03: 越界/垃圾值不渲染(服务端已清洗, 前端兜底)
test('PT-03 cvssMeta rejects out-of-range and garbage', () => {
  const ctx = ctxWith();
  assert.equal(ctx.cvssMeta(finding({ cvss: 11 })), '');
  assert.equal(ctx.cvssMeta(finding({ cvss: -1 })), '');
  assert.equal(ctx.cvssMeta(finding({ cvss: 'abc' })), '');
  assert.equal(ctx.cvssMeta(finding({ cvss: NaN })), '');
});

// PT-04: 合法分数渲染一位小数 + 分级
test('PT-04 cvssMeta renders score and band', () => {
  const ctx = ctxWith();
  const out = ctx.cvssMeta(finding({ cvss: 8.1 }));
  assert.ok(out.includes('8.1'), out);
  assert.ok(out.includes('CVSS'), out);
  assert.ok(/HIGH/i.test(out), out);
});

// PT-05: CWE 只在合法形态时渲染
test('PT-05 cvssMeta cwe validation', () => {
  const ctx = ctxWith();
  assert.ok(ctx.cvssMeta(finding({ cwe: 'CWE-639' })).includes('CWE-639'));
  assert.equal(ctx.cvssMeta(finding({ cwe: 'banana' })), '');
  assert.equal(ctx.cvssMeta(finding({ cwe: '<script>' })), '');
});

// PT-06: 抽屉展示 worker remediation
test('PT-06 drawer shows worker remediation', () => {
  const h = drawerHTML(finding({ cwe: 'CWE-639', cvss: 7.5, remediation: 'Enforce owner check on GET /api/orders/{id}.' }));
  assert.ok(h.includes('Enforce owner check'), 'remediation text missing');
  assert.ok(h.includes('CWE-639'), 'cwe missing');
  assert.ok(h.includes('7.5'), 'cvss missing');
});

// PT-07: worker 未提供时抽屉不伪造 CWE/CVSS/修复建议
test('PT-07 drawer does not fabricate absent pro fields', () => {
  const h = drawerHTML(finding());
  assert.ok(!h.includes('CWE-'), 'must not fabricate CWE');
  assert.ok(!/CVSS[^<]*\d/.test(h), 'must not fabricate CVSS score');
});

// PT-08: XSS —— worker 可控 remediation/cwe/title 完整实体形态
test('PT-08 drawer escapes worker-controlled pro text', () => {
  const payload = '<img src=x onerror=alert(1)>';
  const h = drawerHTML(finding({
    remediation: payload, title: payload,
    cwe: 'CWE-639', cvss: 7.5,
  }));
  assert.ok(!h.includes(payload), 'raw payload must not appear');
  assert.ok(h.includes('&lt;img src=x onerror=alert(1)&gt;'), 'escaped entity form must appear');
});