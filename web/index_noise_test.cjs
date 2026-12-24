#!/usr/bin/env node
'use strict';
// Noise Governor 前端契约(通用, 零靶机特化)。
//
// 为什么需要: 节流是平台约束不是目标防御 —— 一旦 UI 把「排队后真实转发」
// 渲染成「拦截」, 或把等待时长吞掉, 操作员会把平台减速误读成目标不可达,
// 覆盖判定与证据链双双失真。本测试锁死:
//   1. 档位徽章语义(默认 relaxed 不醒目, 收紧才警示);
//   2. throttle_wait_ms>0 的流量仍渲染为「放行」, 等待诚实可见;
//   3. denied 与 throttle 两种标注互不冒充;
//   4. 未知档位原样显示, 不吞。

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
  if (/=\s*[\{\[]/.test(head) && /[\}\]];\s*$/.test(head)) return head;
  const end = lines.findIndex((line, i) => i > start && /^[\}\]];$/.test(line));
  assert.ok(end > start, `missing constant end for ${name}`);
  return lines.slice(start, end + 1).join('\n');
}

function ctxWith(cache = {}) {
  const context = vm.createContext({
    CUR: { cache, taskTab: 'traffic' },
    LANG: 'zh',
    t: (s, vars) => (vars ? s.replace(/\{(\w+)\}/g, (_, k) => vars[k]) : s),
    ic: () => '',
    $: () => null,
    hydrateIcons: () => {},
    emptyState: (icon, title, hint) => `<div class="empty">${title}${hint || ''}</div>`,
    truncate: (s, n) => { s = String(s == null ? '' : s); return s.length > n ? s.slice(0, n) + '…' : s; },
    fmtTime: () => '2026-11-24 10:00',
    num: n => String(n == null ? 0 : n),
    objBars: () => '',
    console,
  });
  const src = [constant('NOISE_LABEL'), declaration('esc'), declaration('noiseBadge'), declaration('paneTraffic')];
  vm.runInContext(src.join('\n'), context);
  return context;
}

// ---------- 1. 档位徽章 ----------

test('NG-01: relaxed badge is plain; tightened profiles are visually distinct', () => {
  const c = ctxWith();
  const badge = vm.runInContext('noiseBadge', c);
  const relaxed = badge('relaxed');
  assert.ok(relaxed.includes('b-plain'), 'default profile must not alarm');
  assert.ok(relaxed.includes('不限速'));
  assert.ok(badge('moderate').includes('b-info'));
  assert.ok(badge('strict').includes('b-warn'));
  // 缺省/空 = relaxed(现行为), 不得凭空渲染成收紧
  assert.ok(badge(undefined).includes('不限速'));
  assert.ok(badge('').includes('b-plain'));
});

test('NG-02: unknown profile is shown verbatim, never swallowed', () => {
  const out = vm.runInContext('noiseBadge', ctxWith())('turbo');
  assert.ok(out.includes('turbo'));
});

// ---------- 2. 节流 ≠ 拦截 ----------

function trafficRow(over = {}) {
  return Object.assign({
    id: 1, task_id: 't-1', host: 'shop.test:8080', method: 'GET',
    url: 'http://shop.test:8080/api/x', status_code: 200, denied: false,
    deny_reason: '', duration_ms: 12, created_at: '2026-11-24T10:00:00Z',
    resp_len: 100, throttle_wait_ms: 0,
  }, over);
}

function renderTraffic(rows) {
  const c = ctxWith({ tt: rows, tmeta: { total: rows.length, denied: rows.filter(r => r.denied).length } });
  return vm.runInContext('paneTraffic', c)();
}

test('NG-03: throttled-but-forwarded traffic renders as passed, wait honestly visible', () => {
  const out = renderTraffic([trafficRow({ throttle_wait_ms: 1500 })]);
  assert.ok(out.includes('节流等待'), 'queue wait must be visible');
  assert.ok(out.includes('1500'), 'wait duration must come from data');
  assert.ok(!out.includes('b-err'), 'throttled traffic must not render as blocked');
  assert.ok(!out.includes('⛔'), 'no deny marker for a forwarded request');
});

test('NG-04: denied traffic keeps its deny marker; zero wait adds no throttle noise', () => {
  const denied = renderTraffic([trafficRow({ denied: true, deny_reason: 'out-of-scope', status_code: 0 })]);
  assert.ok(denied.includes('⛔'));
  assert.ok(denied.includes('out-of-scope'));
  const plain = renderTraffic([trafficRow()]);
  assert.ok(!plain.includes('节流等待'), 'unthrottled traffic must not fabricate a wait annotation');
});

test('NG-05: denied AND throttled keeps both facts distinct', () => {
  // 理论上 denied 请求不排队, 但脏数据/旧记录并存时两种标注都不得吞。
  const out = renderTraffic([trafficRow({ denied: true, deny_reason: 'policy', throttle_wait_ms: 200 })]);
  assert.ok(out.includes('⛔'));
  assert.ok(out.includes('节流等待'));
});
