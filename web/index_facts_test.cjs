#!/usr/bin/env node
'use strict';
// 事实与声明 / 过程检索 前端契约(通用, 零靶机特化)。
//
// 为什么需要: 后端的事实链(facts)、不适用声明(dispositions)、语义派生关闭
// (derived)与过程 trace 检索都是「可审」承诺的一部分 —— 一旦 UI 把派生混进
// 原始声明、把 invalidated 渲染成有效事实、或用窗口行数冒充全量命中数,
// 操作员就会基于错误的覆盖判断做决策。本测试锁死:
//   1. 事实状态徽章语义(established/invalidated/未知不吞);
//   2. 原始声明与 derived 分区呈现, 派生带溯源与「关闭≠安全」提示;
//   3. trace 检索命中数诚实(matched 全量 vs 展示窗口, has_more 明示);
//   4. 检索条件跨重渲染保留(SSE 刷新不吃掉打了一半的关键词);
//   5. 全部 worker 可控文本 esc 防注入(正向断言: 完整实体形态)。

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
    CUR: { cache, taskId: 't-1', taskTab: 'facts', view: 'task_detail' },
    LANG: 'zh',
    t: (s, vars) => (vars ? s.replace(/\{(\w+)\}/g, (_, k) => vars[k]) : s),
    ic: () => '',
    $: hooks.$ || (() => null),
    api: hooks.api || (async url => { calls.api.push(url); return { items: [], matched: 0, has_more: false }; }),
    toast: (msg, kind) => calls.toast.push([msg, kind]),
    renderTaskPane: () => {},
    hydrateIcons: () => {},
    emptyState: (icon, title, hint) => `<div class="empty">${title}${hint || ''}</div>`,
    truncate: (s, n) => { s = String(s == null ? '' : s); return s.length > n ? s.slice(0, n) + '…' : s; },
    fmtTime: () => '2026-11-24 10:00',
    num: n => String(n == null ? 0 : n),
    listItems: r => (Array.isArray(r) ? r : (r && Array.isArray(r.items) ? r.items : [])),
    URLSearchParams,
    console,
  });
  const src = [constant('FACT_STATUS'), constant('DISP_STATUS'), constant('TRACE_FILTER'),
    declaration('esc'), declaration('factStatusBadge'), declaration('dispStatusBadge'), declaration('paneFacts'),
    declaration('paneTraces'), declaration('loadTaskTraces'), declaration('submitTraceSearch')];
  vm.runInContext(src.join('\n'), context);
  context.__calls = calls;
  return context;
}

const fact = (over = {}) => Object.assign({
  key: 'session.admin', value: 'admin cookie obtained', evidence: 'POST /login 200 + /admin 200',
  status: 'established', intent_id: 'i-abcdef123456', updated_at: '2026-11-24T10:00:00Z',
}, over);
const disp = (over = {}) => Object.assign({
  dimension: 'surface:/api/payment', reason: 'all probes 404, feature absent',
  status: 'not_applicable', traffic_id: 42, evidence_request: 'GET http://shop.test:8080/api/payment',
  evidence_status: 404, updated_at: '2026-11-24T10:00:00Z',
}, over);
const trace = (over = {}) => Object.assign({
  id: 7, intent_id: 'i-abcdef123456', objective: 'probe payment endpoints',
  kind: 'observation', payload: '{"msg":"hidden param debug=1 leaked in 500"}',
  created_at: '2026-11-24T10:00:00Z',
}, over);

// ---------- 1. 事实链 ----------

test('FT-01: empty state explains what facts/dispositions are', () => {
  const out = vm.runInContext('paneFacts', ctxWith({ tfacts: { facts: [], waiting_intents: [] }, tdisp: { dispositions: [], derived: [] } }))();
  assert.ok(out.includes('暂无事实与声明'));
});

test('FT-02: fact statuses render distinct badges, unknown status is not swallowed', () => {
  const c = ctxWith();
  const badge = vm.runInContext('factStatusBadge', c);
  assert.match(badge('established'), /b-ok/);
  assert.match(badge('established'), /已确立/);
  assert.match(badge('invalidated'), /b-err/);
  assert.match(badge('invalidated'), /已失效/);
  const unknown = badge('weird');
  assert.ok(unknown.includes('weird'));
  assert.ok(!/已确立|已失效/.test(unknown));
});

test('FT-03: facts chain shows key/value/evidence and invalidated facts stay visible', () => {
  const c = ctxWith({
    tfacts: { facts: [fact(), fact({ key: 'session.operator', status: 'invalidated', value: 'expired cookie' })], waiting_intents: [] },
    tdisp: { dispositions: [], derived: [] },
  });
  const out = vm.runInContext('paneFacts', c)();
  assert.ok(out.includes('session.admin'));
  assert.ok(out.includes('admin cookie obtained'));
  assert.ok(out.includes('POST /login 200 + /admin 200'), 'evidence must be shown, not hidden');
  assert.ok(out.includes('session.operator'), 'invalidated fact must stay auditable');
  assert.ok(out.includes('已失效'));
});

test('FT-04: waiting intents list their missing fact requirements', () => {
  const c = ctxWith({
    tfacts: { facts: [], waiting_intents: [{ intent_id: 'i-1', objective: 'test admin panel', requires: ['session.admin', 'role.admin'] }] },
    tdisp: { dispositions: [], derived: [] },
  });
  const out = vm.runInContext('paneFacts', c)();
  assert.ok(out.includes('test admin panel'));
  assert.ok(out.includes('session.admin'));
  assert.ok(out.includes('role.admin'));
});

// ---------- 2. 声明与派生分区 ----------

test('FT-05: original dispositions and derived closures render in separate sections', () => {
  const c = ctxWith({
    tfacts: { facts: [], waiting_intents: [] },
    tdisp: {
      dispositions: [disp()],
      derived: [{ dimension: 'payment-state', reason: 'derived from surface:/api/payment: all probes failed' }],
    },
  });
  const out = vm.runInContext('paneFacts', c)();
  assert.ok(out.includes('surface:/api/payment'));
  assert.ok(out.includes('GET http://shop.test:8080/api/payment'), 'evidence request must be visible');
  assert.ok(out.includes('404'));
  assert.ok(out.includes('payment-state'));
  assert.ok(out.includes('derived from surface:/api/payment'), 'derived closure must keep its provenance');
  assert.ok(out.includes('关闭≠安全'), 'derived closure must not read as a safety verdict');
  // 派生不得混入原始声明区: 原始声明计数只数 dispositions
  const origSection = out.split('语义派生')[0];
  assert.ok(!origSection.includes('payment-state'), 'derived item leaked into the original dispositions section');
});

test('FT-06: reopened disposition is visually distinct from not_applicable', () => {
  const c = ctxWith({
    tfacts: { facts: [], waiting_intents: [] },
    tdisp: { dispositions: [disp({ status: 'reopened' })], derived: [] },
  });
  const out = vm.runInContext('paneFacts', c)();
  assert.ok(out.includes('已重开'));
  assert.match(out, /b-warn/);
});

// ---------- 3. trace 检索 ----------

test('FT-07: traces pane offers search input and kind filter before any search', () => {
  const out = vm.runInContext('paneTraces', ctxWith({}))();
  assert.ok(out.includes('id="trace-q"'));
  assert.ok(out.includes('id="trace-kind"'));
  assert.ok(out.includes('submitTraceSearch()'));
});

test('FT-08: matched count is the full corpus count, window size is honest', () => {
  const c = ctxWith({ ttraces: { items: [trace(), trace({ id: 8 })], matched: 57, has_more: true } });
  const out = vm.runInContext('paneTraces', c)();
  assert.ok(out.includes('57'), 'full matched count must come from server, not window length');
  assert.ok(out.includes('2'), 'window size must be shown');
  assert.ok(/还有更早|未展示/.test(out), 'has_more must be disclosed, not silently truncated');
  assert.ok(out.includes('hidden param debug=1 leaked in 500'), 'payload observation must be readable');
});

test('FT-09: no has_more hint when the window covers all matches', () => {
  const c = ctxWith({ ttraces: { items: [trace()], matched: 1, has_more: false } });
  const out = vm.runInContext('paneTraces', c)();
  assert.ok(!/还有更早/.test(out));
});

test('FT-10: zero matches is an honest empty state, not a fake success', () => {
  const c = ctxWith({ ttraces: { items: [], matched: 0, has_more: false } });
  const out = vm.runInContext('paneTraces', c)();
  assert.ok(out.includes('没有命中的过程记录'));
});

test('FT-11: half-typed search keyword survives re-render', () => {
  const c = ctxWith({});
  vm.runInContext("TRACE_FILTER.q='debug=1'; TRACE_FILTER.kind='observation'", c);
  const out = vm.runInContext('paneTraces', c)();
  assert.ok(out.includes('value="debug=1"'), 'keyword draft must be restored into the input');
  assert.ok(/value="observation"[^>]*selected|selected[^>]*value="observation"/.test(out), 'kind selection must be restored');
});

test('FT-12: submitTraceSearch trims input, encodes params, clears stale results', async () => {
  const els = { '#trace-q': { value: '  secret param  ' }, '#trace-kind': { value: 'observation' } };
  const c = ctxWith({ ttraces: { items: [trace()], matched: 1, has_more: false } }, { $: sel => els[sel] || null });
  await vm.runInContext('submitTraceSearch', c)();
  assert.equal(c.__calls.api.length, 1);
  const url = c.__calls.api[0];
  assert.ok(url.startsWith('/api/tasks/t-1/traces?'), url);
  assert.ok(url.includes('q=secret+param'), 'keyword must be URL-encoded, not concatenated raw');
  assert.ok(url.includes('kind=observation'));
  assert.ok(url.includes('limit='));
  assert.equal(vm.runInContext('TRACE_FILTER.q', c), 'secret param');
});

test('FT-13: trace fetch failure surfaces a toast and keeps no fake data', async () => {
  const c = ctxWith({}, { api: async () => { throw new Error('boom'); } });
  await vm.runInContext('loadTaskTraces', c)();
  assert.equal(c.__calls.toast.length, 1);
  assert.equal(c.CUR.cache.ttraces, undefined, 'failed fetch must not fabricate an empty result set');
});

// ---------- 4. XSS: worker 可控文本一律 esc ----------

const payloads = [
  '<img src=x onerror=alert(1)>',
  '</span><svg onload=alert(1)>',
  '<script>alert(1)</script>',
  '"\'><img src=x onerror=alert(1)> &',
];

function escaped(s) {
  return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

test('FT-14: fact key/value/evidence and disposition text are escaped at every sink', () => {
  for (const p of payloads) {
    const c = ctxWith({
      tfacts: {
        facts: [fact({ key: p, value: p, evidence: p })],
        waiting_intents: [{ intent_id: 'i-1', objective: p, requires: [p] }],
      },
      tdisp: {
        dispositions: [disp({ dimension: p, reason: p, evidence_request: p })],
        derived: [{ dimension: p, reason: p }],
      },
    });
    const out = vm.runInContext('paneFacts', c)();
    assert.ok(!/<(?:img|svg|script)\b/i.test(out), 'payload created an active tag');
    assert.ok(out.includes(escaped(p)), 'payload not fully escaped');
    assert.ok(!out.includes(p), 'raw payload survived somewhere');
  }
});

test('FT-15: trace objective/payload and search keyword are escaped at every sink', () => {
  for (const p of payloads) {
    const c = ctxWith({ ttraces: { items: [trace({ objective: p, payload: p, intent_id: p })], matched: 1, has_more: false } });
    vm.runInContext(`TRACE_FILTER.q=${JSON.stringify(p)}`, c);
    const out = vm.runInContext('paneTraces', c)();
    assert.ok(!/<(?:img|svg|script)\b/i.test(out), 'payload created an active tag');
    assert.ok(out.includes(escaped(p)), 'payload not fully escaped');
    assert.ok(!out.includes(p), 'raw payload survived somewhere');
  }
});
