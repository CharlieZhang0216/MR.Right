#!/usr/bin/env node
'use strict';
// headless browser 截图存证(#196) 前端契约(通用, 零靶机特化)。
//
// 为什么需要: 沙箱 --rm 即焚, 截图经控制面 artifact API 持久化后,
// 前端必须让客户「看得到图」—— 资产页 screenshot 类型可点开大图,
// 带页面 URL 溯源; 取图走 JWT 鉴权 fetch(不能裸 <img src>, 401 会裂图);
// 失败诚实 toast, 不伪造"已加载"。
// 本测试锁死:
//   1. paneAssets 对 kind=screenshot 渲染「查看截图」入口(其余 kind 不变);
//   2. KIND_ICON 收录 screenshot;
//   3. openScreenshot 走 /api/tasks/{id}/artifacts/{aid} + Bearer 头;
//   4. 成功 → blob objectURL 进 modal; 失败 → toast 且不开 modal;
//   5. XSS —— artifact id / meta URL 完整实体形态。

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

function ctxWith(hooks = {}) {
  const calls = { fetch: [], toast: [], modals: [], created: [], revoked: [] };
  const context = vm.createContext({
    LANG: 'zh',
    TOKEN: 'jwt-test',
    t: (s, vars) => (vars ? s.replace(/\{(\w+)\}/g, (_, k) => vars[k]) : s),
    ic: () => '',
    esc: null,
    CUR: Object.assign({ taskId: 't-1', cache: {} }, hooks.cur || {}),
    fetch: hooks.fetch || (async (...a) => { calls.fetch.push(a); return { ok: true, blob: async () => ({ size: 10 }) }; }),
    toast: (msg, kind) => calls.toast.push([msg, kind]),
    openModal: (opt) => calls.modals.push(opt),
    closeModal: () => {},
    emptyState: (icon, title, hint) => `<div class="t-empty">${title}|${hint || ''}</div>`,
    fmtTime: () => 'now',
    truncate: (s, n) => String(s).slice(0, n),
    URL: {
      createObjectURL: (b) => { calls.created.push(b); return 'blob:mock-' + calls.created.length; },
      revokeObjectURL: (u) => calls.revoked.push(u),
    },
    console,
  });
  vm.runInContext([declaration('esc'), declaration('shotPageURL'), declaration('paneAssets'), declaration('openScreenshot')].join('\n'), context);
  context.__calls = calls;
  return context;
}

// BSF-01: screenshot 资产渲染「查看截图」入口; 其余 kind 不受影响。
test('BSF-01 screenshot assets get a view entry', () => {
  const ctx = ctxWith();
  ctx.CUR.cache.ta = [
    { kind: 'screenshot', value: 'art-1', meta: '{"url":"http://shop.test/admin","artifact":true}', created_at: '2026-12-25' },
    { kind: 'endpoint', value: '/api/x', meta: '', created_at: '2026-12-25' },
  ];
  const out = vm.runInContext('paneAssets()', ctx);
  assert.ok(out.includes('openScreenshot'), 'screenshot row must offer openScreenshot');
  assert.ok(out.includes('art-1'), 'artifact id must be passed');
  assert.ok(out.includes('shop.test/admin'), 'page url must be visible for provenance');
  // endpoint 行不出现查看截图入口(按行判定: onclick 只挂在 screenshot 行)。
  const rows = out.split('<tr>').slice(1);
  const endpointRow = rows.find(r => r.includes('/api/x'));
  assert.ok(endpointRow, 'endpoint row must exist');
  assert.ok(!endpointRow.includes('openScreenshot'), 'non-screenshot kinds unchanged');
  const shotRow = rows.find(r => r.includes('art-1'));
  assert.ok(shotRow && shotRow.includes('openScreenshot'), 'screenshot row must carry the entry');
});

// BSF-02: KIND_ICON 收录 screenshot(图标不裸露 box 兜底)。
test('BSF-02 KIND_ICON includes screenshot', () => {
  assert.ok(/KIND_ICON=\{[^}]*screenshot:/.test(inlineScript), 'KIND_ICON must map screenshot');
});

// BSF-03: openScreenshot 走正确 API + Bearer 鉴权头。
test('BSF-03 openScreenshot fetches with auth', async () => {
  const ctx = ctxWith();
  await vm.runInContext('openScreenshot("art-9", "http://shop.test/admin")', ctx);
  assert.equal(ctx.__calls.fetch.length, 1);
  const [url, opt] = ctx.__calls.fetch[0];
  assert.equal(url, '/api/tasks/t-1/artifacts/art-9');
  assert.ok(opt && opt.headers && /Bearer jwt-test/.test(opt.headers.Authorization || ''), 'must carry JWT');
});

// BSF-04: 成功 → blob URL 进 modal; 失败 → toast 且不开 modal。
test('BSF-04 success opens modal, failure toasts honestly', async () => {
  const ok = ctxWith();
  await vm.runInContext('openScreenshot("art-9", "http://x.test/")', ok);
  assert.equal(ok.__calls.modals.length, 1, 'success must open the image modal');
  assert.ok(/blob:mock-1/.test(ok.__calls.modals[0].body), 'modal must show the blob image');
  assert.equal(ok.__calls.created.length, 1, 'objectURL created from blob');

  const bad = ctxWith({ fetch: async () => ({ ok: false, status: 404 }) });
  await vm.runInContext('openScreenshot("art-x", "http://x.test/")', bad);
  assert.equal(bad.__calls.modals.length, 0, 'failure must not open a broken modal');
  assert.ok(bad.__calls.toast.some(([m, k]) => k === 'err'), 'failure must toast err');
});

// BSF-05: XSS —— artifact id 与 meta URL 注入必须被实体化。
test('BSF-05 screenshot ids and urls are escaped', () => {
  const ctx = ctxWith();
  ctx.CUR.cache.ta = [
    { kind: 'screenshot', value: '"><img src=x onerror=alert(1)>', meta: '{"url":"http://x.test/<script>alert(2)</script>"}', created_at: 'now' },
  ];
  const out = vm.runInContext('paneAssets()', ctx);
  assert.ok(!out.includes('<img src=x onerror'), 'raw injection must not appear');
  assert.ok(!out.includes('<script>alert(2)'), 'raw script must not appear');
  assert.ok(out.includes('&lt;') || out.includes('&quot;'), 'entities expected');
});

// BSF-06: 空资产态文案不变(回归保护)。
test('BSF-06 empty assets state unchanged', () => {
  const ctx = ctxWith();
  ctx.CUR.cache.ta = [];
  const out = vm.runInContext('paneAssets()', ctx);
  assert.ok(out.includes('t-empty'), 'empty state must render');
});