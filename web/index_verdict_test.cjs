#!/usr/bin/env node
'use strict';
// 人工裁决状态徽章前端契约 (#204, 通用零靶机特化)。
//
// 为什么需要: 控制台「标记已确认/标记误报」写入 confirmed/false_positive,
// 报告按人工裁决分区(驳回不抬风险)。前端必须锁死:
//   1. 裁决状态有专属中文徽章(不裸英文); 驳回是灰不是绿(误报≠已修复);
//   2. 未知状态原样透出(不吞、不伪造);
//   3. toast 用中文状态名, 不把机器值直接甩给用户;
//   4. 三处消费点(任务发现表/抽屉/全局漏洞库)共用同一徽章函数。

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

function ctxWith(hooks = {}) {
  const calls = { api: [], toast: [] };
  const context = vm.createContext({
    CUR: { view: 'findings', cache: {}, taskId: 't-1' },
    LANG: 'zh',
    t: (s, vars) => (vars ? s.replace(/\{(\w+)\}/g, (_, k) => vars[k]) : s),
    ic: () => '',
    api: hooks.api || (async (...a) => { calls.api.push(a); return {}; }),
    toast: (msg, kind) => calls.toast.push([msg, kind]),
    closeOverlay: () => {},
    loadTaskCounts: async () => {},
    renderTaskPane: () => {},
    viewFindings: () => {},
    console,
  });
  const src = [constant('FIND_STATUS_LABEL'), constant('FIND_STATUS_CLASS'),
    declaration('esc'), declaration('findStatusBadge'), declaration('patchFindingStatus')];
  vm.runInContext(src.join('\n'), context);
  context.__calls = calls;
  context.FIND_STATUS_LABEL = vm.runInContext('FIND_STATUS_LABEL', context);
  return context;
}

// VD-01: 裁决状态专属徽章
test('VD-01: verdict statuses get distinct zh badges', () => {
  const ctx = ctxWith();
  const b = ctx.findStatusBadge;
  assert.ok(b('open').includes('待处理') && b('open').includes('b-warn'));
  assert.ok(b('confirmed').includes('已确认') && b('confirmed').includes('b-ok'));
  const fp = b('false_positive');
  assert.ok(fp.includes('已驳回'), 'false_positive must be labeled dismissed');
  assert.ok(fp.includes('b-plain'), 'dismissed must be neutral gray, not green');
  assert.ok(!fp.includes('b-ok'), 'false positive must not look fixed/verified');
  assert.ok(b('fixed').includes('已修复'));
});

// VD-02: 未知状态原样透出
test('VD-02: unknown status is shown verbatim, never swallowed', () => {
  const out = ctxWith().findStatusBadge('weird_state');
  assert.ok(out.includes('weird_state'));
  assert.ok(!/待处理|已确认|已驳回/.test(out));
});

// VD-03: 空值兜底 open
test('VD-03: empty status falls back to open', () => {
  assert.ok(ctxWith().findStatusBadge(undefined).includes('待处理'));
  assert.ok(ctxWith().findStatusBadge('').includes('待处理'));
});

// VD-04: toast 用中文状态名
test('VD-04: patch toast uses the zh label, not the machine value', async () => {
  const ctx = ctxWith();
  await ctx.patchFindingStatus('f-1', 'false_positive');
  const [p, opt] = ctx.__calls.api[0];
  assert.equal(p, '/api/findings/f-1');
  assert.equal(opt.method, 'PATCH');
  assert.deepEqual(JSON.parse(opt.body), { status: 'false_positive' });
  const [msg, kind] = ctx.__calls.toast[0];
  assert.equal(kind, 'ok');
  assert.ok(msg.includes('已驳回'), `toast must use zh label, got: ${msg}`);
  assert.ok(!msg.includes('false_positive'), 'machine value must not leak into the toast');
});

// VD-05: 三处消费点共用同一徽章函数(源码结构断言)
test('VD-05: all three listing spots use findStatusBadge', () => {
  const uses = (html.match(/findStatusBadge\(/g) || []).length;
  assert.ok(uses >= 4, `expected >=4 usages (def + 3 spots), got ${uses}`);
  assert.ok(!/class="bdg \$\{(x|f)\.status==='open'\?'b-warn':'b-ok'\}"/.test(html),
    'legacy binary status badge must be replaced');
});

// VD-06: XSS —— 未知状态值经 esc 转义
test('VD-06: unknown status value is escaped', () => {
  const out = ctxWith().findStatusBadge('<img src=x onerror=alert(1)>');
  assert.ok(!out.includes('<img src=x'));
  assert.ok(out.includes('&lt;img'));
});