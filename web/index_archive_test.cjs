#!/usr/bin/env node
'use strict';
// 任务归档/演示数据隔离前端契约 (#201, 通用零靶机特化)。
//
// 为什么需要: 客户控制台第一屏不应混入 [e2e]/[eval] 测试任务。归档是
// 软标记(数据与审计链保留), 与「删除」语义严格不同 —— UI 必须锁死:
//   1. 默认不下发 include_archived; 勾选「显示已归档」才下发审计口径;
//   2. 归档行有专属徽章; 归档任务不再给「启动」按钮(先取消归档);
//   3. running/paused 不给可点的归档入口(服务端 409, 前端不诱导);
//   4. archiveTask toast 不得谎报「已删除」; 失败透出服务端原因;
//   5. 标题经 esc 转义(XSS 正向断言); 活动流归档类型有中文标签。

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

function ctxWith(hooks = {}, opts = {}) {
  const calls = { api: [], toast: [], views: [] };
  const els = hooks.els || {};
  const context = vm.createContext({
    CUR: { view: 'tasks', cache: {}, taskId: 't-1' },
    LANG: 'zh',
    t: (s, vars) => (vars ? s.replace(/\{(\w+)\}/g, (_, k) => vars[k]) : s),
    ic: () => '',
    $: sel => els[sel] || null,
    // 生产 api() 对 /api/tasks 会把 {items,total} 解包成带属性的数组;
    // 夹具直接返回解包后的形态。
    api: hooks.api || (async (...a) => { calls.api.push(a); const arr = []; arr.total = 0; arr.window = 0; return arr; }),
    toast: (msg, kind) => calls.toast.push([msg, kind]),
    // 生产 viewTasks 是 async 全量渲染; 夹具里同步 stub(视图跳转即可),
    // 避免测试结束后仍有异步 DOM 写入。真实 viewTasks 由 AC-01/02 显式 await。
    viewTasks: () => { calls.views.push('tasks'); },
    openTask: id => calls.views.push('task:' + id),
    viewDashboard: () => calls.views.push('dashboard'),
    setTitle: () => {}, setActions: () => {},
    hydrateIcons: () => {},
    emptyState: (icon, title, hint) => `<div class="empty">${title}${hint || ''}</div>`,
    truncate: (s, n) => { s = String(s == null ? '' : s); return s.length > n ? s.slice(0, n) + '…' : s; },
    num: n => String(n == null ? 0 : n),
    ago: () => '1 小时前',
    severityBreakdown: () => '',
    downloadOverview: () => {}, openNewTaskModal: () => {},
    console,
  });
  const src = [constant('TASK_FILTER'), constant('ST_CLASS'), constant('SEV_CLASS'), constant('SEV_LABEL'),
    declaration('esc'), declaration('stLabel'), declaration('stBadge'),
    declaration('viewTasks'), declaration('renderTaskRows'), declaration('archiveTask')];
  vm.runInContext(src.join('\n'), context);
  context.__calls = calls;
  context.TASK_FILTER = vm.runInContext('TASK_FILTER', context);
  // archiveTask 成功后的刷新走 stub(记录跳转), 不让生产 viewTasks 在
  // 测试结束后继续异步写 DOM。AC-01/02 用 opts.realViewTasks 保留真身。
  if (!opts.realViewTasks) {
    vm.runInContext('viewTasks = () => { __calls.views.push("tasks"); };', context);
  }
  return context;
}

const task = (over = {}) => Object.assign({
  id: 't-live', title: '正式评估', goal: '灰盒渗透', scope: ['shop.test'],
  status: 'stopped', findings: 0, intents: 0, severity_counts: {},
  created_at: '2026-12-20T10:00:00Z', archived_at: null,
}, over);

// ---------- 1. 默认口径与显式审计口径 ----------

test('AC-01: default list does not request archived tasks', async () => {
  const ctx = ctxWith({ els: { '#content': { innerHTML: '' }, '#task-count': { textContent: '' }, '#task-rows': { innerHTML: '' } } }, { realViewTasks: true });
  await ctx.viewTasks();
  const listCall = ctx.__calls.api.find(([p]) => String(p).startsWith('/api/tasks'));
  assert.ok(listCall, 'viewTasks must call /api/tasks');
  assert.equal(listCall[0], '/api/tasks', 'default must not pass include_archived');
});

test('AC-02: toggling show-archived requests the audit view', async () => {
  const ctx = ctxWith({ els: { '#content': { innerHTML: '' }, '#task-count': { textContent: '' }, '#task-rows': { innerHTML: '' } } }, { realViewTasks: true });
  ctx.TASK_FILTER.archived = true;
  await ctx.viewTasks();
  const listCall = ctx.__calls.api.find(([p]) => String(p).startsWith('/api/tasks'));
  assert.equal(listCall[0], '/api/tasks?include_archived=1');
  // 勾选框存在且状态与 TASK_FILTER 同步(源码断言)。
  assert.ok(/TASK_FILTER\.archived=this\.checked;viewTasks\(\)/.test(html), 'checkbox must re-fetch server-side');
  assert.ok(/显示已归档/.test(html), 'toggle must be labeled');
});

// ---------- 2. 行渲染: 徽章 / 按钮矩阵 ----------

function renderRows(tasks, filter = {}) {
  const els = { '#task-count': { textContent: '' }, '#task-rows': { innerHTML: '' } };
  const ctx = ctxWith({ els });
  ctx.CUR.cache.tasks = tasks;
  ctx.CUR.cache.tasksMeta = { total: tasks.length, window: tasks.length };
  Object.assign(ctx.TASK_FILTER, filter);
  ctx.renderTaskRows();
  return els['#task-rows'].innerHTML;
}

test('AC-03: archived row shows badge and offers unarchive, not start', () => {
  const out = renderRows([task({ id: 't-arch', title: '[e2e] 测试任务', archived_at: '2026-12-24T09:00:00Z' })]);
  assert.ok(out.includes('已归档'), 'archived badge missing');
  assert.ok(out.includes("archiveTask('t-arch',false)"), 'archived row must offer unarchive');
  assert.ok(!out.includes("ctrlTask('t-arch','start')"), 'archived task must not offer direct start');
});

test('AC-04: live stopped task offers archive; running/paused do not', () => {
  const stopped = renderRows([task()]);
  assert.ok(stopped.includes("archiveTask('t-live',true)"), 'stopped task must offer archive');
  const running = renderRows([task({ id: 't-run', status: 'running' })]);
  assert.ok(!running.includes("archiveTask('t-run',true)"), 'running task must not offer clickable archive');
  assert.ok(running.includes('disabled'), 'running archive entry must be visibly disabled');
  const paused = renderRows([task({ id: 't-pause', status: 'paused' })]);
  assert.ok(!paused.includes("archiveTask('t-pause',true)"), 'paused task must not offer clickable archive');
});

test('AC-05: task titles are escaped (XSS)', () => {
  const out = renderRows([task({ title: '<img src=x onerror=alert(1)>' })]);
  assert.ok(!out.includes('<img src=x'), 'raw HTML title must not be injected');
  assert.ok(out.includes('&lt;img src=x'), 'title must be escaped');
});

// ---------- 3. archiveTask 语义 ----------

test('AC-06: archive toast never claims deletion; payload is boolean', async () => {
  const ctx = ctxWith();
  await ctx.archiveTask('t-1', true);
  const [p, opt] = ctx.__calls.api[0];
  assert.equal(p, '/api/tasks/t-1/archive');
  assert.equal(opt.method, 'POST');
  assert.deepEqual(JSON.parse(opt.body), { archived: true });
  const [msg, kind] = ctx.__calls.toast[0];
  assert.equal(kind, 'ok');
  assert.ok(msg.includes('已归档'), 'archive toast must say archived');
  assert.ok(!msg.includes('已删除'), 'archive must never claim deletion');
  assert.ok(msg.includes('保留'), 'toast must state data is kept');
});

test('AC-07: unarchive semantics and payload', async () => {
  const ctx = ctxWith();
  await ctx.archiveTask('t-1', false);
  const [, opt] = ctx.__calls.api[0];
  assert.deepEqual(JSON.parse(opt.body), { archived: false });
  const [msg] = ctx.__calls.toast[0];
  assert.ok(msg.includes('取消归档') || msg.includes('恢复'), 'unarchive toast must say restored');
});

test('AC-08: server rejection (running 409) surfaces verbatim', async () => {
  const ctx = ctxWith({ api: async () => { throw new Error('running or paused tasks cannot be archived; stop the task first'); } });
  await ctx.archiveTask('t-1', true);
  assert.ok(ctx.__calls.toast.some(([m, k]) => k === 'err' && m.includes('cannot be archived')), 'error toast missing');
});

// ---------- 4. 活动流 / 详情页 ----------

test('AC-09: archive activity kind has a zh label; sys messages mapped', () => {
  assert.ok(/archive:'归档操作'/.test(html), 'ACT_KIND_LABEL must cover archive');
  assert.ok(/'task archived by user':'任务已被用户归档'/.test(html), 'archive sys msg missing');
  assert.ok(/'task unarchived by user':'任务已被用户取消归档'/.test(html), 'unarchive sys msg missing');
});

test('AC-10: detail page distinguishes archived state', () => {
  // 归档任务详情页: 取消归档按钮, 不给启动。
  assert.ok(/tk\.archived_at[\s\S]{0,200}archiveTask\('\$\{tid\}',false\)/.test(html), 'detail must offer unarchive for archived task');
  // 终态未归档: 启动 + 归档并列。
  assert.ok(/ctrlTask\('\$\{tid\}','start'\)[\s\S]{0,300}archiveTask\('\$\{tid\}',true\)/.test(html), 'detail must offer archive for terminal task');
});