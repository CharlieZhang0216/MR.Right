#!/usr/bin/env node
'use strict';
// pause/drain/resume 前端契约(通用, 零靶机特化)。
//
// 为什么需要: pause 是软停(在飞跑完写回), stop 是硬停 —— UI 必须把两者
// 区分清楚, 否则客户以为「暂停」会丢证据。本测试锁死:
//   1. paused 状态有专属徽章/文案(不冒充 stopped/running);
//   2. running 显示 暂停+停止, paused 显示 继续+停止, 终态只有 启动;
//   3. ctrlTask 对 pause/resume 给出语义正确的 toast(不谎报「已停止」);
//   4. nextStepsGuide 对 paused 有专属指引(续跑/引导), 不套用终态文案。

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
  const calls = { api: [], toast: [], views: [] };
  const context = vm.createContext({
    CUR: { view: 'task_detail', cache: {}, taskId: 't-1' },
    LANG: 'zh',
    t: (s, vars) => (vars ? s.replace(/\{(\w+)\}/g, (_, k) => vars[k]) : s),
    ic: () => '',
    api: hooks.api || (async (...a) => { calls.api.push(a); return {}; }),
    toast: (msg, kind) => calls.toast.push([msg, kind]),
    viewTasks: () => calls.views.push('tasks'),
    openTask: (id) => calls.views.push('task:' + id),
    viewDashboard: () => calls.views.push('dashboard'),
    esc: null,
    console,
  });
  vm.runInContext([declaration('esc'), declaration('stLabel'), constant('ST_CLASS'),
    declaration('stBadge'), declaration('ctrlTask'), declaration('nextStepsGuide')].join('\n'), context);
  context.__calls = calls;
  // const 是词法绑定, 不挂 context 对象 —— 经 vm 求值暴露引用
  context.ST_CLASS = vm.runInContext('ST_CLASS', context);
  return context;
}

// PA-01: paused 专属徽章与文案
test('PA-01 paused has its own badge and label', () => {
  const ctx = ctxWith();
  assert.equal(ctx.stLabel('paused'), '已暂停');
  assert.ok(ctx.ST_CLASS.paused, 'paused badge class missing');
  const badge = ctx.stBadge('paused');
  assert.ok(badge.includes('已暂停'), 'badge must say paused');
  assert.ok(!badge.includes('pulse'), 'paused must not pulse like running');
});

// PA-02: 状态→按钮矩阵(源码结构断言)
test('PA-02 control buttons follow the state machine', () => {
  // running: pause + stop; paused: resume + stop; 其余: start
  assert.ok(/tk\.status==='running'[\s\S]{0,400}ctrlTask\('\$\{tk\.id\}','pause'\)/.test(html), 'running must offer pause');
  assert.ok(/tk\.status==='paused'[\s\S]{0,400}ctrlTask\('\$\{tk\.id\}','resume'\)/.test(html), 'paused must offer resume');
  assert.ok(/tk\.status==='paused'[\s\S]{0,600}ctrlTask\('\$\{tk\.id\}','stop'\)/.test(html), 'paused must still offer stop');
  // 详情页同构
  assert.ok(/ctrlTask\('\$\{tid\}','pause'\)/.test(html), 'detail header must offer pause');
  assert.ok(/ctrlTask\('\$\{tid\}','resume'\)/.test(html), 'detail header must offer resume');
});

// PA-03: ctrlTask 语义化 toast —— pause 不得谎报「已停止」
test('PA-03 ctrlTask toasts match the action semantics', async () => {
  for (const [action, must, mustNot] of [
    ['pause', '已暂停', '任务已停止'],
    ['resume', '已继续', '任务已停止'],
    ['stop', '任务已停止', '已暂停'],
    ['start', '任务已启动', '已暂停'],
  ]) {
    const ctx = ctxWith();
    await ctx.ctrlTask('t-1', action);
    assert.equal(ctx.__calls.api.length, 1, action + ' must call API');
    const [p, opt] = ctx.__calls.api[0];
    assert.equal(p, '/api/tasks/t-1/control');
    assert.deepEqual(JSON.parse(opt.body), { action });
    const msg = ctx.__calls.toast[0][0];
    assert.ok(msg.includes(must), `${action} toast must contain ${must}, got: ${msg}`);
    assert.ok(!msg.includes(mustNot), `${action} toast must not contain ${mustNot}, got: ${msg}`);
  }
});

// PA-04: ctrlTask 失败 toast 错误
test('PA-04 ctrlTask failure surfaces the error', async () => {
  const ctx = ctxWith({ api: async () => { throw new Error('only running tasks can be paused'); } });
  await ctx.ctrlTask('t-1', 'pause');
  assert.ok(ctx.__calls.toast.some(([m, k]) => k === 'err' && m.includes('only running')), 'error toast missing');
});

// PA-05: paused 专属下一步指引(不套用终态/运行中文案)
test('PA-05 nextStepsGuide has a paused branch', () => {
  const ctx = ctxWith();
  const out = ctx.nextStepsGuide({ status: 'paused' });
  assert.ok(out.includes('任务已暂停'), 'paused guide missing');
  assert.ok(out.includes('继续'), 'resume guidance missing');
  assert.ok(!out.includes('导出报告'), 'paused must not reuse terminal-state guide');
  const running = ctx.nextStepsGuide({ status: 'running' });
  assert.ok(running.includes('暂停'), 'running guide should mention pause option');
});

// PA-06: 任务筛选器包含 paused(否则客户找不到暂停的任务)
test('PA-06 task filter includes paused', () => {
  const ctx = ctxWith();
  assert.ok(Object.keys(ctx.ST_CLASS).includes('paused'), 'ST_CLASS drives filter options; paused missing');
});