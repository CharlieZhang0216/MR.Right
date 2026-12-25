#!/usr/bin/env node
'use strict';
// SKILL.md 技能库(#195) 前端契约(通用, 零靶机特化)。
//
// 为什么需要: 技能是「方法论建议不是授权」—— 页面必须明示这条边界;
// builtin 不可删可停用; 用户技能可增删; 触发词/正文 esc 防注入。
// 本测试锁死:
//   1. skills 导航注册且路由到 viewSkills;
//   2. skillCard 区分 builtin(无删除按钮)/用户(有删除), 启用/停用徽章;
//   3. 页面呈现「建议非授权」边界声明;
//   4. submitSkill 空内容不提交、成功关闭刷新、失败 toast 保留;
//   5. toggle/delete 走正确 API;
//   6. XSS —— 名称/触发词/正文完整实体形态。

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
  const calls = { api: [], toast: [], closed: 0, viewed: 0 };
  const context = vm.createContext({
    LANG: 'zh',
    t: (s, vars) => (vars ? s.replace(/\{(\w+)\}/g, (_, k) => vars[k]) : s),
    ic: () => '',
    $: hooks.$ || (() => null),
    api: hooks.api || (async (...a) => { calls.api.push(a); return {}; }),
    toast: (msg, kind) => calls.toast.push([msg, kind]),
    closeModal: () => { calls.closed++; },
    viewSkills: () => { calls.viewed++; },
    esc: null,
    listItems: r => (Array.isArray(r) ? r : (r && r.items) || []),
    emptyState: (icon, title, hint) => `<div class="t-empty">${title}|${hint || ''}</div>`,
    console,
  });
  vm.runInContext([declaration('esc'), declaration('skillCard'),
    declaration('submitSkill'), declaration('toggleSkillUI'), declaration('deleteSkillUI')].join('\n'), context);
  context.__calls = calls;
  return context;
}

const sk = (over = {}) => Object.assign({
  id: 's-1', name: 'business-logic-deep', description: '多步业务流滥用',
  triggers: ['业务逻辑', 'coupon'], phases: ['attack'], boundaries: '不扩大 scope',
  body: '# 方法论\n1. 走通正常流', builtin: false, enabled: true,
}, over);

// SKF-01: 导航注册 + 路由
test('SKF-01 skills nav registered and routed', () => {
  assert.ok(/id:'skills'/.test(html), 'skills nav item missing');
  assert.ok(/skills:viewSkills/.test(html), 'viewSkills not routed in nav');
  assert.ok(/skills:'技能库'/.test(html), 'skills view title missing');
});

// SKF-02: builtin 无删除按钮, 用户技能有; 启用/停用徽章
test('SKF-02 skillCard distinguishes builtin vs user and enabled state', () => {
  const ctx = ctxWith();
  const builtin = ctx.skillCard(sk({ builtin: true }));
  assert.ok(builtin.includes('内置'), 'builtin badge missing');
  assert.ok(!builtin.includes('deleteSkillUI'), 'builtin must not offer delete');
  const user = ctx.skillCard(sk({ builtin: false }));
  assert.ok(user.includes('deleteSkillUI'), 'user skill must offer delete');
  assert.ok(user.includes('启用中'), 'enabled badge missing');
  const off = ctx.skillCard(sk({ enabled: false }));
  assert.ok(off.includes('已停用'), 'disabled badge missing');
});

// SKF-03: 页面边界声明(建议非授权)
test('SKF-03 viewSkills states the suggestion-not-authorization boundary', () => {
  const start = lines.findIndex(l => l.startsWith('async function viewSkills('));
  assert.notEqual(start, -1);
  const body = lines.slice(start, start + 40).join('\n');
  assert.ok(body.includes('不会扩大测试范围'), 'no-scope-expansion boundary missing');
  assert.ok(body.includes('不会绕过审批'), 'no-approval-bypass boundary missing');
  assert.ok(body.includes('内置技能不可删除'), 'builtin immutability note missing');
});

// SKF-04: submitSkill 空内容不提交
test('SKF-04 submitSkill rejects empty markdown without API call', async () => {
  const ctx = ctxWith({ $: () => ({ value: '   ' }) });
  await ctx.submitSkill();
  assert.equal(ctx.__calls.api.length, 0, 'empty markdown must not hit API');
  assert.ok(ctx.__calls.toast.length > 0, 'must toast guidance');
});

// SKF-05: submitSkill 成功关闭刷新, 失败 toast 不关闭
test('SKF-05 submitSkill posts markdown, closes on success, keeps open on failure', async () => {
  const ok = ctxWith({ $: () => ({ value: '---\nname: x\n---\nbody' }) });
  await ok.submitSkill();
  assert.equal(ok.__calls.api.length, 1);
  const [p, opt] = ok.__calls.api[0];
  assert.equal(p, '/api/skills');
  assert.equal(opt.method, 'POST');
  assert.deepEqual(JSON.parse(opt.body), { markdown: '---\nname: x\n---\nbody' });
  assert.equal(ok.__calls.closed, 1, 'must close modal on success');
  assert.equal(ok.__calls.viewed, 1, 'must refresh skills on success');
  const bad = ctxWith({ $: () => ({ value: 'x' }), api: async () => { throw new Error('boom'); } });
  await bad.submitSkill();
  assert.ok(bad.__calls.toast.some(([m, k]) => k === 'err' && m.includes('boom')), 'error toast missing');
  assert.equal(bad.__calls.closed, 0, 'must not close on failure');
});

// SKF-06: toggle/delete 走正确 API
test('SKF-06 toggle and delete hit correct endpoints', async () => {
  const ctx = ctxWith();
  await ctx.toggleSkillUI('s-9');
  assert.equal(ctx.__calls.api[0][0], '/api/skills/s-9/toggle');
  assert.equal(ctx.__calls.api[0][1].method, 'POST');
  await ctx.deleteSkillUI('s-9');
  assert.equal(ctx.__calls.api[1][0], '/api/skills/s-9');
  assert.equal(ctx.__calls.api[1][1].method, 'DELETE');
});

// SKF-07: XSS —— 名称/触发词/正文完整实体形态
test('SKF-07 skill fields are escaped', () => {
  const payload = '<img src=x onerror=alert(1)>';
  const ctx = ctxWith();
  const out = ctx.skillCard(sk({ name: payload, triggers: [payload], body: payload, description: payload }));
  assert.ok(!out.includes(payload), 'raw payload must not appear');
  assert.ok(out.includes('&lt;img src=x onerror=alert(1)&gt;'), 'escaped entity form must appear');
});