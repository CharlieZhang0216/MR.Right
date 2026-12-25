#!/usr/bin/env node
'use strict';
// Chat steering(操作员引导) 前端契约(通用, 零靶机特化)。
//
// 为什么需要: 引导是「建议不是授权」—— UI 必须如实呈现这条信任边界,
// 消费状态(consumed_round)必须可审, 操作员输入的文本必须 esc 防注入。
// 本测试锁死:
//   1. chat tab 注册且路由到 paneChat;
//   2. paneChat 呈现边界声明(不扩 scope / 不绕审批)与输入框;
//   3. hintCard 按 consumed_round 区分「待采纳/已采纳·第N轮」;
//   4. sendHint 空文本不提交、成功清稿、失败 toast;
//   5. XSS —— 引导文本/创建人完整实体形态, 原文不得出现。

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
  const calls = { api: [], toast: [], loaded: [] };
  const context = vm.createContext({
    CUR: { cache, taskId: 't-1' },
    LANG: 'zh',
    t: (s, vars) => (vars ? s.replace(/\{(\w+)\}/g, (_, k) => vars[k]) : s),
    ic: () => '',
    $: hooks.$ || (() => null),
    api: hooks.api || (async (...a) => { calls.api.push(a); return {}; }),
    toast: (msg, kind) => calls.toast.push([msg, kind]),
    loadTaskCounts: async (tid) => { calls.loaded.push(tid); },
    esc: null,
    fmtTime: () => '12-25 10:00',
    emptyState: (icon, title, hint) => `<div class="t-empty">${title}|${hint || ''}</div>`,
    console,
  });
  vm.runInContext([declaration('esc'), constant('HINT_DRAFTS'),
    declaration('hintCard'), declaration('paneChat'), declaration('sendHint')].join('\n'), context);
  context.__calls = calls;
  // const 声明是词法绑定, 不挂在 context 对象上 —— 经 vm 求值暴露引用
  context.HINT_DRAFTS = vm.runInContext('HINT_DRAFTS', context);
  return context;
}

const hint = (over = {}) => Object.assign({
  id: 'h-1', text: '优先测支付回调的验签逻辑', consumed_round: 0,
  created_by: 'admin', created_at: '2026-12-25T10:00:00Z',
}, over);

// HT-01: chat tab 注册 + 路由
test('HT-01 chat tab registered and routed', () => {
  assert.ok(/id:'chat'/.test(html), 'chat tab missing from TASK_TABS');
  assert.ok(/chat:paneChat/.test(html), 'paneChat not routed in renderTaskPane');
});

// HT-02: paneChat 呈现信任边界与输入框
test('HT-02 paneChat states the trust boundary and offers input', () => {
  const ctx = ctxWith();
  const out = ctx.paneChat();
  assert.ok(out.includes('不会扩大测试范围'), 'no-scope-expansion boundary missing');
  assert.ok(out.includes('不会绕过审批'), 'no-approval-bypass boundary missing');
  assert.ok(out.includes('hint-input'), 'input textarea missing');
  assert.ok(out.includes('sendHint()'), 'send action missing');
});

// HT-03: 消费状态区分(待采纳 vs 已采纳·第N轮)
test('HT-03 hintCard distinguishes pending vs consumed round', () => {
  const ctx = ctxWith();
  const pend = ctx.hintCard(hint());
  assert.ok(pend.includes('待采纳'), 'pending badge missing');
  const done = ctx.hintCard(hint({ consumed_round: 3 }));
  assert.ok(done.includes('已采纳'), 'adopted badge missing');
  assert.ok(done.includes('3'), 'consumed round number missing');
  assert.ok(!done.includes('待采纳'), 'consumed hint must not show pending');
});

// HT-04: 待采纳计数提示 + 空态
test('HT-04 paneChat pending count and empty state', () => {
  const ctx = ctxWith({ thints: [hint(), hint({ id: 'h-2', consumed_round: 2 })] });
  const out = ctx.paneChat();
  assert.ok(out.includes('1 条引导待采纳'), 'pending count must exclude consumed hints');
  const empty = ctxWith().paneChat();
  assert.ok(empty.includes('还没有引导记录'), 'empty state missing');
});

// HT-05: sendHint 空文本不提交
test('HT-05 sendHint rejects empty text without API call', async () => {
  const ctx = ctxWith({}, { $: () => ({ value: '   ' }) });
  await ctx.sendHint();
  assert.equal(ctx.__calls.api.length, 0, 'empty hint must not hit API');
  assert.ok(ctx.__calls.toast.length > 0, 'must toast guidance');
});

// HT-06: sendHint 成功清稿并刷新
test('HT-06 sendHint posts text, clears draft and reloads', async () => {
  const ctx = ctxWith({}, { $: () => ({ value: '试试礼品卡叠加' }) });
  ctx.HINT_DRAFTS['t-1'] = '试试礼品卡叠加';
  await ctx.sendHint();
  assert.equal(ctx.__calls.api.length, 1);
  const [p, opt] = ctx.__calls.api[0];
  assert.equal(p, '/api/tasks/t-1/hints');
  assert.equal(opt.method, 'POST');
  assert.deepEqual(JSON.parse(opt.body), { text: '试试礼品卡叠加' });
  assert.equal(ctx.HINT_DRAFTS['t-1'], '', 'draft must be cleared on success');
  assert.deepEqual(ctx.__calls.loaded, ['t-1'], 'must reload task data');
});

// HT-07: sendHint 失败 toast 且不清稿
test('HT-07 sendHint failure toasts and keeps draft', async () => {
  const ctx = ctxWith({}, {
    $: () => ({ value: 'x' }),
    api: async () => { throw new Error('boom'); },
  });
  ctx.HINT_DRAFTS['t-1'] = 'x';
  await ctx.sendHint();
  assert.ok(ctx.__calls.toast.some(([m, k]) => k === 'err' && m.includes('boom')), 'error toast missing');
  assert.equal(ctx.HINT_DRAFTS['t-1'], 'x', 'draft must survive failure');
});

// HT-08: XSS —— 引导文本/创建人完整实体形态
test('HT-08 hint text and author are escaped', () => {
  const payload = '<img src=x onerror=alert(1)>';
  const ctx = ctxWith({ thints: [hint({ text: payload, created_by: payload })] });
  const out = ctx.paneChat();
  assert.ok(!out.includes(payload), 'raw payload must not appear');
  assert.ok(out.includes('&lt;img src=x onerror=alert(1)&gt;'), 'escaped entity form must appear');
  const card = ctx.hintCard(hint({ text: payload }));
  assert.ok(!card.includes(payload) && card.includes('&lt;img'), 'hintCard must escape');
});

// HT-09: 任务缓存清理包含 thints(切任务不泄漏引导)
test('HT-09 clearTaskCache includes thints', () => {
  const start = lines.findIndex(l => l.startsWith('function clearTaskCache('));
  assert.notEqual(start, -1);
  const body = lines.slice(start, start + 8).join('\n');
  assert.ok(body.includes("'thints'"), 'thints missing from clearTaskCache');
});