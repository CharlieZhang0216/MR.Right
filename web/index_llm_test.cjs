#!/usr/bin/env node
'use strict';
// LLM Recording(#193) 前端契约(通用, 零靶机特化)。
//
// 为什么需要: 对话留痕是「模型为什么这么判」的审计面 —— UI 必须如实呈现
// 脱敏/截断边界、cached_tokens 单独计量(成本归因不失真)、留痕内容 esc 防注入。
// 本测试锁死:
//   1. llm tab 注册且路由到 paneLLM, 懒加载走 llm-messages API;
//   2. paneLLM 呈现脱敏/截断/缓存计费边界声明;
//   3. llmRecordCard 展示三种 token(cached>0 才显示缓存命中);
//   4. messages JSON 解析失败时如实展示原文, 不静默吞;
//   5. XSS —— system/messages/response/model 全部实体形态;
//   6. tokenKpi/tokenBreakdown 计入 modeler 且 cached 单列;
//   7. clearTaskCache 含 tllm(切任务不泄漏留痕)。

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

function ctxWith(cache = {}, hooks = {}) {
  const calls = { api: [], toast: [], rendered: 0 };
  const context = vm.createContext({
    CUR: Object.assign({ cache, taskId: 't-1', taskTab: 'llm' }, hooks.cur || {}),
    LANG: 'zh',
    t: (s, vars) => (vars ? s.replace(/\{(\w+)\}/g, (_, k) => vars[k]) : s),
    ic: () => '',
    $: hooks.$ || (() => null),
    api: hooks.api || (async (...a) => { calls.api.push(a); return { items: [] }; }),
    toast: (msg, kind) => calls.toast.push([msg, kind]),
    renderTaskPane: () => { calls.rendered++; },
    esc: null,
    num: n => String(n == null ? 0 : n),
    fmtTokens: null,
    fmtTime: () => '12-25 10:00',
    listItems: r => (Array.isArray(r) ? r : (r && r.items) || []),
    emptyState: (icon, title, hint) => `<div class="t-empty">${title}|${hint || ''}</div>`,
    console,
  });
  vm.runInContext([declaration('esc'), declaration('fmtTokens'),
    declaration('llmRoleBadge'), declaration('llmMessagesPreview'), declaration('llmRecordCard'),
    declaration('paneLLM'), declaration('loadTaskLLMMessages'), declaration('reloadLLMMessages'),
    declaration('tokenKpi'), declaration('tokenBreakdown')].join('\n'), context);
  context.__calls = calls;
  return context;
}

const rec = (over = {}) => Object.assign({
  id: 1, role: 'planner', model: 'test-model',
  system_prompt: 'you are a planner',
  messages: JSON.stringify([{ role: 'user', content: 'situation text' }]),
  response: '{"action":"dispatch"}',
  prompt_tokens: 1200, completion_tokens: 300, cached_tokens: 800,
  created_at: '2026-12-25T10:00:00Z',
}, over);

// LM-01: llm tab 注册 + 路由 + 懒加载
test('LM-01 llm tab registered, routed and lazy-loaded', () => {
  assert.ok(/id:'llm'/.test(html), 'llm tab missing from TASK_TABS');
  assert.ok(/llm:paneLLM/.test(html), 'paneLLM not routed in renderTaskPane');
  assert.ok(/CUR\.taskTab==='llm' && !CUR\.cache\.tllm\) loadTaskLLMMessages/.test(html),
    'lazy-load branch missing');
});

// LM-02: paneLLM 呈现脱敏/截断/缓存计费边界
test('LM-02 paneLLM states redaction, truncation and cache-billing boundary', () => {
  const ctx = ctxWith({ tllm: { items: [rec()] } });
  const out = ctx.paneLLM();
  assert.ok(out.includes('已脱敏'), 'redaction boundary missing');
  assert.ok(out.includes('截断'), 'truncation disclosure missing');
  assert.ok(out.includes('1/10'), 'cache billing note missing');
  assert.ok(out.includes('reloadLLMMessages()'), 'refresh action missing');
});

// LM-03: llmRecordCard 三种 token, cached=0 不显示缓存命中
test('LM-03 llmRecordCard shows tokens; cached only when > 0', () => {
  const ctx = ctxWith();
  const withCache = ctx.llmRecordCard(rec());
  assert.ok(withCache.includes('缓存命中'), 'cached label missing when cached > 0');
  assert.ok(withCache.includes('800'), 'cached token count missing');
  assert.ok(withCache.includes('planner') && withCache.includes('test-model'), 'role/model missing');
  const noCache = ctx.llmRecordCard(rec({ cached_tokens: 0 }));
  assert.ok(!noCache.includes('缓存命中'), 'cached label must not appear when 0');
});

// LM-04: messages JSON 解析失败如实展示原文
test('LM-04 llmMessagesPreview falls back to raw text on bad JSON', () => {
  const ctx = ctxWith();
  const raw = 'not-json <broken';
  const out = ctx.llmMessagesPreview(raw);
  assert.ok(out.includes('not-json'), 'raw text must be shown, not swallowed');
  const good = ctx.llmMessagesPreview(JSON.stringify([{ role: 'user', content: 'hello' }]));
  assert.ok(good.includes('hello') && good.includes('user'), 'parsed messages must render role+content');
});

// LM-05: XSS —— 留痕各字段完整实体形态
test('LM-05 record fields are escaped', () => {
  const payload = '<img src=x onerror=alert(1)>';
  const ctx = ctxWith({ tllm: { items: [rec({
    model: payload, system_prompt: payload, response: payload,
    messages: JSON.stringify([{ role: 'user', content: payload }]),
  })] } });
  const out = ctx.paneLLM();
  assert.ok(!out.includes(payload), 'raw payload must not appear');
  assert.ok(out.includes('&lt;img src=x onerror=alert(1)&gt;'), 'escaped entity form must appear');
});

// LM-06: 空态与汇总行
test('LM-06 paneLLM empty state and aggregate line', () => {
  const empty = ctxWith({ tllm: { items: [] } }).paneLLM();
  assert.ok(empty.includes('暂无 LLM 对话记录'), 'empty state missing');
  const ctx = ctxWith({ tllm: { items: [rec(), rec({ id: 2, prompt_tokens: 800, completion_tokens: 200, cached_tokens: 0 })] } });
  const out = ctx.paneLLM();
  assert.ok(out.includes('最近 2 条调用'), 'count line missing');
  assert.ok(out.includes('2.0k'), 'aggregate prompt tokens missing (1200+800=2000)');
});

// LM-07: loadTaskLLMMessages 成功缓存并按 tab 重渲染, 失败 toast
test('LM-07 loadTaskLLMMessages caches, rerenders, and toasts on failure', async () => {
  const ctx = ctxWith({}, { api: async (...a) => { ctx.__calls.api.push(a); return { items: [rec()] }; } });
  await ctx.loadTaskLLMMessages();
  assert.equal(ctx.__calls.api[0][0], '/api/tasks/t-1/llm-messages');
  assert.equal(ctx.CUR.cache.tllm.items.length, 1, 'records must be cached');
  assert.equal(ctx.__calls.rendered, 1, 'must rerender while on llm tab');
  const bad = ctxWith({}, { api: async () => { throw new Error('boom'); } });
  await bad.loadTaskLLMMessages();
  assert.ok(bad.__calls.toast.some(([m, k]) => k === 'err' && m.includes('boom')), 'error toast missing');
  assert.ok(!bad.CUR.cache.tllm, 'failure must not poison cache');
});

// LM-08: tokenKpi/tokenBreakdown 计入 modeler 且 cached 单列
test('LM-08 token KPI and breakdown include modeler and cached tokens', () => {
  const tk = { llm_usage: {
    planner: { prompt_tokens: 1000, completion_tokens: 200, cached_tokens: 600, calls: 2 },
    modeler: { prompt_tokens: 500, completion_tokens: 100, cached_tokens: 0, calls: 1 },
    worker: { prompt_tokens: 2000, completion_tokens: 400, cached_tokens: 0, calls: 3 },
    total: { prompt_tokens: 3500, completion_tokens: 700, cached_tokens: 600, calls: 6 },
  } };
  const ctx = ctxWith();
  const kpi = ctx.tokenKpi(tk);
  assert.ok(kpi.includes('缓存命中'), 'cached must surface in KPI when > 0');
  const bd = ctx.tokenBreakdown(tk);
  assert.ok(bd.includes('建模器'), 'modeler row missing from breakdown');
  assert.ok(bd.includes('规划器') && bd.includes('执行器'), 'planner/worker rows missing');
  const zero = ctx.tokenKpi({ llm_usage: { total: { prompt_tokens: 10, completion_tokens: 5, cached_tokens: 0, calls: 1 } } });
  assert.ok(!zero.includes('缓存命中'), 'cached label must not appear when 0');
});

// LM-09: 任务缓存清理包含 tllm(切任务不泄漏留痕)
test('LM-09 clearTaskCache includes tllm', () => {
  const start = lines.findIndex(l => l.startsWith('function clearTaskCache('));
  assert.notEqual(start, -1);
  const body = lines.slice(start, start + 8).join('\n');
  assert.ok(body.includes("'tllm'"), 'tllm missing from clearTaskCache');
});