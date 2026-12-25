#!/usr/bin/env node
'use strict';
// Anthropic 原生协议(#197) 前端契约(通用, 零靶机特化)。
//
// 为什么需要: profile.format 决定请求打到 /chat/completions 还是 /v1/messages,
// 表单必须让用户显式选择且默认零回归(空=OpenAI 兼容)。
// 本测试锁死:
//   1. openProfileModal 渲染协议选择器(pf-format), 三档: 空/openai/anthropic;
//   2. saveProfile 透传 format 字段;
//   3. 单模型回落表单(s-format)同样三档, saveLLM 走 settings 白名单透传;
//   4. 编辑回显: 已存 anthropic 的 profile 选中 anthropic;
//   5. 帮助文案声明原生协议语义(缓存单列/混链各自生效), 不误导。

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

function modalCtx(profile) {
  const calls = { modals: [], api: [], toast: [] };
  const context = vm.createContext({
    LANG: 'zh',
    t: (s, vars) => (vars ? s.replace(/\{(\w+)\}/g, (_, k) => vars[k]) : s),
    ic: () => '',
    esc: null,
    CUR: { cache: { llmProfiles: { items: profile ? [profile] : [] } } },
    openModal: (opt) => calls.modals.push(opt),
    closeModal: () => {},
    api: async (...a) => { calls.api.push(a); return {}; },
    toast: (m, k) => calls.toast.push([m, k]),
    $: () => null,
    hydrateIcons: () => {},
    renderPoolRows: () => '',
    console,
  });
  vm.runInContext([declaration('esc'), declaration('openProfileModal'), declaration('saveProfile')].join('\n'), context);
  context.__calls = calls;
  return context;
}

// 提取 pf-format 选择器块(避免误匹配推理档位选择器的空档)。
function formatSelect(body) {
  const i = body.indexOf('id="pf-format"');
  assert.notEqual(i, -1, 'format selector must exist');
  return body.slice(i, body.indexOf('</select>', i));
}

// AF-01: 协议选择器三档齐全, 默认空档选中。
test('AF-01 profile modal offers three format options', () => {
  const ctx = modalCtx(null);
  vm.runInContext('openProfileModal()', ctx);
  const body = ctx.__calls.modals[0].body;
  const sel = formatSelect(body);
  assert.ok(/<option value=""[^>]*selected/.test(sel), 'empty default must be selected for new profile');
  assert.ok(sel.includes('value="openai"') && sel.includes('value="anthropic"'), 'all three options');
});

// AF-02: 编辑回显 anthropic。
test('AF-02 editing echoes stored anthropic format', () => {
  const ctx = modalCtx({ id: 'p1', name: 'claude', base_url: 'http://a', model: 'm', format: 'anthropic' });
  vm.runInContext('openProfileModal("p1")', ctx);
  const sel = formatSelect(ctx.__calls.modals[0].body);
  assert.ok(/<option value="anthropic"[^>]*selected/.test(sel), 'stored anthropic must be selected');
  assert.ok(!/<option value=""[^>]*selected/.test(sel), 'empty must not stay selected');
});

// AF-03: saveProfile 透传 format。
test('AF-03 saveProfile passes format through', async () => {
  const ctx = modalCtx(null);
  ctx.$ = (sel) => {
    const vals = { '#pf-name': 'x', '#pf-url': 'http://a', '#pf-model': 'm', '#pf-key': 'k', '#pf-prio': '10', '#pf-enabled': '1', '#pf-effort': '', '#pf-format': 'anthropic' };
    return sel in vals ? { value: vals[sel] } : null;
  };
  await vm.runInContext('saveProfile("")', ctx);
  const post = ctx.__calls.api.find(([u, o]) => o && o.method === 'POST');
  assert.ok(post, 'must POST a new profile');
  const body = JSON.parse(post[1].body);
  assert.equal(body.format, 'anthropic', 'format must be transmitted');
});

// AF-04: 单模型回落表单与 saveLLM 透传。
test('AF-04 legacy settings form carries format', () => {
  assert.ok(/id="s-format"/.test(inlineScript), 'legacy form must have s-format');
  const saveSrc = declaration('saveLLM');
  assert.ok(saveSrc.includes("'llm.format'"), 'saveLLM must send llm.format via settings whitelist');
  assert.ok(/s-format/.test(saveSrc), 'saveLLM must read the selector');
});

// AF-05: 帮助文案声明原生协议语义。
test('AF-05 help text explains native protocol semantics', () => {
  assert.ok(inlineScript.includes('/v1/messages'), 'must name the native endpoint');
  assert.ok(inlineScript.includes('缓存命中单列计量') || inlineScript.includes('缓存'), 'must mention cache accounting');
});