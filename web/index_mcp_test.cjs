#!/usr/bin/env node
'use strict';
// MCP 工具服务(#197) 前端契约(通用, 零靶机特化)。
//
// 为什么需要: MCP 是外部工具通道, 页面必须明示「仍过 guard/审批」边界;
// 发现只读、失败诚实提示, 不伪造工具清单。
// 本测试锁死:
//   1. 设置页渲染 MCP 卡片(endpoint/token/发现按钮), 边界声明在页;
//   2. saveMCP 走 settings 白名单, token 留空不下发(不擦除);
//   3. discoverMCPTools 成功渲染工具表(name/description esc), 空清单诚实提示;
//   4. 失败 → 错误提示, 不渲染假工具;
//   5. XSS —— 工具名/描述注入实体化。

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
  const calls = { api: [], toast: [], viewed: 0 };
  const elements = {};
  const context = vm.createContext({
    LANG: 'zh',
    t: (s, vars) => (vars ? s.replace(/\{(\w+)\}/g, (_, k) => vars[k]) : s),
    ic: () => '',
    esc: null,
    $: (sel) => elements[sel] || null,
    api: hooks.api || (async (...a) => { calls.api.push(a); return { tools: [] }; }),
    toast: (m, k) => calls.toast.push([m, k]),
    viewSettings: () => { calls.viewed++; },
    console,
  });
  vm.runInContext([declaration('esc'), declaration('saveMCP'), declaration('discoverMCPTools')].join('\n'), context);
  context.__calls = calls;
  context.__elements = elements;
  return context;
}

// MF-01: MCP 卡片与边界声明在设置页。
test('MF-01 settings page renders MCP card with boundary statement', () => {
  assert.ok(inlineScript.includes('id="s-mcp-url"'), 'endpoint input must exist');
  assert.ok(inlineScript.includes('id="s-mcp-token"'), 'token input must exist');
  assert.ok(inlineScript.includes('discoverMCPTools'), 'discover button must exist');
  assert.ok(inlineScript.includes('MCP 不是绕过审批的后门'), 'boundary statement must be visible');
});

// MF-02: saveMCP 走 settings 白名单; token 留空不下发。
test('MF-02 saveMCP transmits endpoint, omits empty token', async () => {
  const ctx = ctxWith();
  ctx.__elements['#s-mcp-url'] = { value: ' https://mcp.test/mcp ' };
  ctx.__elements['#s-mcp-token'] = { value: '' };
  await vm.runInContext('saveMCP()', ctx);
  const put = ctx.__calls.api.find(([u, o]) => u === '/api/settings' && o && o.method === 'PUT');
  assert.ok(put, 'must PUT settings');
  const body = JSON.parse(put[1].body);
  assert.equal(body['mcp.endpoint'], 'https://mcp.test/mcp', 'endpoint trimmed');
  assert.ok(!('mcp.token' in body), 'empty token must not be sent (would wipe stored)');
  // 有 token 则下发。
  const ctx2 = ctxWith();
  ctx2.__elements['#s-mcp-url'] = { value: 'https://mcp.test/' };
  ctx2.__elements['#s-mcp-token'] = { value: 'tok-1' };
  await vm.runInContext('saveMCP()', ctx2);
  const put2 = ctx2.__calls.api.find(([u, o]) => u === '/api/settings' && o && o.method === 'PUT');
  assert.equal(JSON.parse(put2[1].body)['mcp.token'], 'tok-1');
});

// MF-03: 发现成功渲染工具表; 空清单诚实提示。
test('MF-03 discovery renders tools or honest empty state', async () => {
  const box = { innerHTML: '' };
  const ctx = ctxWith({ api: async () => ({ tools: [{ name: 'http_fetch', description: 'fetch a url' }] }) });
  ctx.__elements['#mcp-tools'] = box;
  await vm.runInContext('discoverMCPTools(null)', ctx);
  assert.ok(box.innerHTML.includes('http_fetch'), 'tool name rendered');
  assert.ok(box.innerHTML.includes('fetch a url'), 'description rendered');

  const box2 = { innerHTML: '' };
  const ctx2 = ctxWith({ api: async () => ({ tools: [] }) });
  ctx2.__elements['#mcp-tools'] = box2;
  await vm.runInContext('discoverMCPTools(null)', ctx2);
  assert.ok(box2.innerHTML.includes('未声明任何工具'), 'empty list must be honest');
});

// MF-04: 失败诚实报错, 不渲染假工具。
test('MF-04 discovery failure shows error, no fake tools', async () => {
  const box = { innerHTML: '' };
  const ctx = ctxWith({ api: async () => { throw new Error('not configured'); } });
  ctx.__elements['#mcp-tools'] = box;
  await vm.runInContext('discoverMCPTools(null)', ctx);
  assert.ok(box.innerHTML.includes('工具发现失败'), 'failure must be visible');
  assert.ok(box.innerHTML.includes('not configured'), 'error message carried');
});

// MF-05: XSS —— 工具名/描述注入实体化。
test('MF-05 tool names and descriptions are escaped', async () => {
  const box = { innerHTML: '' };
  const ctx = ctxWith({ api: async () => ({ tools: [{ name: '<img src=x onerror=alert(1)>', description: '<script>alert(2)</script>' }] }) });
  ctx.__elements['#mcp-tools'] = box;
  await vm.runInContext('discoverMCPTools(null)', ctx);
  assert.ok(!box.innerHTML.includes('<img src=x'), 'raw img injection must not appear');
  assert.ok(!box.innerHTML.includes('<script>alert(2)'), 'raw script must not appear');
  assert.ok(box.innerHTML.includes('&lt;'), 'entities expected');
});