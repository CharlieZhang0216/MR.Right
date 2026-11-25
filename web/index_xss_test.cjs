#!/usr/bin/env node
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');

const html = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
const inlineScript = html.match(/<script>([\s\S]*?)<\/script>/)[1];
// Compile the complete script, but never execute boot(), DOM, storage, or network code.
new vm.Script(inlineScript, { filename: 'index.html' });

function declaration(name) {
  const lines = inlineScript.split('\n');
  const start = lines.findIndex(line => line.startsWith(`function ${name}(`));
  assert.notEqual(start, -1, `missing production function ${name}`);
  if (lines[start].trimEnd().endsWith('}')) return lines[start];
  const end = lines.findIndex((line, i) => i > start && line === '}');
  assert.ok(end > start, `missing function end for ${name}`);
  return lines.slice(start, end + 1).join('\n');
}

function renderers(cache = {}) {
  const context = vm.createContext({ CUR: { cache }, t: s => s, ic: () => '' });
  const all = inlineScript.split('\n');
  // 单行常量
  const constants = ['SEV_LABEL', 'SEV_CLASS'].map(name => {
    const line = all.find(s => s.startsWith(`const ${name} = `));
    assert.ok(line, `missing production constant ${name}`);
    return line;
  });
  // 多行常量(矩阵语义表 / 筛选态): paneModel 依赖它们, 夹具须一并加载
  const blocks = ['CELL_KIND', 'DIM_LABEL', 'MTX_FILTER'].map(name => {
    const start = all.findIndex(s => s.startsWith(`const ${name} = `));
    assert.notEqual(start, -1, `missing production constant ${name}`);
    if (all[start].trimEnd().endsWith(';')) return all[start];
    const end = all.findIndex((s, i) => i > start && /^\};?$/.test(s));
    assert.ok(end > start, `missing constant end for ${name}`);
    return all.slice(start, end + 1).join('\n');
  });
  const fns = ['esc', 'sevBadge', 'emptyState', 'dimLabel', 'cellKind',
    'matrixSummary', 'renderMatrixRows', 'paneModel'];
  vm.runInContext([...constants, ...blocks, ...fns.map(declaration)].join('\n'), context);
  return {
    badge: vm.runInContext('sevBadge', context),
    model: vm.runInContext('paneModel', context),
  };
}

function escaped(s) {
  return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

const payloads = [
  '<img src=x onerror=alert(1)>',
  '</span><svg onload=alert(1)>',
  '<script>alert(1)</script>',
  '"\'><img src=x onerror=alert(1)> &',
  '&lt;img src=x onerror=alert(1)&gt;',
];

test('SEC-WEB-01: unknown severity is text, never executable markup', () => {
  const { badge } = renderers();
  for (const value of payloads) {
    const out = badge(value);
    assert.equal(out, `<span class="bdg b-info"><span class="dot"></span>${escaped(value.toLowerCase())}</span>`);
    assert.deepEqual(out.match(/<[^>]*>/g), ['<span class="bdg b-info">', '<span class="dot">', '</span>', '</span>']);
  }
});

test('SEC-WEB-01: normal severity labels, casing and fallback remain unchanged', () => {
  const { badge } = renderers();
  for (const severity of ['critical', 'high', 'medium', 'low', 'info']) {
    const label = severity[0].toUpperCase() + severity.slice(1);
    for (const value of [severity, severity.toUpperCase()]) {
      assert.equal(badge(value), `<span class="bdg b-${severity}"><span class="dot"></span>${label}</span>`);
    }
  }
  for (const value of [undefined, null, '', false, 0]) assert.equal(badge(value), badge('info'));
  assert.equal(badge('custom'), '<span class="bdg b-info"><span class="dot"></span>custom</span>');
});

function modelWithRoles(roles) {
  return renderers({ tmodel: { has_model: true, model: { modules: [{ name: 'orders', endpoints: ['/orders'], roles }] } } }).model({});
}

test('SEC-WEB-02: joined module roles are escaped at the final HTML sink', () => {
  for (const payload of payloads) {
    const out = modelWithRoles(['admin', payload, '用户']);
    assert.ok(out.includes(`角色 ${escaped(['admin', payload, '用户'].join('/'))}</span>`));
    assert.ok(!/<(?:img|svg|script)\b/i.test(out), 'payload created an active tag');
  }
});

test('SEC-WEB-02: normal roles, special characters and empty fallback are preserved', () => {
  for (const roles of [['admin', '用户'], ['R&D', '<owner>', '"quoted"', "O'Reilly"], [1, null, true]]) {
    assert.ok(modelWithRoles(roles).includes(`角色 ${escaped(roles.join('/'))}</span>`));
  }
  for (const roles of [undefined, null, [], ['']]) assert.ok(modelWithRoles(roles).includes('角色 —</span>'));
});
