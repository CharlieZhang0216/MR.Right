#!/usr/bin/env node
'use strict';
// Token 预算硬顶(#194) 前端契约(通用, 零靶机特化)。
//
// 为什么需要: 硬顶是客户的成本护栏 —— 表单必须能配置(0=不限默认),
// 提交必须透传字段, 任务详情必须可见已配置的硬顶(未配置不渲染噪音徽章)。
// 本测试锁死:
//   1. 新建任务表单含输入/输出硬顶字段, 默认 0(不限, 零回归);
//   2. submitTask 透传 max_input_tokens/max_output_tokens;
//   3. 详情徽章仅在配置了硬顶时渲染, 且如实呈现「部分覆盖收尾不伪造」语义;
//   4. 表单帮助文案说明累计计量与诚实收尾。

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');

const html = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
const inlineScript = html.match(/<script>([\s\S]*?)<\/script>/)[1];
new vm.Script(inlineScript, { filename: 'index.html' });

// TBF-01: 表单字段存在且默认 0
test('TBF-01 new-task form has token cap fields defaulting to unlimited', () => {
  assert.ok(/id="nt-maxin"[^>]*value="0"/.test(html), 'input cap field missing or not defaulting to 0');
  assert.ok(/id="nt-maxout"[^>]*value="0"/.test(html), 'output cap field missing or not defaulting to 0');
  assert.ok(html.includes('0 = 不限'), 'unlimited hint missing');
});

// TBF-02: submitTask 透传两个硬顶字段
test('TBF-02 submitTask passes token caps through', () => {
  const start = inlineScript.indexOf('async function submitTask(');
  assert.notEqual(start, -1);
  const body = inlineScript.slice(start, start + 4000);
  assert.ok(body.includes('max_input_tokens:'), 'max_input_tokens not submitted');
  assert.ok(body.includes('max_output_tokens:'), 'max_output_tokens not submitted');
  assert.ok(/max_input_tokens:\+\(.*nt-maxin.*\)\|\|0/.test(body), 'input cap must fall back to 0');
  assert.ok(/max_output_tokens:\+\(.*nt-maxout.*\)\|\|0/.test(body), 'output cap must fall back to 0');
});

// TBF-03: 详情徽章条件渲染(配置了才显示) + 诚实语义
test('TBF-03 detail badge renders only when caps configured, honest semantics', () => {
  assert.ok(/budget\.max_input_tokens>0\|\|budget\.max_output_tokens>0/.test(html),
    'badge must be conditional on configured caps');
  assert.ok(html.includes('token 硬顶'), 'cap badge label missing');
  assert.ok(html.includes('已有发现保留并按部分覆盖收尾'), 'honest closure semantics missing from badge tooltip');
});

// TBF-04: 帮助文案说明累计计量与不伪造
test('TBF-04 form help explains cumulative metering and no fabrication', () => {
  assert.ok(html.includes('token 硬顶按任务累计计量'), 'cumulative metering help missing');
  assert.ok(html.includes('不会伪造结论'), 'no-fabrication guarantee missing');
});