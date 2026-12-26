#!/usr/bin/env node
'use strict';
// 拦截规则展示层 i18n 契约(通用, 零靶机特化)。
//
// 为什么需要: 规则名/说明是 DB 数据, 但规则名同时是**功能键** ——
// preauth.go / modeling_guard.go / internal.go 都按中文规则名精确匹配
// (预授权白名单、审批记忆、硬底线判定)。因此绝不能为了英文界面去改库里的
// 规则名, 否则功能静默失效。正解与报告 RuleMap 一致: 展示层翻译。
// 本测试锁死:
//   1. 规则表与审批表的规则名/说明经 t() 渲染(不是裸 esc());
//   2. 后端 labelsEN.RuleMap 的每条中文规则名都有 EN 词条(单一词表, 不许漂移);
//   3. 内置规则的 message 同样有词条(否则英文界面半中半英);
//   4. 翻译只作用于展示: 不得出现改写 rule_name 的 UPDATE/赋值。

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');

const ROOT = path.join(__dirname, '..');
const html = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
const i18nSrc = fs.readFileSync(path.join(__dirname, 'i18n.js'), 'utf8');
const inlineScript = html.match(/<script>([\s\S]*?)<\/script>/)[1];
new vm.Script(inlineScript, { filename: 'index.html' });

// 取 EN 词典键集合
const enKeys = new Set();
for (const m of i18nSrc.matchAll(/^\s*"((?:[^"\\]|\\.)*)"\s*:/gm)) enKeys.add(m[1].replace(/\\"/g, '"'));
for (const m of i18nSrc.matchAll(/^\s*'((?:[^'\\]|\\.)*)'\s*:/gm)) enKeys.add(m[1].replace(/\\'/g, "'"));

// 后端英文报告的规则名映射 = 权威中文规则名词表
const reportGo = fs.readFileSync(path.join(ROOT, 'server', 'report.go'), 'utf8');
const enBlockMatch = reportGo.match(/var labelsEN = reportLabels\{([\s\S]*?)\n\}/);
assert.ok(enBlockMatch, 'missing labelsEN block in report.go');
const enRuleMapMatch = enBlockMatch[1].match(/RuleMap:\s*map\[string\]string\{([\s\S]*?)\n\t\}/);
assert.ok(enRuleMapMatch, 'missing EN RuleMap in report.go');
const rulePairs = [...enRuleMapMatch[1].matchAll(/"((?:[^"\\]|\\.)*)":\s*"((?:[^"\\]|\\.)*)"/g)]
  .map(m => [m[1], m[2]]);
assert.ok(rulePairs.length >= 15, `expected >=15 builtin rule names, got ${rulePairs.length}`);

// RI-01: 规则表名称/说明经 t() 渲染
test('RI-01 rules table renders name/message through t()', () => {
  const start = inlineScript.indexOf('async function viewRules(');
  assert.notEqual(start, -1, 'missing viewRules');
  const body = inlineScript.slice(start, start + 9000);
  assert.ok(/\$\{esc\(t\(r\.name\)\)\}/.test(body), 'rule name must be esc(t(r.name)), not esc(r.name)');
  assert.ok(/\$\{esc\(t\(r\.message\)\)\}/.test(body), 'rule message must be esc(t(r.message))');
});

// RI-02: 审批表(任务内 + 全局)的规则名经 t() 渲染
test('RI-02 approval tables render rule_name through t()', () => {
  // 占位符 '—' 不是文案, 不能进 t()(否则污染 i18n 覆盖率口径)。
  assert.ok(/x\.rule_name\s*\?\s*esc\(t\(x\.rule_name\)\)\s*:\s*'—'/.test(inlineScript),
    'task approval rule_name must go through t(), placeholder stays literal');
  assert.ok(/a\.rule_name\s*\?\s*esc\(t\(a\.rule_name\)\)\s*:\s*'—'/.test(inlineScript),
    'global approval rule_name must go through t(), placeholder stays literal');
});

// RI-03: 后端权威词表的每条中文规则名都有 EN 词条
test('RI-03 every builtin rule name has an EN dictionary entry', () => {
  const missing = rulePairs.filter(([zh]) => !enKeys.has(zh)).map(([zh]) => zh);
  assert.deepEqual(missing, [], `missing EN entries for rule names:\n${missing.join('\n')}`);
});

// RI-04: 词典译文与后端英文报告一致(单一词表, 避免两处漂移)
test('RI-04 dictionary rule translations match report EN RuleMap', () => {
  const mismatch = [];
  for (const [zh, en] of rulePairs) {
    const m = i18nSrc.match(new RegExp(`"${zh.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"\\s*:\\s*"((?:[^"\\\\]|\\\\.)*)"`));
    if (m && m[1] !== en) mismatch.push(`${zh}: dict="${m[1]}" report="${en}"`);
  }
  assert.deepEqual(mismatch, [], `rule translation drift:\n${mismatch.join('\n')}`);
});

// RI-05: 内置规则 message 有 EN 词条(英文界面不得半中半英)
test('RI-05 builtin rule messages have EN entries', () => {
  const schema = fs.readFileSync(path.join(ROOT, 'server', 'schema.sql'), 'utf8');
  const msgs = new Set();
  for (const m of schema.matchAll(/\('t-default','\[(?:内置|厂商底线)\][^']*','[^']*','[^']*','[^']*','[^']*','([^']+)'/g)) {
    msgs.add(m[1]);
  }
  assert.ok(msgs.size >= 10, `expected >=10 builtin rule messages, got ${msgs.size}`);
  const missing = [...msgs].filter(s => !enKeys.has(s));
  assert.deepEqual(missing, [], `missing EN entries for rule messages:\n${missing.join('\n')}`);
});

// RI-07: 技能库描述/边界经 t() 渲染(同为 DB 展示数据)
test('RI-07 skill card renders description/boundaries through t()', () => {
  const start = inlineScript.indexOf('function skillCard(');
  assert.notEqual(start, -1, 'missing skillCard');
  const body = inlineScript.slice(start, start + 3500);
  assert.ok(/\$\{esc\(t\(sk\.description\)\)\}/.test(body), 'skill description must go through t()');
  assert.ok(/\$\{esc\(t\(sk\.boundaries\)\)\}/.test(body), 'skill boundaries must go through t()');
  // 方法论正文是 Markdown 长文, 不做逐句翻译; 但必须显式标注语言, 不能假装已译。
  assert.ok(/skillBodyLangNote|方法论正文为中文/.test(body), 'skill body must disclose its language honestly');
});

// RI-08: 内置技能描述/边界有 EN 词条; 触发词是匹配键, 不得翻译
test('RI-08 builtin skill descriptions/boundaries have EN entries, triggers untouched', () => {
  const skillsGo = fs.readFileSync(path.join(ROOT, 'server', 'skills.go'), 'utf8');
  const blk = skillsGo.slice(skillsGo.indexOf('var builtinSkills = []skillRow{'));
  const desc = [...blk.matchAll(/Description:\s*"([^"]+)"/g)].map(m => m[1]);
  const bnd = [...blk.matchAll(/Boundaries:\s*"([^"]+)"/g)].map(m => m[1]);
  assert.ok(desc.length >= 4 && bnd.length >= 4, 'expected >=4 builtin skills');
  const missing = [...desc, ...bnd].filter(s => !enKeys.has(s));
  assert.deepEqual(missing, [], `missing EN entries for skills:\n${missing.join('\n')}`);
  // 触发词参与服务端 goal 匹配 → 前端必须裸渲染, 不许经 t()
  const card = inlineScript.slice(inlineScript.indexOf('function skillCard('), inlineScript.indexOf('function skillCard(') + 600);
  assert.ok(/const trigs=\(sk\.triggers\|\|\[\]\)\.map\(x=>`<span[^`]*\$\{esc\(x\)\}/.test(card),
    'triggers are functional match keys and must NOT be translated');
});

// RI-06: 翻译不得改写功能键 —— 规则名仍是匹配用的原值
test('RI-06 translation never rewrites the rule_name functional key', () => {
  assert.ok(!/rule_name\s*=\s*t\(/.test(inlineScript), 'must not assign t() back to rule_name');
  assert.ok(!/\.name\s*=\s*t\(r\.name\)/.test(inlineScript), 'must not mutate rule.name in place');
  // 后端功能键仍是中文常量(证明本次修复没有动匹配逻辑)
  const preauth = fs.readFileSync(path.join(ROOT, 'server', 'preauth.go'), 'utf8');
  assert.ok(/builtinWriteHTTPRule = "\[内置\] 写类 HTTP 请求"/.test(preauth),
    'functional rule key must stay unchanged');
});