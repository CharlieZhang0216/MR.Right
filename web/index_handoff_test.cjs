#!/usr/bin/env node
'use strict';
// Operator Handoff 前端契约(通用, 零靶机特化)。
//
// 为什么需要: 后端的诚实降级语义(skipped/expired ≠ 安全, 不伪造答案)
// 必须在 UI 上成立 —— 一旦终局态被渲染成「已回答」或吞掉降级说明,
// 操作员会误以为该面已有结论。本测试锁死:
//   1. 四态徽章语义与 pending 回答入口;
//   2. 终局态展示答案原文/降级说明, 绝不出现回答输入框;
//   3. 回答草稿跨重渲染保留(SSE 刷新不吃掉打了一半的输入);
//   4. 全部人工可见文本 esc 防注入(问题/上下文/答案是 worker 可控文本)。
//
// 判定依据一律是 question 的 status(后端唯一事实来源), 不按问题内容硬编码。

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

function ctxWith(cache = {}, drafts = {}) {
  const context = vm.createContext({
    CUR: { cache, taskTab: 'questions' },
    LANG: 'zh',
    t: (s, vars) => (vars ? s.replace(/\{(\w+)\}/g, (_, k) => vars[k]) : s),
    ic: () => '',
    $: () => null,
    hydrateIcons: () => {},
    emptyState: (icon, title, hint) => `<div class="empty">${title}${hint || ''}</div>`,
    truncate: (s, n) => { s = String(s == null ? '' : s); return s.length > n ? s.slice(0, n) + '…' : s; },
    fmtTime: () => '2026-11-24 10:00',
    num: n => String(n == null ? 0 : n),
    listItems: r => (Array.isArray(r) ? r : (r && Array.isArray(r.items) ? r.items : [])),
    console,
  });
  const src = [constant('Q_STATUS'), constant('Q_DRAFTS'),
    declaration('esc'), declaration('qStatusBadge'), declaration('questionCard'), declaration('paneQuestions')];
  vm.runInContext(src.join('\n'), context);
  if (Object.keys(drafts).length) vm.runInContext(`Object.assign(Q_DRAFTS, ${JSON.stringify(drafts)})`, context);
  return context;
}

function q(over = {}) {
  return Object.assign({
    id: 'q-1', task_id: 't-1', intent_id: 'i-abcdef123456',
    question: 'Do you have test credentials for /login?', context: 'login form found',
    status: 'pending', answer: '', answered_by: '', created_at: '2026-11-24T10:00:00Z',
  }, over);
}

const card = (context, question, title) => vm.runInContext('questionCard', context)(question, title);

// ---------- 1. 四态语义 ----------

test('HO-01: four statuses render distinct badges, unknown status falls back to text', () => {
  const c = ctxWith();
  const badge = vm.runInContext('qStatusBadge', c);
  assert.match(badge('pending'), /b-warn/);
  assert.match(badge('pending'), /待回答/);
  assert.match(badge('answered'), /b-ok/);
  assert.match(badge('answered'), /已回答/);
  assert.match(badge('skipped'), /已跳过/);
  assert.match(badge('expired'), /b-err/);
  assert.match(badge('expired'), /已过期/);
  // 未知状态原样显示, 不吞、不冒充已知态
  const unknown = badge('weird');
  assert.ok(unknown.includes('weird'));
  assert.ok(!/待回答|已回答|已跳过|已过期/.test(unknown));
});

test('HO-02: pending question offers answer input + send + skip, never a verdict', () => {
  const out = card(ctxWith(), q());
  assert.ok(out.includes('id="q-ans-q-1"'), 'pending must expose the answer textarea');
  assert.ok(out.includes("submitAnswer('q-1')"));
  assert.ok(out.includes("skipQuestion('q-1')"));
  assert.ok(out.includes('绝不伪造答案'), 'skip semantics must stay visible');
});

test('HO-03: answered shows the verbatim answer and no input', () => {
  const out = card(ctxWith(), q({ status: 'answered', answer: 'user=test pass=Secret#1', answered_by: 'admin' }));
  assert.ok(out.includes('user=test pass=Secret#1'), 'answer text must be shown verbatim');
  assert.ok(out.includes('admin'));
  assert.ok(!out.includes('q-ans-'), 'terminal state must not offer an answer box');
});

test('HO-04: skipped/expired are honest downgrades, never rendered as answered', () => {
  const c = ctxWith();
  const skipped = card(c, q({ status: 'skipped' }));
  assert.ok(skipped.includes('未覆盖'), 'skip must say not covered');
  assert.ok(skipped.includes('不会伪造答案'));
  assert.ok(!skipped.includes('q-ans-'));
  const expired = card(c, q({ status: 'expired' }));
  assert.ok(expired.includes('未覆盖'), 'expiry must say not covered');
  assert.ok(expired.includes('超时'));
  assert.ok(!expired.includes('q-ans-'));
  // 终局态不得出现「已回答」徽章
  assert.ok(!/bdg b-ok/.test(skipped));
  assert.ok(!/bdg b-ok/.test(expired));
});

// ---------- 2. 草稿保留 ----------

test('HO-05: half-typed answer survives re-render (SSE refresh must not eat input)', () => {
  const c = ctxWith({}, { 'q-1': 'user=admin pass=half-typed' });
  const out = card(c, q());
  assert.ok(out.includes('user=admin pass=half-typed'), 'draft must be restored into the textarea');
  assert.ok(out.includes("oninput=\"Q_DRAFTS['q-1']=this.value\""), 'typing must keep updating the draft');
});

// ---------- 3. 任务详情面板 ----------

test('HO-06: task pane empty state explains when questions appear', () => {
  const c = ctxWith({ tq: [] });
  const out = vm.runInContext('paneQuestions', c)();
  assert.ok(out.includes('本次任务未发起人工提问'));
});

test('HO-07: task pane lists questions and flags pending count honestly', () => {
  const c = ctxWith({ tq: [q(), q({ id: 'q-2', status: 'answered', answer: 'ok' })] });
  const out = vm.runInContext('paneQuestions', c)();
  assert.ok(out.includes('1 个问题等待回答'), 'pending count must come from data, not window guess');
  assert.ok(out.includes('id="q-ans-q-1"'));
  assert.ok(!out.includes('id="q-ans-q-2"'), 'answered question must not offer input');
});

// ---------- 4. XSS: worker 可控文本一律 esc ----------

const payloads = [
  '<img src=x onerror=alert(1)>',
  '</span><svg onload=alert(1)>',
  '<script>alert(1)</script>',
  '"\'><img src=x onerror=alert(1)> &',
];

function escaped(s) {
  return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

test('HO-08: question/context/answer are escaped at every HTML sink', () => {
  for (const p of payloads) {
    for (const status of ['pending', 'answered', 'skipped', 'expired']) {
      const out = card(ctxWith(), q({
        status, question: p, context: p, answer: p, answered_by: p,
      }), p);
      assert.ok(!/<(?:img|svg|script)\b/i.test(out), `payload created an active tag (status=${status})`);
      // 正向断言: payload 必须以完整实体形态出现(文本节点里的 &lt;img …
      // onerror=…&gt; 是惰性文本); 任何一处未 esc 的原文都会让此断言失败。
      assert.ok(out.includes(escaped(p)), `payload not fully escaped (status=${status})`);
      assert.ok(!out.includes(p), `raw payload survived somewhere (status=${status})`);
    }
  }
});

test('HO-09: task link uses server id, task title is escaped', () => {
  const out = card(ctxWith(), q(), '</a><svg onload=alert(1)>');
  assert.ok(!/<svg\b/i.test(out));
  assert.ok(out.includes("openTask('t-1')"), 'link must target the server-provided task id');
});
