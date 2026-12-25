#!/usr/bin/env node
'use strict';
// 矩阵可见性契约测试(通用, 零靶机特化)。
//
// 为什么需要: 后端把「预算没排到」(budget-deferred) 与「没有凭据」
// (missing-role) 诚实分开标注后, 前端一度把两者渲染成同一个「缺口」徽章,
// 原因只塞在 title 里 —— 用户无法区分「加预算就能测」和「必须补凭据」,
// 后端的诚实标注在 UI 上等于没做。本测试锁死四态语义与可操作提示。
//
// 判定依据一律是 plan cell 的 status + reason 前缀(后端唯一事实来源),
// 不按模块名/维度数量硬编码, 后端扩维或换靶机时前端自动跟随。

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
  // 函数体含缩进 '}' 与模板串, 逐行匹配闭合不可靠。
  // 本代码库顶层函数以后续顶层声明/注释块为界 —— 用下一个顶层行作终点。
  const top = /^(function |async function |const |let |var |\/\*|\/\/)/;
  let end = lines.findIndex((line, i) => i > start && top.test(line));
  if (end === -1) end = lines.length;
  while (end > start + 1 && lines[end - 1].trim() === '') end--;
  const src = lines.slice(start, end).join('\n');
  new vm.Script(src, { filename: `declaration:${name}` }); // 提取完整性自检
  return src;
}

function constant(name) {
  const start = lines.findIndex(line => line.startsWith(`const ${name} = `));
  assert.notEqual(start, -1, `missing production constant ${name}`);
  // 单行判定须同时以开括号起、闭括号收 —— 正则字面量数组首行以 '];' 结尾但非单行
  const head = lines[start];
  if (/=\s*[\{\[]/.test(head) && /[\}\]];\s*$/.test(head) && (head.match(/[\{\[]/g) || []).length === (head.match(/[\}\]]/g) || []).length) return head;
  const end = lines.findIndex((line, i) => i > start && /^[\}\]];$/.test(line));
  assert.ok(end > start, `missing constant end for ${name}`);
  return lines.slice(start, end + 1).join('\n');
}

// 只编译生产函数, 不执行 boot/DOM/网络代码。
function ctxWith(cache, extra = []) {
  const context = vm.createContext({
    CUR: { cache, taskTab: 'model' },
    LANG: 'zh',
    t: (s, vars) => (vars ? s.replace(/\{(\w+)\}/g, (_, k) => vars[k]) : s),
    ic: () => '',
    $: () => null,
    hydrateIcons: () => {},
    // 浏览器全局: 生产代码用 URLSearchParams 组装查询串, 夹具须提供真实实现
    URLSearchParams,
    localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
    console,
  });
  const names = ['esc', 'truncate', 'num', 'emptyState', 'sevBadge',
    'CELL_KIND', 'DIM_LABEL', 'SYS_MSG', 'cellKind', 'dimLabel', 'sysMsg',
    'matrixSummary', 'paneModel', 'renderMatrixRows', ...extra];
  const src = [];
  for (const n of ['SEV_LABEL', 'SEV_CLASS', 'CELL_KIND', 'DIM_LABEL', 'SYS_MSG', 'SYS_MSG_ENUM', 'SYS_MSG_PREFIX', 'SYS_MSG_RES', 'MTX_FILTER']) {
    const start = lines.findIndex(line => line.startsWith(`const ${n} = `));
    if (start !== -1) src.push(constant(n));
  }
  for (const n of names) {
    const start = lines.findIndex(line => line.startsWith(`function ${n}(`) || line.startsWith(`async function ${n}(`));
    if (start !== -1) src.push(declaration(n));
  }
  vm.runInContext(src.join('\n'), context);
  return context;
}

const DEFERRED = 'budget-deferred: round budget exhausted by higher-priority dimensions; raise max_rounds or extend_rounds to cover this cell';
const NO_ROLE = 'no reachable role credentials for this module';

function plan(cells, derived = 10) {
  return {
    tmodel: { has_model: true, complete: true, model: { modules: [{ name: 'orders', endpoints: ['/orders'], roles: ['user'] }] } },
    tplan: { has_plan: true, plan: { cells, derived_rounds: derived } },
  };
}

function cell(module, dim, status, reason) {
  return reason === undefined ? { module, dim, status } : { module, dim, status, reason };
}

// ---------- 1. 四态语义 ----------

test('MTX-01: cellKind separates budget-deferred from missing-role', () => {
  const c = ctxWith({});
  const kind = vm.runInContext('cellKind', c);
  assert.equal(kind(cell('orders', 'authz', 'tested')), 'tested');
  assert.equal(kind(cell('orders', 'authz', 'pending')), 'pending');
  assert.equal(kind(cell('orders', 'file', 'gap', DEFERRED)), 'deferred');
  assert.equal(kind(cell('orders', 'authz', 'gap', NO_ROLE)), 'norole');
  // 未知 gap 原因不得被误归类成可加预算解决 —— 保守落 norole 之外的独立态
  assert.equal(kind(cell('orders', 'authz', 'gap', 'something else')), 'gap');
  assert.equal(kind(cell('orders', 'authz', 'gap')), 'gap');
  // 非 gap 状态即便带 deferred 原因也不算延后(证据优先)
  assert.equal(kind(cell('orders', 'file', 'tested', DEFERRED)), 'tested');
  assert.equal(kind(null), 'pending');
});

test('MTX-01: deferred and missing-role render distinct badges with actionable hints', () => {
  const cells = [
    cell('orders', 'authz', 'tested'),
    cell('orders', 'file', 'gap', DEFERRED),
    cell('admin', 'authz', 'gap', NO_ROLE),
    cell('orders', 'tamper', 'pending'),
  ];
  const c = ctxWith(plan(cells));
  const out = vm.runInContext('paneModel', c)({});
  assert.ok(out.includes('预算延后'), 'deferred badge missing');
  assert.ok(out.includes('缺凭据'), 'missing-role badge missing');
  // 两种缺口必须给出不同的下一步动作, 而不是共用一个「缺口」词
  assert.ok(out.includes('轮次预算') || out.includes('max_rounds'), 'deferred hint missing');
  assert.ok(out.includes('凭据'), 'credential hint missing');
  const badges = out.match(/<span class="bdg b-\w+"[^>]*>(?:预算延后|缺凭据)<\/span>/g) || [];
  assert.ok(badges.length >= 2, `expected distinct badges, got ${JSON.stringify(badges)}`);
});

test('MTX-01: progress denominator excludes cells that can never be tested without credentials', () => {
  const cells = [
    cell('orders', 'authz', 'tested'),
    cell('orders', 'tamper', 'pending'),
    cell('admin', 'authz', 'gap', NO_ROLE),
    cell('admin', 'tamper', 'gap', NO_ROLE),
    cell('orders', 'file', 'gap', DEFERRED),
  ];
  const c = ctxWith(plan(cells));
  const summary = vm.runInContext('matrixSummary', c)(cells);
  assert.equal(summary.total, 5);
  assert.equal(summary.tested, 1);
  assert.equal(summary.norole, 2);
  assert.equal(summary.deferred, 1);
  assert.equal(summary.pending, 1);
  // 可测面 = 总数 - 无凭据格; 进度分母用它, 否则永远到不了 100%
  assert.equal(summary.testable, 3);
});

// ---------- 2. 维度标签 ----------

test('MTX-02: known dimensions get localized labels, unknown ones fall back to raw name', () => {
  const c = ctxWith({});
  const dimLabel = vm.runInContext('dimLabel', c);
  for (const d of ['authz', 'tamper', 'logic', 'injection', 'file', 'disclosure']) {
    const label = dimLabel(d);
    assert.ok(label && label !== d, `dimension ${d} has no localized label`);
    assert.ok(!/[a-z]{4,}/.test(label), `dimension ${d} label still raw english: ${label}`);
  }
  // 后端扩维时前端不认识的新维度必须原样显示, 不能吞掉或显示 undefined
  assert.equal(dimLabel('brand-new-dim'), 'brand-new-dim');
  assert.equal(dimLabel(''), '—');
  assert.equal(dimLabel(null), '—');
});

test('MTX-02: dimension labels are derived from data, not a hardcoded six-dim list', () => {
  const cells = [
    cell('orders', 'authz', 'tested'),
    cell('orders', 'quantum', 'pending'),
    cell('orders', 'zzz-new', 'gap', DEFERRED),
  ];
  const c = ctxWith(plan(cells));
  const out = vm.runInContext('paneModel', c)({});
  assert.ok(out.includes('quantum'), 'unknown dimension dropped from matrix');
  assert.ok(out.includes('zzz-new'), 'unknown dimension dropped from matrix');
});

// ---------- 3. 筛选与分组 ----------

test('MTX-03: matrix rows can be filtered by kind and dimension', () => {
  const cells = [
    cell('orders', 'authz', 'tested'),
    cell('orders', 'file', 'gap', DEFERRED),
    cell('admin', 'authz', 'gap', NO_ROLE),
    cell('admin', 'file', 'pending'),
  ];
  const c = ctxWith(plan(cells));
  const summary = vm.runInContext('matrixSummary', c)(cells);
  assert.deepEqual(Object.keys(summary.byDim).sort(), ['authz', 'file']);
  assert.equal(summary.byDim.authz.tested, 1);
  assert.equal(summary.byDim.authz.norole, 1);
  assert.equal(summary.byDim.file.deferred, 1);
  assert.equal(summary.byDim.file.pending, 1);

  const filter = vm.runInContext('MTX_FILTER', c);
  const rows = vm.runInContext('renderMatrixRows', c);
  // 生产筛选函数须为纯函数(返回 HTML), 便于契约测试与复用
  filter.kind = 'deferred'; filter.dim = '';
  let out = rows(cells);
  assert.ok(out.includes('orders') && !out.includes('admin'), 'kind filter leaked other cells');
  filter.kind = ''; filter.dim = 'authz';
  out = rows(cells);
  assert.ok(out.includes('admin') && out.includes('orders'), 'dim filter dropped rows');
  assert.ok(!out.includes('file'), 'dim filter leaked other dimensions');
  filter.kind = ''; filter.dim = '';
  out = rows(cells);
  for (const m of ['orders', 'admin']) assert.ok(out.includes(m));
});

test('MTX-03: empty filter result renders an explicit empty state, not a blank table', () => {
  const cells = [cell('orders', 'authz', 'tested')];
  const c = ctxWith(plan(cells));
  const filter = vm.runInContext('MTX_FILTER', c);
  filter.kind = 'deferred'; filter.dim = '';
  const out = vm.runInContext('renderMatrixRows', c)(cells);
  assert.ok(out.includes('没有匹配'), 'missing empty state for filtered matrix');
});

// ---------- 4. 系统消息 i18n ----------

test('MTX-04: known system activity messages are localized', () => {
  const c = ctxWith({});
  const sysMsg = vm.runInContext('sysMsg', c);
  const known = [
    'write auto-approved (task preauthorization)',
    'identity write auto-approved (low-risk literal request)',
    'approval auto-approved by task preauthorization',
    'intent claimed by runner',
    'task created',
    'approval expired',
  ];
  for (const m of known) {
    const out = sysMsg(m);
    assert.notEqual(out, m, `system message not localized: ${m}`);
    assert.ok(/[\u4e00-\u9fff]/.test(out), `system message has no chinese label: ${m}`);
  }
  // 后端字符串拼接但取值封闭的消息, 中文侧同样必须整条本地化
  for (const m of ['approval auto-approved by memory', 'approval auto-denied by memory',
    'task done', 'task stopped', 'task failed', 'approval approved', 'approval denied']) {
    const out = sysMsg(m);
    assert.ok(/[\u4e00-\u9fff]/.test(out), `enum message has no chinese label: ${m}`);
    assert.ok(!/[a-z]{3,}/.test(out), `enum message keeps english residue: ${m} -> ${out}`);
  }
  // runner 侧消息与正则捕获消息
  for (const m of ['context compressed', 'worker started', 'worker finished',
    'turn budget exhausted', 'salvage report after budget exhaustion', 'llm error']) {
    assert.ok(/[\u4e00-\u9fff]/.test(sysMsg(m)), `runner message not localized: ${m}`);
  }
  assert.equal(sysMsg('planner resumed at round 5 (watermark from intents)'), 'planner 从第 5 轮续跑（意图水位）');
});

test('MTX-04: unknown or dynamic system messages keep their original text', () => {
  const c = ctxWith({});
  const sysMsg = vm.runInContext('sysMsg', c);
  // 带动态尾巴的错误消息不能吞掉诊断信息
  const dyn = 'modeling llm error: dial tcp 10.0.0.1:443: connection refused';
  assert.ok(sysMsg(dyn).includes('connection refused'), 'diagnostic detail lost');
  assert.equal(sysMsg('totally unknown message'), 'totally unknown message');
  assert.equal(sysMsg(''), '');
  assert.equal(sysMsg(null), '');
});

// ---------- 4b. EN 模式端到端(真实 t() + 真实词典, 不用桩) ----------

function enCtxWith(cache) {
  const win = {};
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, 'i18n.js'), 'utf8'), { window: win });
  const I18N_EN = win.I18N_EN;
  assert.ok(I18N_EN && Object.keys(I18N_EN).length > 300, 'i18n dictionary failed to load');
  const context = vm.createContext({
    // 生产 t() 走 window.I18N_EN 判空, 夹具必须给同一个 window 对象
    CUR: { cache, taskTab: 'model' }, LANG: 'en', I18N_EN, window: win,
    ic: () => '', $: () => null, hydrateIcons: () => {}, console,
  });
  const src = [];
  for (const n of ['SEV_LABEL', 'SEV_CLASS', 'CELL_KIND', 'DIM_LABEL', 'SYS_MSG', 'SYS_MSG_ENUM', 'SYS_MSG_PREFIX', 'SYS_MSG_RES', 'MTX_FILTER']) {
    src.push(constant(n));
  }
  // 生产 t() 原样编译, 保证测的就是线上翻译路径
  src.push(declaration('t'));
  for (const n of ['esc', 'truncate', 'num', 'emptyState', 'dimLabel', 'cellKind',
    'matrixSummary', 'renderMatrixRows', 'paneModel', 'sysMsg']) {
    src.push(declaration(n));
  }
  vm.runInContext(src.join('\n'), context);
  return context;
}

test('MTX-06: EN mode matrix has no Chinese residue and uses dictionary labels', () => {
  const cells = [
    cell('orders', 'authz', 'tested'),
    cell('orders', 'file', 'gap', DEFERRED),
    cell('admin', 'logic', 'gap', NO_ROLE),
    cell('orders', 'tamper', 'pending'),
  ];
  const c = enCtxWith(plan(cells));
  const out = vm.runInContext('paneModel', c)({});
  const cjk = out.match(/[\u4e00-\u9fff]/g) || [];
  assert.deepEqual(cjk, [], `Chinese residue in EN matrix: ${cjk.join('')}`);
  assert.ok(out.includes('Budget deferred'), 'EN deferred badge missing');
  assert.ok(out.includes('No credentials'), 'EN missing-role badge missing');
  assert.ok(out.includes('Authorization') && out.includes('File &amp; path'), 'EN dimension labels missing');
  const rows = vm.runInContext('renderMatrixRows', c)(cells);
  assert.deepEqual(rows.match(/[\u4e00-\u9fff]/g) || [], [], 'Chinese residue in EN matrix rows');
});

test('MTX-06: EN mode system messages localize without losing diagnostics', () => {
  const c = enCtxWith({});
  const sysMsg = vm.runInContext('sysMsg', c);
  assert.equal(sysMsg('write auto-approved (task preauthorization)'),
    'Write auto-approved by task preauthorization');
  const dyn = 'sandbox round failed: exit status 1';
  assert.equal(sysMsg(dyn), 'Sandbox round failed: exit status 1');
  // 封闭枚举的拼接消息也必须整条本地化, 不留英文残渣
  assert.equal(sysMsg('approval auto-approved by memory'), 'Approval auto-approved by memory');
  assert.equal(sysMsg('task done'), 'Task done');
  assert.equal(sysMsg('unknown event xyz'), 'unknown event xyz');
});

// ---------- 4c. 任务级预授权可见性 ----------

function overviewCtx(tk, lang) {
  const win = {};
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, 'i18n.js'), 'utf8'), { window: win });
  const context = vm.createContext({
    CUR: { cache: { tf: [], tt: [], tmeta: {}, ta: [] }, taskTab: 'overview' },
    LANG: lang || 'zh', I18N_EN: win.I18N_EN, window: win,
    ic: () => '', console,
  });
  const src = [];
  for (const n of ['SEV_LABEL', 'SEV_CLASS', 'SEV_COLOR', 'NOISE_LABEL']) {
    const line = lines.find(l => l.startsWith(`const ${n} = `));
    assert.ok(line, `missing constant ${n}`);
    src.push(line);
  }
  src.push(declaration('t'));
  for (const n of ['esc', 'truncate', 'num', 'fmtTime', 'fmtTokens', 'sevBadge',
    'trustBadge', 'tokenKpi', 'tokenBreakdown', 'severityBars', 'noiseBadge', 'nextStepsGuide', 'paneOverview']) {
    src.push(declaration(n));
  }
  vm.runInContext(src.join('\n'), context);
  return context;
}

test('MTX-07: overview shows preauth state only when the API reports it', () => {
  const on = vm.runInContext('paneOverview', overviewCtx({ preauth_writes: true, preauth_writes_at: '2026-11-25T10:00:00Z', budget: {} }))({ preauth_writes: true, preauth_writes_at: '2026-11-25T10:00:00Z', budget: {} });
  assert.ok(on.includes('无人值守写放行'), 'preauth-on badge missing');
  const off = vm.runInContext('paneOverview', overviewCtx({}))({ preauth_writes: false, budget: {} });
  assert.ok(off.includes('写操作逐条审批'), 'preauth-off badge missing');
  assert.ok(!off.includes('无人值守写放行'));
  // 旧版 API 不回传该字段时不得凭空捏造状态
  const legacy = vm.runInContext('paneOverview', overviewCtx({}))({ budget: {} });
  assert.ok(!legacy.includes('无人值守写放行') && !legacy.includes('写操作逐条审批'), 'fabricated preauth state for legacy API');
});

test('MTX-07: EN overview preauth badges are localized', () => {
  const c = overviewCtx({}, 'en');
  const out = vm.runInContext('paneOverview', c)({ preauth_writes: true, budget: {} });
  assert.ok(out.includes('Unattended writes'), 'EN preauth badge missing');
  const off = vm.runInContext('paneOverview', c)({ preauth_writes: false, budget: {} });
  assert.ok(off.includes('Per-action write approval'), 'EN preauth-off badge missing');
});

// ---------- 5. XSS 不回退 ----------

const payloads = [
  '<img src=x onerror=alert(1)>',
  '</span><svg onload=alert(1)>',
  '<script>alert(1)</script>',
  '"\'><img src=x onerror=alert(1)> &',
];

function escaped(s) {
  return String(s).replace(/[&<>"']/g, ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
}

test('MTX-05: cell module, dimension and reason stay escaped in every new sink', () => {
  for (const p of payloads) {
    const cells = [
      cell(p, p, 'gap', p),
      cell('orders', 'authz', 'gap', DEFERRED + p),
    ];
    const c = ctxWith(plan(cells));
    for (const src of [vm.runInContext('paneModel', c)({}), vm.runInContext('renderMatrixRows', c)(cells)]) {
      assert.ok(!/<(?:img|svg|script)\b/i.test(src), 'payload created an active tag');
      assert.ok(src.includes(escaped(p)), 'payload not escaped at sink');
    }
  }
});

test('MTX-05: unknown system message payload is escaped, never executed', () => {
  const c = ctxWith({});
  const sysMsg = vm.runInContext('sysMsg', c);
  for (const p of payloads) {
    // sysMsg 是纯文本映射: 未知消息原样返回, 不得自行拼接任何标签
    assert.equal(sysMsg(p), p, 'sysMsg must pass unknown text through verbatim');
  }
  // 渲染层: default 分支必须 esc 后再插入
  const d = { kind: 'system', ts: Date.now(), payload: { msg: payloads[0] } };
  const rc = ctxWith({}, []);
  vm.runInContext(constant('ACT_KIND_LABEL'), rc);
  vm.runInContext(declaration('actKindLabel'), rc);
  vm.runInContext(declaration('renderEvent'), rc);
  rc.document = { createElement: () => ({ dataset: {}, classList: { add() {} }, set innerHTML(v) { this._h = v; }, get innerHTML() { return this._h; } }) };
  const el = vm.runInContext('renderEvent', rc)(d);
  assert.ok(!/<img\b/i.test(el.innerHTML), 'system msg injected an active tag');
  assert.ok(el.innerHTML.includes(escaped(payloads[0])), 'system msg not escaped');
});

// ---------- 8. 拦截语义(P0-2) ----------
// 平台拦截 ≠ 目标防御。前端必须按 block_kind 分类呈现, 而不是笼统一句
// 「已拦截」—— 用户要能一眼分清「平台不许做」和「人没批」, 否则会把
// 平台管控误读成目标的安全结论。

test('MTX-08: BLOCK_KIND covers every runner guard kind with distinct labels', () => {
  const c = ctxWith({}, []);
  const start = lines.findIndex(line => line.startsWith('const BLOCK_KIND = '));
  assert.notEqual(start, -1, 'missing BLOCK_KIND');
  vm.runInContext(constant('BLOCK_KIND'), c);
  const map = vm.runInContext('BLOCK_KIND', c);
  const kinds = ['deny', 'hard', 'approval_denied', 'approval_expired', 'precheck_error'];
  for (const k of kinds) {
    assert.ok(typeof map[k] === 'string' && map[k].length > 0, `missing label for ${k}`);
  }
  // 标签必须互不相同, 否则分类在 UI 上等于没做
  assert.equal(new Set(kinds.map(k => map[k])).size, kinds.length, 'labels must be distinct');
  // 平台类必须点明「不可绕过 / 不可协商」, 人工类必须点明是人
  assert.match(map.deny, /不可绕过/);
  assert.match(map.hard, /不可协商/);
  assert.match(map.approval_denied, /人工/);
});

test('MTX-08: observation renders the kind-specific label, unknown kind falls back', () => {
  const rc = ctxWith({}, []);
  vm.runInContext(constant('BLOCK_KIND'), rc);
  vm.runInContext(constant('ACT_KIND_LABEL'), rc);
  vm.runInContext(declaration('actKindLabel'), rc);
  vm.runInContext(declaration('renderEvent'), rc);
  rc.document = { createElement: () => ({ dataset: {}, classList: { add() {} }, set innerHTML(v) { this._h = v; }, get innerHTML() { return this._h; } }) };
  const render = vm.runInContext('renderEvent', rc);
  const mk = (kind) => render({ kind: 'observation', ts: Date.now(), payload: { blocked: true, block_kind: kind, reason: 'why' } });
  assert.ok(mk('hard').innerHTML.includes('平台硬底线（不可协商）'), 'hard label missing');
  assert.ok(mk('approval_denied').innerHTML.includes('人工否决'), 'human denial label missing');
  // 未知/缺失 kind 回落到通用词, 不吞掉 reason
  for (const k of ['weird', undefined]) {
    const out = mk(k).innerHTML;
    assert.ok(out.includes('已拦截'), 'unknown kind must fall back');
    assert.ok(out.includes('why'), 'reason must survive');
  }
  // 未拦截的观察不得出现拦截标签
  const ok = render({ kind: 'observation', ts: Date.now(), payload: { exit_code: 0, output: 'HTTP/1.1 200 OK' } });
  assert.ok(!ok.innerHTML.includes('已拦截'), 'executed observation must not be labelled blocked');
});

test('MTX-08: block labels are localized in EN with no Chinese residue', () => {
  const win = {};
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, 'i18n.js'), 'utf8'), { window: win });
  const rc = ctxWith({}, []);
  rc.LANG = 'en';
  rc.I18N_EN = win.I18N_EN;
  rc.window = win;
  rc.t = (s, vars) => {
    const out = (rc.LANG === 'en' && win.I18N_EN[s]) || s;
    return vars ? out.replace(/\{(\w+)\}/g, (_, k) => vars[k]) : out;
  };
  vm.runInContext(constant('BLOCK_KIND'), rc);
  vm.runInContext(constant('ACT_KIND_LABEL'), rc);
  vm.runInContext(declaration('actKindLabel'), rc);
  vm.runInContext(declaration('renderEvent'), rc);
  rc.document = { createElement: () => ({ dataset: {}, classList: { add() {} }, set innerHTML(v) { this._h = v; }, get innerHTML() { return this._h; } }) };
  const render = vm.runInContext('renderEvent', rc);
  for (const k of ['deny', 'hard', 'approval_denied', 'approval_expired', 'precheck_error', 'weird']) {
    const out = render({ kind: 'observation', ts: Date.now(), payload: { blocked: true, block_kind: k, reason: 'platform refused' } }).innerHTML;
    assert.ok(!/[一-鿿]/.test(out), `EN observation kept Chinese for kind=${k}: ${out}`);
  }
});

// ---------- 9. 任务列表漏洞分档(P1-5) ----------
// 只回总数时「12 个发现」无法区分 12 条 info 与 3 个 critical。
// 前端必须按严重度着色分档, 且零发现/缺字段时不崩、不捏造。

test('MTX-09: severityBreakdown renders colored per-severity counts', () => {
  const c = ctxWith({}, []);
  vm.runInContext(declaration('severityBreakdown'), c);
  const fn = vm.runInContext('severityBreakdown', c);
  const out = fn({ critical: 2, high: 1, medium: 0, low: 0, info: 3 });
  assert.ok(out.includes('2'), 'critical count missing');
  assert.ok(out.includes('b-critical'), 'critical must use its severity class');
  assert.ok(out.includes('b-high'), 'high must use its severity class');
  // 零档不渲染, 避免一排 0 噪声
  assert.ok(!out.includes('b-medium'), 'zero buckets must be omitted');
  assert.ok(!out.includes('b-low'), 'zero buckets must be omitted');
});

test('MTX-09: severityBreakdown degrades honestly without inventing data', () => {
  const c = ctxWith({}, []);
  vm.runInContext(declaration('severityBreakdown'), c);
  const fn = vm.runInContext('severityBreakdown', c);
  // 全 0 → 明确的 0, 不是空白也不是 dash 伪装
  assert.match(fn({ critical: 0, high: 0, medium: 0, low: 0, info: 0 }), /0/);
  // 缺字段(旧后端) → 回落到总数, 不捏造分档
  const fallback = fn(undefined, 7);
  assert.ok(fallback.includes('7'), 'must fall back to the legacy total');
  assert.ok(!fallback.includes('b-critical'), 'must not invent a severity split');
  // 两者都缺 → 0
  assert.match(fn(undefined, undefined), /0/);
});

test('MTX-09: unknown severity keys are ignored, never rendered as a new bucket', () => {
  const c = ctxWith({}, []);
  vm.runInContext(declaration('severityBreakdown'), c);
  const fn = vm.runInContext('severityBreakdown', c);
  const out = fn({ critical: 1, bogus: 99 });
  assert.ok(!out.includes('99'), 'unknown bucket must not be rendered');
  assert.ok(!out.includes('bogus'), 'unknown bucket name must not leak');
});

test('MTX-09: task rows show the breakdown and keep XSS-safe sinks', () => {
  const tasks = [{
    id: 't1', title: 'demo', goal: '', scope: ['mr-range'], status: 'done',
    findings: 3, intents: 2, created_at: new Date().toISOString(),
    severity_counts: { critical: 1, high: 2, medium: 0, low: 0, info: 0 },
  }];
  const c = ctxWith({ tasks }, []);
  c.TASK_FILTER = { q: '', status: '' };
  const rows = [];
  c.$ = (sel) => (sel === '#task-rows' ? { set innerHTML(v) { rows.push(v); }, get innerHTML() { return rows[rows.length - 1] || ''; } } : null);
  c.$$ = () => [];
  for (const n of ['severityBreakdown', 'stBadge', 'stLabel', 'ago', 'renderTaskRows']) {
    const start = lines.findIndex(line => line.startsWith(`function ${n}(`));
    if (start !== -1) vm.runInContext(declaration(n), c);
  }
  const stc = lines.findIndex(line => line.startsWith('const ST_CLASS = '));
  if (stc !== -1) vm.runInContext(constant('ST_CLASS'), c);
  vm.runInContext('renderTaskRows', c)();
  const out = rows.join('');
  assert.ok(out.includes('b-critical'), 'task row must render the severity breakdown');
  assert.ok(!/<(?:img|svg|script)\b/i.test(out), 'active tag injected');
});

// ---------- 10. 流量检索(P1-3) ----------
// 明细窗口只有最近 N 条, 前端子串过滤会让窗口外的记录「看起来不存在」。
// 内容检索必须走服务端全量; 前端只负责组装参数、诚实呈现命中数与不可用状态。

test('MTX-10: trafficQuery sends content search to the server, never filters locally', () => {
  const c = ctxWith({}, []);
  vm.runInContext(declaration('trafficQuery'), c);
  const fn = vm.runInContext('trafficQuery', c);
  const qs = fn({ q: 'admin', path: '/api/', status: '4xx', min_len: '10', max_len: '900', sort: 'resp_len', order: 'asc' }, 't1', 300);
  const p = new URLSearchParams(qs);
  assert.equal(p.get('task_id'), 't1');
  assert.equal(p.get('q'), 'admin');
  assert.equal(p.get('path'), '/api/');
  assert.equal(p.get('status'), '4xx');
  assert.equal(p.get('min_len'), '10');
  assert.equal(p.get('max_len'), '900');
  assert.equal(p.get('sort'), 'resp_len');
  assert.equal(p.get('order'), 'asc');
  assert.equal(p.get('limit'), '300');
});

test('MTX-10: trafficQuery omits empty filters and survives missing values', () => {
  const c = ctxWith({}, []);
  vm.runInContext(declaration('trafficQuery'), c);
  const fn = vm.runInContext('trafficQuery', c);
  const p = new URLSearchParams(fn({}, '', undefined));
  for (const k of ['q', 'path', 'status', 'min_len', 'max_len', 'task_id']) {
    assert.equal(p.get(k), null, `${k} must be omitted when empty`);
  }
  // 空白输入不得变成一次无意义检索
  const p2 = new URLSearchParams(fn({ q: '   ', path: '  ' }, '', 300));
  assert.equal(p2.get('q'), null);
  assert.equal(p2.get('path'), null);
});

test('MTX-10: trafficQuery keeps denied filter and cursor pagination', () => {
  const c = ctxWith({}, []);
  vm.runInContext(declaration('trafficQuery'), c);
  const fn = vm.runInContext('trafficQuery', c);
  const p = new URLSearchParams(fn({ denied: '1' }, 't1', 300, 42));
  assert.equal(p.get('denied'), '1');
  assert.equal(p.get('before_id'), '42');
  // denied='' 表示全部, 不应下发
  assert.equal(new URLSearchParams(fn({ denied: '' }, 't1', 300)).get('denied'), null);
});

test('MTX-10: matched vs total are reported honestly, never conflated', () => {
  const c = ctxWith({}, []);
  vm.runInContext(declaration('trafficCountLabel'), c);
  const fn = vm.runInContext('trafficCountLabel', c);
  // 有筛选: 命中数与全量分开说
  const filtered = fn({ total: 12000, matched: 7, window: 7 }, true);
  assert.ok(filtered.includes('7'), 'matched count missing');
  assert.ok(filtered.includes('12000') || filtered.includes('12,000'), 'full total missing');
  // 无筛选: 只说窗口/全量, 不捏造命中数
  const plain = fn({ total: 12000, window: 300 }, false);
  assert.ok(plain.includes('300'), 'window count missing');
  // 命中数超过窗口时必须点明「还有更多」, 不能让用户以为只有这些
  const more = fn({ total: 12000, matched: 900, window: 300 }, true);
  assert.ok(more.includes('900'), 'must show the full matched count, not the window');
});

test('MTX-10: search unavailable is surfaced as an error, not an empty result', () => {
  const c = ctxWith({}, []);
  vm.runInContext(declaration('trafficSearchError'), c);
  const fn = vm.runInContext('trafficSearchError', c);
  const out = fn('traffic content search is unavailable (body columns missing)');
  assert.ok(out.includes('al-err') || out.includes('al-warn'), 'must render an alert');
  assert.ok(!out.includes('没有匹配'), 'must not masquerade as an empty result');
  assert.ok(out.includes('检索'), 'must explain the capability problem');
});

// ---------- 11. 证据链: 角色化绑定 + 重测不裁决 ----------
//
// 后端把证据按 baseline/proof/verification/supporting 角色化绑定后, 前端一度
// 只把 evidence 自由文本贴出来 —— 复核者仍无法回答「哪条是基线、哪条是攻击证明」。
// 更危险的是重测: 若 UI 暗示「重测跑完 = 已修复」, 就会制造虚假的安全结论。
// 本组锁死分组语义、缺失提示与「平台不裁决」声明。

// vm.runInContext 返回的数组属于另一个 realm, 与宿主 Array.prototype 不同 ——
// deepStrictEqual 会因原型不同而失败(值其实一致)。断言前统一归一化到本 realm,
// 这是夹具问题, 不是放宽断言。
function plain(v) { return JSON.parse(JSON.stringify(v)); }

function evCtx(extra = []) {
  const c = ctxWith({}, ['esc', 'truncate', 'num', 'fmtFull', ...extra]);
  for (const n of ['EVIDENCE_ROLE', 'EVIDENCE_ROLE_ORDER', 'EVIDENCE_ROLE_CLASS', 'FIND_STATUS_LABEL', 'FIND_STATUS_CLASS']) {
    vm.runInContext(constant(n), c);
  }
  for (const n of ['evidenceGroups', 'evidenceRoleLabel', 'evidenceSummary', 'retestNotice', 'renderEvidenceChain', 'findStatusBadge']) {
    vm.runInContext(declaration(n), c);
  }
  return c;
}

const EV = [
  { traffic_id: 3, role: 'proof', position: 2, url: 'http://t.test/api/orders/2', method: 'GET', status_code: 200, note: 'cross-account' },
  { traffic_id: 1, role: 'baseline', position: 1, url: 'http://t.test/api/orders/1', method: 'GET', status_code: 200, note: 'own session' },
  { traffic_id: 9, role: 'verification', position: 3, url: 'http://t.test/api/orders/2', method: 'GET', status_code: 403, note: 'after fix' },
];

test('MTX-11: evidence groups follow the narrative order, not insertion order', () => {
  const c = evCtx();
  const g = vm.runInContext('evidenceGroups', c)(EV);
  assert.deepEqual(plain(Object.keys(g)), ['baseline', 'proof', 'verification', 'supporting']);
  assert.equal(g.baseline[0].traffic_id, 1);
  assert.equal(g.proof[0].traffic_id, 3);
  assert.equal(g.verification[0].traffic_id, 9);
  assert.equal(g.supporting.length, 0);
  // 同角色内按 position 排序, 不按数组顺序
  const g2 = vm.runInContext('evidenceGroups', c)([
    { traffic_id: 8, role: 'proof', position: 5 },
    { traffic_id: 7, role: 'proof', position: 2 },
  ]);
  assert.deepEqual(plain(g2.proof.map(b => b.traffic_id)), [7, 8]);
});

test('MTX-11: unknown roles are kept, never silently dropped', () => {
  const c = evCtx();
  const g = vm.runInContext('evidenceGroups', c)([
    { traffic_id: 11, role: 'future_role', position: 1 },
    { traffic_id: 12, position: 2 },
  ]);
  const ids = Object.values(g).flat().map(b => b.traffic_id).sort();
  assert.deepEqual(plain(ids), [11, 12], 'backend-added roles must still surface in the UI');
  // 非法输入不得抛异常
  assert.deepEqual(plain(vm.runInContext('evidenceGroups', c)(null).proof), []);
  assert.deepEqual(plain(vm.runInContext('evidenceGroups', c)(undefined).baseline), []);
});

test('MTX-11: summary calls out a missing baseline or missing proof', () => {
  const c = evCtx();
  const fn = vm.runInContext('evidenceSummary', c);
  assert.ok(fn([]).includes('尚未绑定'), 'empty chain must say so');
  const onlyProof = fn([{ traffic_id: 3, role: 'proof', position: 1 }]);
  assert.ok(onlyProof.includes('缺少'), 'a proof without a control group is not a complete chain');
  assert.ok(onlyProof.includes('基线对照'), 'must name the missing role');
  const onlyBaseline = fn([{ traffic_id: 1, role: 'baseline', position: 1 }]);
  assert.ok(onlyBaseline.includes('攻击证明'), 'must name the missing proof');
  const full = fn(EV);
  assert.ok(!full.includes('缺少'), 'a complete chain must not warn');
  assert.ok(full.includes('基线对照') && full.includes('攻击证明') && full.includes('修复复验'));
});

test('MTX-11: retest notice denies platform adjudication explicitly', () => {
  const c = evCtx();
  const notice = vm.runInContext('retestNotice', c)();
  assert.ok(notice.includes('不自动判定'), 'must state the platform does not adjudicate');
  assert.ok(notice.includes('没复现不等于已修复'), 'a failed reproduction must not read as a fix');
  assert.ok(notice.includes('人工判定'), 'the decision must be handed to a human');
  // 不得出现任何暗示平台已下结论的措辞
  for (const bad of ['已修复结论', '平台判定为', '自动标记为已修复']) {
    assert.ok(!notice.includes(bad), `must not imply a verdict: ${bad}`);
  }
});

test('MTX-11: evidence chain renders every bound request with an unbind action', () => {
  const c = evCtx();
  const html = vm.runInContext('renderEvidenceChain', c)({ id: 'f1', evidence_version: 3, evidence_bindings: EV });
  assert.ok(html.includes('证据链'), 'section title missing');
  assert.ok(html.includes('v3'), 'optimistic-concurrency version must be visible');
  for (const b of EV) {
    assert.ok(html.includes(`#${b.traffic_id}`), `traffic ${b.traffic_id} missing`);
    assert.ok(html.includes(b.note), `note for ${b.traffic_id} missing`);
  }
  assert.ok(html.includes('openTrafficDetail(3)'), 'each binding must open the raw request');
  assert.ok(html.includes("unbindEvidence('f1',3)"), 'unbind action missing');
  assert.ok(html.includes("openEvidencePicker('f1')"), 'bind action missing');
});

test('MTX-11: an empty chain offers binding instead of pretending evidence exists', () => {
  const c = evCtx();
  const html = vm.runInContext('renderEvidenceChain', c)({ id: 'f2', evidence_bindings: [] });
  assert.ok(html.includes('尚未绑定结构化证据'));
  assert.ok(html.includes("openEvidencePicker('f2')"));
  assert.ok(!html.includes('unbindEvidence'), 'nothing to unbind');
  // 缺字段也不得崩
  assert.ok(vm.runInContext('renderEvidenceChain', c)({ id: 'f3' }).includes('尚未绑定'));
});

test('MTX-11: a denied binding is labelled as a platform block, not a target response', () => {
  const c = evCtx();
  const html = vm.runInContext('renderEvidenceChain', c)({
    id: 'f4',
    evidence_bindings: [{ traffic_id: 5, role: 'proof', position: 1, url: 'http://t.test/x', method: 'DELETE', status_code: 0, denied: true }],
  });
  assert.ok(html.includes('拦截'), 'a platform-blocked request must not show a fake status code');
  assert.ok(!html.includes('>0<'), 'must not render status 0 as if the target answered');
});

test('MTX-11: the drawer gates retest on bound evidence and carries the notice', () => {
  // 抽屉整体依赖 DOM, 这里只锁死生产源码里的两条硬契约(不做脆弱的全量渲染)。
  assert.ok(/openRetestModal\('\$\{f\.id\}'\)/.test(inlineScript), 'retest entry must exist in the drawer');
  assert.ok(/title="\$\{esc\(retestNotice\(\)\)\}"/.test(inlineScript), 'retest button must carry the no-adjudication notice');
  const gated = inlineScript.match(/\(f\.evidence_bindings\|\|\[\]\)\.length[\s\S]{0,400}?disabled/);
  assert.ok(gated, 'retest must be disabled until evidence is bound');
  assert.ok(inlineScript.includes("${renderEvidenceChain(f)}"), 'evidence chain must be rendered in the drawer');
});

// ---------- 12. 模型池健康展示 ----------
//
// 后端把硬失败(401/402/403/404)与瞬态(429/5xx)分流后, 前端若一律显示"正常",
// 用户就看不出「密钥废了要人去改」和「限流平台会自己扛」的区别 —— 后端的分流
// 在 UI 上等于没做。更糟的是把从未探测过的 profile 显示成"可用", 那是捏造状态。

function poolCtx() {
  const c = ctxWith({}, ['esc', 'truncate', 'num', 'fmtTime']);
  for (const n of ['poolHealthLabel', 'poolHealthClass', 'poolFailureHint', 'renderPoolRows']) {
    vm.runInContext(declaration(n), c);
  }
  return c;
}

test('MTX-12: pool health has three honest states, never a fabricated OK', () => {
  const c = poolCtx();
  const label = vm.runInContext('poolHealthLabel', c);
  const klass = vm.runInContext('poolHealthClass', c);
  assert.equal(label({ open: true, last_ok: '2026-11-26T02:00:00Z' }), '熔断中');
  assert.equal(klass({ open: true }), 'b-err');
  assert.equal(label({ open: false, last_ok: '2026-11-26T02:00:00Z' }), '可用');
  assert.equal(klass({ open: false, last_ok: '2026-11-26T02:00:00Z' }), 'b-ok');
  // 从未成功过 → 未探测, 不得显示可用
  assert.equal(label({ open: false }), '未探测');
  assert.equal(label({ open: false, last_ok: '0001-01-01T00:00:00Z' }), '未探测');
  assert.equal(label(null), '未探测');
  assert.notEqual(klass({ open: false }), 'b-ok', 'an unprobed profile must not look healthy');
});

test('MTX-12: fatal and transient failures get different, actionable guidance', () => {
  const c = poolCtx();
  const hint = vm.runInContext('poolFailureHint', c);
  const fatal = hint({ reason: 'fatal' });
  const transient = hint({ reason: 'transient' });
  const request = hint({ reason: 'request' });
  assert.ok(fatal.includes('重试不会恢复'), 'fatal must say retrying is useless');
  assert.ok(fatal.includes('检查'), 'fatal must tell the human to fix the config');
  assert.ok(transient.includes('退避重试'), 'transient must say the platform handles it');
  assert.ok(!transient.includes('重试不会恢复'), 'transient must not read as fatal');
  assert.ok(request.includes('未熔断'), 'a 400 must be explained as not tripping the breaker');
  assert.equal(hint({}), '');
  assert.equal(hint(null), '');
});

test('MTX-12: an open breaker shows its recovery time, not a silent red badge', () => {
  const c = poolCtx();
  const html = vm.runInContext('renderPoolRows', c)(
    [{ id: 'p1', name: 'primary', base_url: 'http://a/v1', model: 'm-a', priority: 10, enabled: true }],
    [{ id: 'p1', open: true, until: '2026-11-26T03:05:00Z', reason: 'fatal', last_ok: '2026-11-26T02:00:00Z' }]);
  assert.ok(html.includes('熔断中'), 'breaker state must be visible');
  assert.ok(html.includes('恢复'), 'recovery time must be shown so the user knows it self-heals');
  assert.ok(html.includes('重试不会恢复'), 'the fatal-failure guidance must reach the row');
  assert.ok(html.includes("deleteProfile('p1')") && html.includes("openProfileModal('p1')"));
});

test('MTX-12: an empty pool says it falls back, never implies models are configured', () => {
  const c = poolCtx();
  const html = vm.runInContext('renderPoolRows', c)([], []);
  assert.ok(html.includes('沿用上方单模型配置'), 'must explain the fallback');
  assert.ok(!html.includes('<table'), 'no phantom rows');
  // 缺字段不得崩
  assert.ok(vm.runInContext('renderPoolRows', c)(null, null).includes('沿用'));
});

test('MTX-12: a profile with no health data is rendered as unprobed', () => {
  const c = poolCtx();
  const html = vm.runInContext('renderPoolRows', c)(
    [{ id: 'p9', name: 'new', base_url: 'http://n/v1', model: 'm-n', priority: 50, enabled: false }], []);
  assert.ok(html.includes('未探测'), 'missing health must not be rendered as available');
  assert.ok(!html.includes('b-ok">可用'), 'must not fabricate a healthy badge');
});

// ---------- 13. 通知渠道: 地址即凭据 + 失败归因 ----------
//
// 通知渠道的 webhook URL 本身就是凭据, 且外发受 SSRF 防线约束。UI 上有两个
// 会造成真实损害的失真:
//   1. 编辑时把展示用的掩码串当真实地址回传 —— 一次"只改名字"就把渠道打废;
//   2. 把"平台拒绝外发(SSRF)"渲染成"渠道故障" —— 用户会去反复重试/换密钥,
//      而真正要做的是改目标地址。两者的处置方式完全相反。
// 本组锁死这两条契约, 外加订阅语义(空订阅＝全部, 不是"没订阅")。

function notifyCtx() {
  const c = ctxWith({}, ['esc', 'truncate', 'num']);
  for (const n of ['NOTIFY_KIND_LABEL', 'NOTIFY_EVENT_LABEL', 'NOTIFY_STATUS_LABEL']) {
    vm.runInContext(constant(n), c);
  }
  for (const n of ['channelKindLabel', 'notifyEventLabel', 'deliveryStatusLabel',
    'channelEventSummary', 'renderChannelRows', 'channelFormBody', 'deliveryStateNote']) {
    vm.runInContext(declaration(n), c);
  }
  return c;
}

const CH = {
  id: 'c1', name: '安全群', kind: 'feishu',
  url: 'https://open.feishu.cn/open-apis/bot/v2/hook/****',
  events: ['finding', 'task_failed'], min_severity: 'high', enabled: true,
};

test('MTX-13: an empty subscription means all events, never a blank cell', () => {
  const c = notifyCtx();
  const fn = vm.runInContext('channelEventSummary', c);
  assert.equal(fn([]), '全部事件', 'empty list is a wildcard, not "nothing subscribed"');
  assert.equal(fn(null), '全部事件');
  assert.equal(fn(undefined), '全部事件');
  assert.equal(fn(['*']), '全部事件');
  const some = fn(['finding', 'task_failed']);
  assert.ok(some.includes('新漏洞发现') && some.includes('任务失败'));
  assert.ok(!some.includes('全部事件'), 'an explicit subscription must not read as a wildcard');
  // 后端新增事件类型时前端不得吞掉
  assert.ok(fn(['future_kind']).includes('future_kind'));
});

test('MTX-13: editing without the explicit toggle never sends a URL', () => {
  const c = notifyCtx();
  const fn = vm.runInContext('channelFormBody', c);
  // 编辑但未勾选「修改地址」: 请求体里不得出现 url / change_url —— 否则展示用的
  // 掩码串会被当成真实地址写回, 渠道从此永久失效。
  const body = fn({ name: 'renamed', kind: 'feishu', url: CH.url, editing: true, changeURL: false });
  assert.ok(!('url' in body), 'a rename must not carry any URL');
  assert.ok(!('change_url' in body), 'change_url must stay absent unless explicitly requested');
  assert.equal(body.name, 'renamed');
  // 勾选后才下发, 且必须是真实地址而非掩码
  const changed = fn({ name: 'renamed', kind: 'feishu', url: 'https://hooks.slack.com/services/T/B/X', editing: true, changeURL: true });
  assert.equal(changed.change_url, true);
  assert.equal(changed.url, 'https://hooks.slack.com/services/T/B/X');
  // 新建必须带地址
  const created = fn({ name: 'new', kind: 'slack', url: 'https://hooks.slack.com/services/T/B/Y', editing: false });
  assert.equal(created.url, 'https://hooks.slack.com/services/T/B/Y');
  assert.ok(!('change_url' in created), 'creation is not an address change');
});

test('MTX-13: form body keeps subscription, threshold and rate honest', () => {
  const c = notifyCtx();
  const fn = vm.runInContext('channelFormBody', c);
  const body = fn({ name: 'n', kind: 'wecom', events: ['finding'], sev: 'critical', rate: 5, enabled: false, editing: false, url: 'https://qyapi.weixin.qq.com/x' });
  assert.deepEqual(plain(body.events), ['finding']);
  assert.equal(body.min_severity, 'critical');
  assert.equal(body.rate_per_min, 5);
  assert.equal(body.enabled, false, 'a disabled channel must not be silently re-enabled');
  // 缺省不得伪造订阅
  assert.deepEqual(plain(fn({}).events), []);
  assert.equal(fn({}).min_severity, 'low');
  assert.equal(fn({}).enabled, true);
  // 空密钥不下发, 避免把已有加签清空
  assert.ok(!('secret' in fn({ editing: true })), 'an untouched secret must not be overwritten');
  assert.equal(fn({ secret: 'SEC123', editing: true }).secret, 'SEC123');
});

test('MTX-13: SSRF refusal and vendor business error get different diagnoses', () => {
  const c = notifyCtx();
  const fn = vm.runInContext('deliveryStateNote', c);
  // 平台拒绝外发: 后端措辞 "notification egress refused" / "blocked: ..."
  const refused = fn({ last_error: 'notification egress refused for 127.0.0.1: blocked: loopback address 127.0.0.1' });
  assert.ok(refused.includes('平台拒绝外发'), 'must be attributed to the platform, not the vendor');
  assert.ok(refused.includes('SSRF'));
  assert.ok(refused.includes('地址'), 'the fix is to change the target address');
  assert.ok(!refused.includes('加签'), 'must not send the user to rotate a signing secret');
  const redirect = fn({ last_error: 'blocked redirect to a different host: a.test -> 169.254.169.254' });
  assert.ok(redirect.includes('平台拒绝外发'), 'a blocked redirect is also a platform decision');
  // 渠道业务错误: HTTP 200 但 errcode/code != 0
  const vendor = fn({ last_error: 'wecom errcode=93000: invalid webhook url' });
  assert.ok(vendor.includes('渠道返回业务错误'));
  assert.ok(vendor.includes('加签') || vendor.includes('核对渠道配置'));
  assert.ok(!vendor.includes('SSRF'), 'a vendor rejection must not read as an egress block');
  const feishu = fn({ last_error: 'feishu code=19021: sign match fail' });
  assert.ok(feishu.includes('渠道返回业务错误'));
  // 无错误 / 未知错误不得编造归因
  assert.equal(fn({}), '');
  assert.equal(fn(null), '');
  assert.equal(fn({ last_error: 'connection reset by peer' }), '');
});

test('MTX-13: delivery states are fully labelled, unknown ones stay raw', () => {
  const c = notifyCtx();
  const fn = vm.runInContext('deliveryStatusLabel', c);
  assert.equal(fn('pending'), '待投递');
  assert.equal(fn('sending'), '投递中');
  assert.equal(fn('sent'), '已送达');
  assert.equal(fn('failed'), '失败');
  assert.equal(fn('quarantined'), 'quarantined', 'backend-added states must still surface');
  assert.equal(fn(''), '—');
  const kind = vm.runInContext('channelKindLabel', c);
  for (const k of ['slack', 'wecom', 'feishu', 'dingtalk', 'discord', 'webhook']) {
    assert.notEqual(kind(k), '—', `channel kind ${k} must be labelled`);
  }
  assert.equal(kind('mattermost'), 'mattermost');
});

test('MTX-13: channel rows show the masked URL and offer test/edit/delete', () => {
  const c = notifyCtx();
  const html = vm.runInContext('renderChannelRows', c)([CH]);
  assert.ok(html.includes('安全群'));
  assert.ok(html.includes('飞书'));
  assert.ok(html.includes('新漏洞发现'), 'subscription must be human-readable');
  assert.ok(html.includes('high'), 'severity threshold must be visible');
  assert.ok(html.includes("testChannel('c1')"), 'test action missing');
  assert.ok(html.includes("openChannelModal('c1')"), 'edit action missing');
  assert.ok(html.includes("deleteChannel('c1')"), 'delete action missing');
  // 只展示后端给的掩码串, 不得自行拼接或还原地址
  assert.ok(html.includes('****'), 'the masked URL from the API must be shown as-is');
});

test('MTX-13: an empty channel list explains the consequence, not a blank table', () => {
  const c = notifyCtx();
  const fn = vm.runInContext('renderChannelRows', c);
  const html = fn([]);
  assert.ok(html.includes('只在控制台可见'), 'must state what the user loses without a channel');
  assert.ok(!html.includes('<table'), 'no phantom rows');
  assert.ok(fn(null).includes('只在控制台可见'), 'missing payload must not crash');
});

test('MTX-13: channel names and URLs stay escaped in the table sink', () => {
  const c = notifyCtx();
  const html = vm.runInContext('renderChannelRows', c)([
    { id: 'c2', name: '<img src=x onerror=alert(1)>', kind: 'webhook', url: 'https://x.test/"><script>alert(2)</script>', events: [], enabled: false },
  ]);
  assert.ok(!html.includes('<img src=x'), 'name must be escaped');
  assert.ok(!html.includes('<script>alert(2)'), 'URL must be escaped');
  assert.ok(html.includes('&lt;img'), 'escaped form must be present');
});

test('MTX-13: the channel modal gates address editing behind an explicit toggle', () => {
  // 模态整体依赖 DOM, 这里锁死生产源码中的硬契约(不做脆弱的全量渲染)。
  assert.ok(/id="ch-changeurl"/.test(inlineScript), 'the explicit change-address toggle must exist');
  assert.ok(/id="ch-url" value="\$\{esc\(c\.url\|\|''\)\}" disabled/.test(inlineScript),
    'the URL input must start disabled when editing');
  assert.ok(/inp\.disabled=!cb\.checked/.test(inlineScript), 'the toggle must control the input');
  assert.ok(/if\(cb\.checked\) inp\.value=''/.test(inlineScript),
    'enabling the toggle must clear the masked value so it cannot be submitted as a real URL');
  // 后端拒绝掩码串, 前端也不得把它当默认值提交
  assert.ok(/changeURL:!!\(cb&&cb\.checked\)/.test(inlineScript), 'save must read the toggle state');
});

test('MTX-13: delivery history separates state from cause and offers retry', () => {
  assert.ok(/deliveryStateNote\(d\)/.test(inlineScript), 'history rows must carry a diagnosis, not just raw error text');
  assert.ok(/retryDelivery\(\$\{d\.id\}\)/.test(inlineScript), 'failed deliveries must be retryable');
  const gated = inlineScript.match(/d\.status==='failed'\?`<button[^`]{0,120}retryDelivery/);
  assert.ok(gated, 'retry must only appear on failed deliveries');
  assert.ok(/esc\(truncate\(d\.last_error\|\|'',60\)\)/.test(inlineScript), 'error text must be escaped and truncated');
});

// ---------- 14. 活动流: 服务端检索 + 按天分组 + 未读播报 ----------
//
// 活动流默认窗口只有最近 500 条。前端曾在窗口内做 kind 过滤 —— 窗口外的
// 事件根本不存在, 用户搜不到会误判「worker 没执行过」。P2-8 把检索/筛选
// 全部搬到服务端后, 前端契约有三条红线:
//   1. 筛选变化必须重查服务端, 绝不就地过滤已加载窗口;
//   2. 命中数(matched)与全量(total)分开说, 不拿窗口行数冒充;
//   3. 用户回看历史时新事件只计未读, 不抢滚动条; 未读横幅必须可操作。

function actCtx(cache = {}) {
  const c = ctxWith(cache, ['esc', 'truncate', 'num']);
  vm.runInContext(constant('ACT_KIND_LABEL'), c);
  for (const n of ['actKindLabel', 'activityQuery', 'activityCountLabel',
    'activityDayGroups', 'activityDayLabel', 'unreadBanner',
    'activityFilterState', 'activityFiltered']) {
    vm.runInContext(declaration(n), c);
  }
  return c;
}

test('MTX-14: activityQuery sends filters to the server and omits empty ones', () => {
  const c = actCtx();
  const fn = vm.runInContext('activityQuery', c);
  const qs = fn({ kind: 'tool_call', q: ' sqlmap ', since: '', until: '' }, 500, 8);
  const p = new URLSearchParams(qs);
  assert.equal(p.get('kind'), 'tool_call');
  assert.equal(p.get('q'), 'sqlmap', 'q must be trimmed');
  assert.equal(p.get('limit'), '500');
  assert.equal(p.get('before'), '8');
  assert.ok(!p.has('since') && !p.has('until'), 'empty filters must not be sent');
  // 全空时不下发无意义参数
  const empty = new URLSearchParams(fn({}, 0, 0));
  assert.equal(empty.toString(), '');
  // null 安全
  assert.equal(new URLSearchParams(fn(null, 100)).get('limit'), '100');
});

test('MTX-14: matched and total are reported honestly, never conflated', () => {
  const c = actCtx();
  const fn = vm.runInContext('activityCountLabel', c);
  const meta = { total: 12000, matched: 3, items: new Array(3) };
  const filtered = fn(meta, true);
  assert.ok(filtered.includes('3'), 'must show the filter hit count');
  assert.ok(filtered.includes('12,000'), 'must show the full task count');
  assert.ok(filtered.includes('命中'), 'filtered mode must be labelled as hits');
  const plainLabel = fn({ total: 12000, items: new Array(500) }, false);
  assert.ok(plainLabel.includes('500') && plainLabel.includes('12,000'));
  assert.ok(!plainLabel.includes('命中'), 'unfiltered mode must not claim hits');
  // 窗口行数(500)绝不能冒充命中数
  assert.ok(!fn({ total: 12000, matched: 3, items: new Array(500) }, true).startsWith('命中 500'));
  assert.ok(fn(null, true).includes('0'), 'missing meta must degrade to zero, not crash');
});

test('MTX-14: day groups follow the calendar, ascending, without dropping events', () => {
  const c = actCtx();
  const fn = vm.runInContext('activityDayGroups', c);
  const d1 = new Date(2026, 10, 25, 23, 59).getTime();
  const d2 = new Date(2026, 10, 26, 0, 1).getTime();
  const items = [
    { id: 1, ts: d1 }, { id: 2, ts: d1 + 1000 },
    { id: 3, ts: d2 }, { id: 4, ts: d2 + 1000 },
  ];
  const g = plain(fn(items));
  assert.equal(g.length, 2, 'crossing midnight must split into two days');
  assert.equal(g[0].day, '2026-11-25');
  assert.equal(g[1].day, '2026-11-26');
  assert.deepEqual(g[0].items.map(x => x.id), [1, 2]);
  assert.deepEqual(g[1].items.map(x => x.id), [3, 4]);
  // 不吞数据 / null 安全
  assert.deepEqual(plain(fn(null)), []);
  assert.equal(plain(fn([{ id: 9 }])).length, 1, 'an event without ts must still surface');
});

test('MTX-14: today and yesterday get relative labels, older days stay factual', () => {
  const c = actCtx();
  const fn = vm.runInContext('activityDayLabel', c);
  const k = d => d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
  const now = new Date();
  assert.equal(fn(k(now)), '今天');
  assert.equal(fn(k(new Date(now.getTime() - 86400000))), '昨天');
  assert.equal(fn('2026-01-05'), '2026-01-05', 'older days must show the factual date');
});

test('MTX-14: the unread banner is actionable, and zero unread renders nothing', () => {
  const c = actCtx();
  const fn = vm.runInContext('unreadBanner', c);
  assert.equal(fn(0), '');
  assert.equal(fn(null), '');
  assert.equal(fn(-2), '');
  const html = fn(7);
  assert.ok(html.includes('7'), 'the count must be visible');
  assert.ok(html.includes('回到最新'), 'the banner must offer the jump action');
  assert.ok(html.includes('jumpToLatest()'), 'the action must be wired');
});

test('MTX-14: kind labels cover known kinds and keep unknown ones raw', () => {
  const c = actCtx();
  const fn = vm.runInContext('actKindLabel', c);
  assert.equal(fn('tool_call'), '工具调用');
  assert.equal(fn('observation'), '执行结果');
  assert.equal(fn('future_kind'), 'future_kind', 'backend-added kinds must surface, not vanish');
  assert.equal(fn(''), '—');
});

test('MTX-14: filter state derives from the cache, unknown fields never leak', () => {
  const c = actCtx({ actFilter: { kind: 'plan', q: 'admin' } });
  const st = plain(vm.runInContext('activityFilterState', c)());
  assert.deepEqual(st, { kind: 'plan', q: 'admin', since: '', until: '' });
  assert.equal(vm.runInContext('activityFiltered', c)(), true);
  const c2 = actCtx({});
  assert.equal(vm.runInContext('activityFiltered', c2)(), false);
});

test('MTX-14: filter changes requery the server, never filter the loaded window', () => {
  // 生产源码硬契约: applyActivityFilter 必须走 reloadActivity(服务端重查),
  // 不得存在旧的就地 display 过滤函数。
  assert.ok(!/function filterEvents\(/.test(inlineScript), 'the in-window display filter must be gone');
  const apply = declaration('applyActivityFilter');
  assert.ok(/await reloadActivity\(\)/.test(apply), 'applying a filter must reload from the server');
  const reload = declaration('reloadActivity');
  assert.ok(/activityQuery\(activityFilterState\(\)/.test(reload), 'reload must carry the filter state to the server');
  assert.ok(!/\.style\.display=/.test(reload), 'reload must not hide rows locally');
});

test('MTX-14: live events never steal the scrollbar while the user reads history', () => {
  // SSE 追帧契约: 只有「自动滚动开 且 本来就贴近底部」才追帧;
  // 否则计入未读。关键字/时间窗筛选下新帧命中与否只有服务端知道, 一律计未读。
  assert.ok(/nearBottom/.test(inlineScript), 'bottom proximity must gate auto-scroll');
  assert.ok(/auto && nearBottom/.test(inlineScript), 'auto-scroll must require both conditions');
  assert.ok(/CUR\.cache\.actUnread=\(Number\(CUR\.cache\.actUnread\)\|\|0\)\+1/.test(inlineScript),
    'unread must accumulate instead of scrolling');
  const jump = declaration('jumpToLatest');
  assert.ok(/actUnread=0/.test(jump), 'jumping must clear the unread count');
  assert.ok(/await reloadActivity\(\)/.test(jump), 'jumping must refetch the latest window');
});

test('MTX-14: backward paging prepends without moving the viewport or shrinking matched', () => {
  const src = declaration('loadEarlierActivity');
  assert.ok(/activityQuery\(activityFilterState\(\), 500, meta\.oldest_id\)/.test(src),
    'paging must anchor on oldest_id');
  assert.ok(/older\.concat\(CUR\.cache\.tacts/.test(src), 'older events must be prepended');
  assert.ok(/prevTop\+\(box\.scrollHeight-prevH\)/.test(src), 'viewport must stay put after prepend');
  assert.ok(/has_more:page\.has_more, oldest_id:page\.oldest_id/.test(src),
    'paging must only move the window boundary, never rewrite matched/total');
  assert.ok(!/matched:/.test(src), 'matched must not be recomputed client-side');
});

test('MTX-14: the kind dropdown follows the data, not a hardcoded list', () => {
  // 选项 = 语义表 ∪ 实际数据里出现的 kind。后端新增类型自动出现, 不吞。
  const pane = declaration('paneActivity');
  assert.ok(/kinds\.add\(a\.kind\)/.test(pane), 'observed kinds must join the dropdown');
  assert.ok(!/\['plan','tool_call','observation'/.test(pane), 'the hardcoded kind list must be gone');
  // 检索输入与按钮存在
  assert.ok(/id="ev-q"/.test(pane), 'keyword input missing');
  assert.ok(/applyActivityFilter\(\)/.test(pane), 'search action missing');
});

// ---------- 15. 常驻版本标识 ----------
//
// 版本号(VERSION 文件)长期不变, 变的是 commit。用户核对「本地是不是老版本」
// 唯一可靠依据是 commit —— 它必须常驻可见(登录前也能看), 不能只藏在关于页。
test('MTX-15: build label is always visible in the sidebar, keyed by commit', () => {
  assert.ok(/id="sb-ver"/.test(html), 'a persistent version node must exist in the sidebar shell');
  assert.ok(/sv\.textContent=buildLabel\(\)/.test(inlineScript), 'boot must populate the sidebar version');
  assert.ok(/sv\.title=.*APP_BUILT/.test(inlineScript), 'hover must expose the full build timestamp');
  const bl = declaration('buildLabel');
  assert.ok(/APP_COMMIT/.test(bl), 'the label must include the commit, not just the static version');
  // 侧边栏节点在登录壳层(不在 #content 里), 登录前可见
  const shell = html.slice(0, html.indexOf('<script>'));
  assert.ok(/id="sb-ver"/.test(shell), 'version node must live in the static shell, not a rendered view');
});

// ---------- 16. 攻击链图: 数据投影, 不是想象力投影 ----------
//
// 借鉴 ARTEX exploration-graph 的机制(分层图+类型着色+点击联动), 但每条边
// 都必须来自后端真实外键。前端契约三条红线:
//   1. 布局是纯函数, 未知节点类型不吞(归最右列);
//   2. 渲染只消费后端给的边, 绝不补画; 边两端缺失时防御性跳过;
//   3. proves 边按证据角色着色, 与证据抽屉徽章语义一致(证明=红/复验=绿)。

function graphCtx() {
  const c = ctxWith({}, ['esc', 'truncate', 'num']);
  for (const n of ['SEV_COLOR', 'EVIDENCE_ROLE', 'EVIDENCE_ROLE_ORDER', 'EVIDENCE_ROLE_COLOR',
    'GRAPH_REL_LABEL', 'GRAPH_REL_COLOR', 'GRAPH_STATE_LABEL']) {
    vm.runInContext(constant(n), c);
  }
  for (const n of ['evidenceRoleLabel', 'graphStateLabel', 'graphLayout', 'graphEdgePath',
    'graphNodeColor', 'graphNodeSub', 'graphNodeTitle', 'graphNodeClick', 'renderGraphSVG', 'graphLegend']) {
    vm.runInContext(declaration(n), c);
  }
  return c;
}

const G_NODES = [
  { id: 'task:t1', type: 'task', label: 'demo task', state: 'done' },
  { id: 'intent:i1', type: 'intent', label: 'probe orders', state: 'done', round: 1 },
  { id: 'intent:i2', type: 'intent', label: 'deep chain', state: 'failed', round: 2 },
  { id: 'traffic_group:i1', type: 'traffic_group', label: 't.test', round: 1, total: 32, denied: 1 },
  { id: 'finding:f1', type: 'finding', label: 'IDOR', severity: 'high', state: 'open', verified: true },
  { id: 'traffic:901', type: 'traffic', label: 'http://t.test/api/orders/1', method: 'GET', status_code: 200, state: 'allowed' },
];
const G_EDGES = [
  { from: 'task:t1', to: 'intent:i1', rel: 'spawns' },
  { from: 'task:t1', to: 'intent:i2', rel: 'spawns' },
  { from: 'intent:i1', to: 'traffic_group:i1', rel: 'executes' },
  { from: 'intent:i1', to: 'finding:f1', rel: 'yields' },
  { from: 'finding:f1', to: 'traffic:901', rel: 'proves', role: 'proof' },
];

test('MTX-16: layout is layered by round and keeps unknown node types visible', () => {
  const c = graphCtx();
  const lay = plain(vm.runInContext('graphLayout', c)(G_NODES, G_EDGES));
  const byId = {}; lay.nodes.forEach(n => { byId[n.id] = n; });
  // 列序: task < round1 < round2 < finding < traffic
  assert.ok(byId['task:t1'].x < byId['intent:i1'].x, 'task must be leftmost');
  assert.ok(byId['intent:i1'].x < byId['intent:i2'].x, 'rounds must order left to right');
  assert.equal(byId['intent:i1'].x, byId['traffic_group:i1'].x, 'traffic group shares its intent column');
  assert.ok(byId['intent:i2'].x < byId['finding:f1'].x, 'findings right of all intents');
  assert.ok(byId['finding:f1'].x < byId['traffic:901'].x, 'evidence rightmost');
  // 未知类型不吞: 归最右列且保留全部字段
  const lay2 = plain(vm.runInContext('graphLayout', c)(
    G_NODES.concat([{ id: 'future:x', type: 'future_kind', label: 'new' }]), G_EDGES));
  const fx = lay2.nodes.find(n => n.id === 'future:x');
  assert.ok(fx, 'backend-added node types must survive layout');
  assert.ok(fx.x >= byId['traffic:901'].x, 'unknown types go to the rightmost column');
  // 空/null 安全
  assert.deepEqual(plain(vm.runInContext('graphLayout', c)(null, null).nodes), []);
  assert.equal(plain(vm.runInContext('graphLayout', c)([], [])).edges.length, 0);
});

test('MTX-16: every rendered edge comes from the payload, never invented', () => {
  const c = graphCtx();
  const lay = vm.runInContext('graphLayout', c)(G_NODES, G_EDGES);
  const svg = vm.runInContext('renderGraphSVG', c)(lay);
  const paths = (svg.match(/<path /g) || []).length;
  assert.equal(paths, G_EDGES.length, 'rendered edge count must equal payload edge count');
  // 边两端缺失 → 防御性跳过, 不画假边
  const broken = { nodes: lay.nodes, edges: G_EDGES.concat([{ from: 'finding:f1', to: 'traffic:999', rel: 'proves' }]), width: lay.width, height: lay.height };
  const svg2 = vm.runInContext('renderGraphSVG', c)(broken);
  assert.equal((svg2.match(/<path /g) || []).length, G_EDGES.length, 'an edge to a missing node must be skipped');
  // 渲染层不得自行生成边(源码契约: renderGraphSVG 只 map layout.edges)
  const src = declaration('renderGraphSVG');
  assert.ok(/layout\.edges\.map/.test(src), 'edges must come from the layout payload');
  assert.ok(!/edges\.push/.test(src), 'rendering must never append edges');
});

test('MTX-16: proves edges carry evidence-role colors consistent with the drawer', () => {
  const c = graphCtx();
  const lay = vm.runInContext('graphLayout', c)(G_NODES, [
    { from: 'finding:f1', to: 'traffic:901', rel: 'proves', role: 'proof' },
  ]);
  const svg = vm.runInContext('renderGraphSVG', c)(lay);
  assert.ok(svg.includes('var(--err)'), 'proof edge must be red, matching the proof badge');
  const lay2 = vm.runInContext('graphLayout', c)(G_NODES, [
    { from: 'finding:f1', to: 'traffic:901', rel: 'proves', role: 'verification' },
  ]);
  assert.ok(vm.runInContext('renderGraphSVG', c)(lay2).includes('var(--ok)'), 'verification edge must be green');
  // 未知角色回落通用证据色, 不崩
  const lay3 = vm.runInContext('graphLayout', c)(G_NODES, [
    { from: 'finding:f1', to: 'traffic:901', rel: 'proves', role: 'future_role' },
  ]);
  assert.ok(vm.runInContext('renderGraphSVG', c)(lay3).includes('<path'), 'unknown roles must still render');
});

test('MTX-16: node colors and subtitles are factual, severity and denial stay visible', () => {
  const c = graphCtx();
  const color = vm.runInContext('graphNodeColor', c);
  const sub = vm.runInContext('graphNodeSub', c);
  assert.equal(color({ type: 'finding', severity: 'critical' }), 'var(--crit)');
  assert.equal(color({ type: 'finding', severity: 'weird' }), 'var(--info)', 'unknown severity falls back, never crashes');
  assert.equal(color({ type: 'intent', state: 'failed' }), 'var(--err)');
  assert.equal(color({ type: 'traffic', state: 'denied' }), 'var(--err)', 'a blocked request must read as blocked');
  const tg = sub({ type: 'traffic_group', total: 32, denied: 1 });
  assert.ok(tg.includes('32') && tg.includes('1'), 'aggregate counts must be shown');
  const it = sub({ type: 'intent', round: 2, state: 'failed' });
  assert.ok(it.includes('R2') && it.includes('失败'));
  const tr = sub({ type: 'traffic', method: 'GET', status_code: 200, state: 'denied' });
  assert.ok(tr.includes('GET') && tr.includes('200') && tr.includes('拦截'));
});

test('MTX-16: node clicks route to existing drawers, never to dead ends', () => {
  const c = graphCtx();
  const click = vm.runInContext('graphNodeClick', c);
  assert.equal(click({ type: 'finding', id: 'finding:f1' }), "openFindingDrawer('f1')");
  assert.equal(click({ type: 'traffic', id: 'traffic:901' }), 'openTrafficDetail(901)');
  assert.equal(click({ type: 'intent', id: 'intent:i1' }), "switchTaskTab('intents')");
  assert.equal(click({ type: 'traffic_group', id: 'traffic_group:i1' }), "switchTaskTab('traffic')");
  assert.equal(click({ type: 'task', id: 'task:t1' }), '', 'root has no drawer; no fake action');
});

test('MTX-16: graph text sinks stay escaped', () => {
  const c = graphCtx();
  const evil = [{ id: 'finding:x', type: 'finding', label: '<img src=x onerror=alert(1)>', severity: 'high', state: 'open' }];
  const svg = vm.runInContext('renderGraphSVG', c)(vm.runInContext('graphLayout', c)(evil, []));
  assert.ok(!svg.includes('<img src=x'), 'node label must be escaped inside SVG text');
  assert.ok(svg.includes('&lt;img'), 'escaped form must be present');
});

test('MTX-16: empty graph is honest, and the pane wires loading to the server', () => {
  // 空态契约在生产源码里(paneGraph 依赖 DOM, 锁源码不锁全量渲染)
  const pane = declaration('paneGraph');
  assert.ok(/暂无攻击链/.test(pane), 'empty graph must say so');
  assert.ok(/nodes\.length<=1/.test(pane), 'a lone root node is still an empty chain');
  assert.ok(/全部来自真实数据/.test(pane), 'the legend must state the data provenance');
  const loader = declaration('loadGraphPane');
  assert.ok(/api\(`\/api\/tasks\/\$\{CUR\.taskId\}\/graph`\)/.test(loader), 'graph must load from the server endpoint');
  assert.ok(/tgraphTask===CUR\.taskId/.test(loader), 'cache must be task-scoped, never leak across tasks');
  // 标签页已注册
  assert.ok(/\{id:'graph', label:'攻击链图'/.test(inlineScript), 'graph tab must be registered');
});

// ---------- 17. 流量明细必须能看内容(P2-9) ----------
// 详情端点 /api/traffic/{id} 一直存在且返回完整 req/resp 正文, 但两处流量
// 明细表(任务详情 paneTraffic / 全局 renderTrafficRows)的行都没有点击入口 ——
// openTrafficDetail 只能从证据链和攻击链图进入, 用户在流量页永远看不到报文。
// 「能力存在但无入口」等同能力不存在。本组锁死: 每行都必须路由到真实 id 的
// 详情弹层, 且响应长度列不得缺失(后端一直返回 resp_len)。

function trafficPaneCtx(extra = []) {
  const c = ctxWith({}, ['esc', 'truncate', 'num', 'fmtTime', 'objBars', ...extra]);
  // TR_FILTER 是 IIFE 常量(从 localStorage 恢复排序), constant() 只认字面量,
  // 这里按声明边界整段提取执行 —— 夹具补依赖, 不放宽断言。
  const start = lines.findIndex(l => l.startsWith('const TR_FILTER='));
  assert.notEqual(start, -1, 'missing production constant TR_FILTER');
  const end = lines.findIndex((l, i) => i > start && /^\}\)\(\);$/.test(l));
  assert.ok(end > start, 'missing TR_FILTER IIFE end');
  vm.runInContext(lines.slice(start, end + 1).join('\n'), c);
  return c;
}

const TR_ROWS = [
  { id: 901, task_id: 't1', host: 'a.test', method: 'GET', url: 'http://a.test/api/orders/2', status_code: 200, denied: false, duration_ms: 12, created_at: 1764200000000, resp_len: 451 },
  { id: 902, task_id: 't1', host: 'evil.test', method: 'POST', url: 'http://evil.test/x', status_code: 0, denied: true, deny_reason: 'egress ACL: host not in scope', duration_ms: 0, created_at: 1764200001000, resp_len: 0 },
  { id: 903, task_id: 't2', host: 'b.test', method: 'GET', url: 'http://b.test/', status_code: 404, denied: false, duration_ms: 3, created_at: 1764200002000 },
];

test('MTX-17: task traffic rows route every record to its own detail drawer', () => {
  const c = trafficPaneCtx(['paneTraffic']);
  c.CUR.cache.tt = TR_ROWS; c.CUR.cache.tmeta = { total: 3, denied: 1 };
  const out = vm.runInContext('paneTraffic', c)();
  for (const r of TR_ROWS) {
    assert.ok(out.includes(`openTrafficDetail(${r.id})`), `row ${r.id} must open its own detail`);
  }
  assert.equal((out.match(/openTrafficDetail\(/g) || []).length, TR_ROWS.length, 'exactly one entry per row, no dead or duplicated handlers');
  assert.ok(out.includes('rowlink'), 'rows must be visibly clickable');
});

test('MTX-17: task traffic table keeps resp_len visible (backend always returns it)', () => {
  const c = trafficPaneCtx(['paneTraffic']);
  c.CUR.cache.tt = TR_ROWS; c.CUR.cache.tmeta = { total: 3, denied: 1 };
  const out = vm.runInContext('paneTraffic', c)();
  assert.ok(out.includes('响应长度'), 'resp_len column header missing in task traffic table');
  assert.ok(out.includes('451'), 'actual resp_len value must be rendered');
});

test('MTX-17: global traffic rows route every record; task link must not hijack the row', () => {
  const c = trafficPaneCtx(['renderTrafficRows', 'trafficCountLabel', 'trafficFilterActive', 'trafficSearchError']);
  c.CUR.cache.allTraffic = TR_ROWS;
  c.CUR.cache.allTrafficMeta = { total: 3, window: 3 };
  c.CUR.cache.tasks = [{ id: 't1', title: 'Task One' }];
  let captured = '';
  c.$ = (sel) => (sel === '#tr-rows' ? { set innerHTML(v) { captured = v; }, get innerHTML() { return captured; } } : null);
  vm.runInContext('renderTrafficRows', c)();
  for (const r of TR_ROWS) {
    assert.ok(captured.includes(`openTrafficDetail(${r.id})`), `row ${r.id} must open its own detail`);
  }
  assert.equal((captured.match(/openTrafficDetail\(/g) || []).length, TR_ROWS.length);
  assert.ok(captured.includes('rowlink'), 'rows must be visibly clickable');
  // 任务列的跳转链接不得冒泡触发整行的报文弹层
  assert.ok(/openTask\('[^']*'\)[^>]*stopPropagation|stopPropagation[^>]*openTask\(/.test(captured) ||
    /onclick="event\.stopPropagation\(\);openTask\(/.test(captured),
    'task link must stopPropagation so it does not also open the traffic drawer');
});

test('MTX-17: detail entries carry real numeric ids and hostile text stays escaped', () => {
  const c = trafficPaneCtx(['paneTraffic']);
  c.CUR.cache.tt = [{ id: 7, task_id: 't1', host: '<img src=x onerror=alert(1)>', method: 'GET', url: 'http://h.test/"><script>alert(2)</script>', status_code: 200, denied: false, duration_ms: 1, created_at: 1764200000000, resp_len: 9 }];
  c.CUR.cache.tmeta = { total: 1 };
  const out = vm.runInContext('paneTraffic', c)();
  assert.ok(out.includes('openTrafficDetail(7)'), 'entry must use the real traffic id');
  assert.ok(!out.includes('<img src=x'), 'host payload must stay escaped');
  assert.ok(!out.includes('<script>alert(2)'), 'url payload must stay escaped');
});

// ---------- 18. 全应用可用性走查(P2-10) ----------
// 三条契约:
//  a) 任务切换不得泄漏上一个任务的缓存面板(流量/发现/活动/图闪现旧数据);
//  b) 列表窗口(LIMIT)不得冒充全量 —— findings/tasks/approvals 的 KPI 与
//     计数必须用服务端 total, 截断时显式告知;
//  c) 流量「加载更早」必须接服务端游标(has_more/oldest_id), 不得只做样子。

test('MTX-18: switching tasks clears task-scoped caches before rendering', () => {
  const src = declaration('viewTaskDetail');
  // 切换任务时必须先清任务级缓存, 再渲染 —— 否则 pane 先画旧任务数据
  assert.ok(/CUR\.taskId!==tid/.test(src) || /tid!==CUR\.taskId/.test(src),
    'must detect task switch');
  assert.ok(/clearTaskCache|CUR\.cache\.tt=\[\]|delete CUR\.cache\.tt/.test(src),
    'task-scoped caches must be cleared on switch');
  // 清缓存必须发生在 CUR.taskId 赋值之后、renderTaskPane 之前
  const clearAt = src.search(/clearTaskCache\(/);
  const renderAt = src.search(/renderTaskPane\(\)/);
  assert.ok(clearAt !== -1 && renderAt !== -1 && clearAt < renderAt,
    'cache clear must precede first pane render');
});

test('MTX-18: clearTaskCache wipes every task-scoped key, keeps global lists', () => {
  const c = ctxWith({});
  vm.runInContext(declaration('clearTaskCache'), c);
  c.CUR.cache = {
    task: { id: 'old' }, tf: [1], ta: [1], tt: [1], tmeta: { total: 9 },
    tacts: [1], tactMeta: { total: 9 }, tmodel: { has_model: true }, tplan: {},
    tappr: [1], intents: [1], tgraph: { nodes: [] }, tgraphTask: 'old',
    actUnread: 5, actFilter: { kind: 'x' }, evDetailResp: 'old-body',
    tasks: [{ id: 'g' }], allFindings: [1], allTraffic: [1], approvals: [1],
  };
  vm.runInContext('clearTaskCache', c)();
  const gone = ['task', 'tf', 'ta', 'tt', 'tmeta', 'tacts', 'tactMeta', 'tmodel',
    'tplan', 'tappr', 'intents', 'tgraph', 'tgraphTask', 'actUnread', 'actFilter', 'evDetailResp'];
  for (const k of gone) {
    assert.ok(!(k in c.CUR.cache), `task-scoped key ${k} must be cleared`);
  }
  for (const k of ['tasks', 'allFindings', 'allTraffic', 'approvals']) {
    assert.ok(k in c.CUR.cache, `global key ${k} must survive`);
  }
});

test('MTX-18: findings KPI uses server total, window truncation is disclosed', () => {
  const src = declaration('viewFindings');
  // 断言落在真实取值表达式上: fmeta.total 必须读服务端 fs.total,
  // fmeta.severity 必须读 fs.severity —— 注释里出现这些词不算数。
  assert.ok(/total:Number\(fs&&fs\.total\)/.test(src),
    'KPI total must read the server full-table count');
  assert.ok(/severity:\(fs&&fs\.severity\)/.test(src),
    'severity breakdown must read the server full-table aggregate');
  const rows = declaration('renderFindingRows');
  assert.ok(/truncat|窗口|仅显示|最近/.test(rows) || /truncat|窗口|仅显示|最近/.test(src),
    'window truncation must be disclosed to the user');
});

test('MTX-18: approvals badge and KPI use server pending count, not window rows', () => {
  const rc = declaration('refreshCounts');
  // 断言必须落在真实 api 调用上, 注释里出现 status=pending 不算数
  assert.ok(/api\('\/api\/approvals\?status=pending/.test(rc),
    'badge must query pending server-side, never count a truncated window');
  assert.ok(/\.matched/.test(rc), 'badge must use the filtered matched count');
  const va = declaration('viewApprovals');
  assert.ok(/\.pending/.test(va) && /meta|resp|apprMeta/.test(va),
    'approvals view must surface the full pending count from the response');
});

test('MTX-18: traffic load-earlier wires the server cursor and keeps viewport', () => {
  const rows = declaration('renderTrafficRows');
  assert.ok(/has_more/.test(rows) && /loadEarlierTraffic\(\)/.test(rows),
    'load-earlier button must be driven by server has_more');
  const fn = declaration('loadEarlierTraffic');
  assert.ok(/before_id|oldest_id/.test(fn), 'must page with the server cursor');
  assert.ok(/trafficQuery\(/.test(fn), 'must reuse the same filter when paging');
  assert.ok(/scrollTop/.test(fn), 'prepending older rows must preserve the viewport');
  // 翻页只移动窗口边界, matched/total 口径不变
  assert.ok(/has_more:.*oldest_id:|oldest_id:.*has_more:/.test(fn),
    'paging must only update cursor fields, not matched/total');
});

// ---------- 19. 列表解包契约(P2-11) ----------
// api() 把 {items,total,...} 解包成「带属性的数组」后, 消费方再读 r.items
// 恒为 undefined —— 线上事故: 搜 admin 命中 38088, 计数正确但表格永远空。
// 契约: 解包数组必须自带 .items 自引用(两种消费形状都成立), 且全部
// 列表消费点走 listItems() 统一入口, 不允许再裸读 .items。

test('MTX-19: listItems accepts both raw objects and unwrapped arrays', () => {
  const c = ctxWith({});
  vm.runInContext(declaration('listItems'), c);
  const fn = vm.runInContext('listItems', c);
  const raw = { items: [{ id: 1 }, { id: 2 }], total: 9 };
  assert.equal(fn(raw).length, 2, 'raw object shape must work');
  const arr = [{ id: 1 }]; arr.items = arr; arr.total = 9;
  assert.equal(fn(arr).length, 1, 'unwrapped array shape must work');
  assert.deepEqual(plain(fn(null)), [], 'null must yield empty array');
  assert.deepEqual(plain(fn({})), [], 'object without items must yield empty array');
  assert.deepEqual(plain(fn([])), [], 'plain array must yield itself');
});

test('MTX-19: api() unwrap keeps .items self-reference on the array', () => {
  const src = declaration('api');
  // 两处解包(traffic 与 tasks/findings/approvals)都必须补自引用
  const selfRefs = (src.match(/arr\.items\s*=\s*arr/g) || []).length;
  assert.ok(selfRefs >= 2, `both unwrap branches must set arr.items=arr, found ${selfRefs}`);
});

test('MTX-19: every list consumer goes through listItems, never raw .items', () => {
  // 消费点契约: 生产源码里不得再出现 (x&&x.items)||[] 这类裸解包 ——
  // api() 返回形状(对象/数组)只允许 listItems 一个地方知道。
  const offenders = [];
  const re = /\((\w+)&&\1\.items\)\|\|\[\]/g;
  let m;
  while ((m = re.exec(inlineScript)) !== null) offenders.push(m[0]);
  assert.deepEqual(offenders, [], `raw .items consumers must use listItems(): ${offenders.join(', ')}`);
});

test('MTX-19: admin-style search renders rows when matched > window', () => {
  // 端到端回归: api 解包后的数组喂给 reloadTraffic 消费路径, 行必须出来。
  const c = trafficPaneCtx(['renderTrafficRows', 'trafficCountLabel', 'trafficFilterActive', 'trafficSearchError', 'listItems', 'trafficQuery', 'loadTraffic', 'reloadTraffic']);
  const rows300 = Array.from({ length: 300 }, (_, i) => ({
    id: 243197 - i, task_id: 't1', host: 'a.test', method: 'POST',
    url: 'http://a.test/api/admin/withdrawals', status_code: 200, denied: false,
    duration_ms: 5, created_at: 1764200000000, resp_len: 100,
  }));
  // 模拟 api() 解包产物: 数组 + 属性(含 items 自引用)
  const unwrapped = rows300; unwrapped.items = rows300;
  unwrapped.total = 243569; unwrapped.matched = 38088; unwrapped.window = 300; unwrapped.has_more = true;
  c.api = async () => unwrapped;
  c.CUR.cache.trafficTask = '';
  let captured = '';
  c.$ = (sel) => (sel === '#tr-rows' ? { set innerHTML(v) { captured = v; }, get innerHTML() { return captured; } } : null);
  return vm.runInContext('reloadTraffic', c)().then(() => {
    assert.ok(captured.includes('openTrafficDetail(243197)'), 'rows must render from the unwrapped array');
    assert.equal((captured.match(/openTrafficDetail\(/g) || []).length, 300, 'all 300 window rows must render');
    assert.ok(!captured.includes('没有匹配'), 'must not fall into the empty state');
  });
});

// ============================================================
// MTX-20: 推理档位(reasoning_effort)配置面契约
// 长思考模型默认档会把输出额度吃空(2026-11-30 v4-pro 实测)。后端加了
// 每 profile 档位 + 单模型回落档位, 前端若没有入口/不回传, 能力等于没做。
// ============================================================

test('MTX-20: profile modal exposes effort select and echoes the stored value', () => {
  const c = ctxWith({ llmProfiles: { items: [{ id: 'p1', name: 'pro', base_url: 'http://a/v1', model: 'deepseek-v4-pro', priority: 10, enabled: true, reasoning_effort: 'low' }] } },
    ['openProfileModal']);
  let modalBody = '';
  c.openModal = (o) => { modalBody = o.body; };
  vm.runInContext('openProfileModal', c)('p1');
  assert.ok(modalBody.includes('id="pf-effort"'), 'effort select must exist in the profile modal');
  assert.ok(/value="low"[^>]*selected/.test(modalBody), 'stored effort=low must be selected');
  assert.ok(modalBody.includes('推理档位'), 'effort field must be labelled');
  // 新建(无 id)默认选「默认」档, 不得预选 low 替用户做决定。
  let createBody = '';
  c.openModal = (o) => { createBody = o.body; };
  vm.runInContext('openProfileModal', c)('');
  assert.ok(/value=""[^>]*selected/.test(createBody), 'new profile must default to the provider-default level');
});

test('MTX-20: saveProfile sends reasoning_effort to the API', () => {
  const c = ctxWith({}, ['saveProfile']);
  const fields = { '#pf-name': 'pro', '#pf-url': 'http://a/v1', '#pf-model': 'deepseek-v4-pro', '#pf-key': '', '#pf-prio': '10', '#pf-enabled': '1', '#pf-effort': 'low' };
  c.$ = (sel) => (sel in fields ? { value: fields[sel] } : null);
  let sent = null;
  c.api = async (path, opts) => { sent = { path, body: JSON.parse(opts.body) }; return { ok: true }; };
  c.closeModal = () => {}; c.toast = () => {}; c.hydrateIcons = () => {};
  c.CUR.cache.llmProfiles = { items: [], health: [] };
  return vm.runInContext('saveProfile', c)('p1').then(() => {
    assert.ok(sent && sent.path.includes('/api/llm/profiles/p1'), 'must PATCH the profile');
    assert.equal(sent.body.reasoning_effort, 'low', 'effort must be sent, otherwise the select is decoration');
  });
});

test('MTX-20: single-model settings expose effort and saveLLM persists it via settings channel', () => {
  // 设置页源码契约: s-effort 选择器存在, saveLLM 把档位走 /api/settings 白名单通道。
  assert.ok(/id="s-effort"/.test(inlineScript), 'single-model effort select must exist in settings view');
  const save = declaration('saveLLM');
  assert.ok(/llm\.reasoning_effort/.test(save), 'saveLLM must persist the effort setting');
  assert.ok(/api\('\/api\/settings'/.test(save), 'effort must go through the settings whitelist channel');
  assert.ok(/#s-effort/.test(save), 'saveLLM must read the effort select');
});

// ============================================================
// MTX-21: 新建任务默认预算按 pro 校准 (5/2/14)
// 后端 createTask 缺省已对齐 5/2/14; 前端表单默认与 submitTask 的
// `||fallback` 兜底若还是旧值, 空输入/异常输入会把预算悄悄降回 3/2/8。
// ============================================================

test('MTX-21: new-task modal budget defaults match pro calibration', () => {
  const c = ctxWith({}, ['openNewTaskModal']);
  c.PRESET_SCOPES = [];
  let body = '';
  c.openModal = (o) => { body = o.body; };
  vm.runInContext('openNewTaskModal', c)();
  assert.ok(/id="nt-rounds"[^>]*value="5"/.test(body), 'rounds default must be 5');
  assert.ok(/id="nt-workers"[^>]*value="2"/.test(body), 'workers default must be 2');
  assert.ok(/id="nt-turns"[^>]*value="14"/.test(body), 'turns default must be 14');
});

test('MTX-21: submitTask fallback budget matches the modal defaults', () => {
  const src = declaration('submitTask');
  assert.ok(/#nt-rounds'\)\.value\|\|5\b/.test(src), 'rounds fallback must be 5, not the old 3-era value');
  assert.ok(/#nt-workers'\)\.value\|\|2\b/.test(src), 'workers fallback must be 2');
  assert.ok(/#nt-turns'\)\.value\|\|14\b/.test(src), 'turns fallback must be 14');
});

// ============================================================
// MTX-22: 意图润色 (scope polish) 前端契约
// 用户一句话意图 → POST /api/tasks/polish → 规范化草案回填表单。
// 锁死: 入口存在、请求形状、回填只改建议字段、授权开关绝不代答、
// 降级(polished=false)诚实提示而不是静默吞掉。
// ============================================================

test('MTX-22: new-task modal exposes the intent input and polish action', () => {
  const c = ctxWith({}, ['openNewTaskModal']);
  c.PRESET_SCOPES = [];
  let body = '';
  c.openModal = (o) => { body = o.body; };
  vm.runInContext('openNewTaskModal', c)();
  assert.ok(/id="nt-intent"/.test(body), 'intent textarea must exist in the new-task modal');
  assert.ok(/polishIntent\(\)/.test(body), 'polish button must call polishIntent()');
});

test('MTX-22: polishIntent posts intent + scope hint and backfills only suggestion fields', () => {
  const c = ctxWith({}, ['polishIntent']);
  const fields = {
    '#nt-intent': { value: '深度 web 渗透测试，灰盒，重点业务安全' },
    '#nt-scope': { value: 'mr-range' },
    '#nt-title': { value: '' },
    '#nt-goal': { value: '' },
    '#nt-rounds': { value: '5' },
    '#nt-workers': { value: '2' },
    '#nt-turns': { value: '14' },
    '#nt-extend': { value: '2' },
    '#nt-ack': { checked: false },
    '#nt-preauth': { checked: false },
    '#nt-authz-note': { value: 'AUTH-001' },
  };
  c.$ = (sel) => (sel in fields ? fields[sel] : null);
  let sent = null;
  c.api = async (path, opts) => {
    sent = { path, body: JSON.parse(opts.body) };
    return { polished: true, draft: {
      title: '深度灰盒业务安全验证', goal: '规范化目标', scope: ['mr-range'],
      budget: { max_rounds: 8, workers: 3, max_turns: 20, extend_rounds: 4 },
      dropped: [], notes: 'n' } };
  };
  c.toast = () => {}; c.fieldErr = () => {}; c.refreshAuthGate = () => {};
  c.hydrateIcons = () => {}; c.ic = () => ''; c.t = (s) => s;
  return vm.runInContext('polishIntent', c)().then(() => {
    assert.ok(sent && sent.path === '/api/tasks/polish', 'must POST /api/tasks/polish');
    assert.equal(sent.body.intent, '深度 web 渗透测试，灰盒，重点业务安全', 'intent must be sent verbatim');
    assert.deepEqual(sent.body.scope_hint, ['mr-range'], 'current scope must be sent as hint');
    assert.equal(fields['#nt-title'].value, '深度灰盒业务安全验证', 'title must be backfilled');
    assert.equal(fields['#nt-goal'].value, '规范化目标', 'goal must be backfilled');
    assert.equal(fields['#nt-rounds'].value, '8', 'budget suggestion must be backfilled');
    assert.equal(fields['#nt-workers'].value, '3', 'workers suggestion must be backfilled');
    assert.equal(fields['#nt-turns'].value, '20', 'turns suggestion must be backfilled');
    assert.equal(fields['#nt-extend'].value, '4', 'extend suggestion must be backfilled');
    // 授权是人的显式决定: 润色绝不代答, 已有授权备注不得被抹掉。
    assert.equal(fields['#nt-ack'].checked, false, 'polish must never tick the authorization acknowledgement');
    assert.equal(fields['#nt-preauth'].checked, false, 'polish must never enable preauth writes');
    assert.equal(fields['#nt-authz-note'].value, 'AUTH-001', 'existing authorization note must survive');
  });
});

test('MTX-22: polishIntent surfaces honest degradation instead of silent no-op', () => {
  const c = ctxWith({}, ['polishIntent']);
  const fields = {
    '#nt-intent': { value: '深度渗透' },
    '#nt-scope': { value: 'mr-range' },
    '#nt-title': { value: 'keep' }, '#nt-goal': { value: 'keep' },
    '#nt-rounds': { value: '5' }, '#nt-workers': { value: '2' },
    '#nt-turns': { value: '14' }, '#nt-extend': { value: '2' },
  };
  c.$ = (sel) => (sel in fields ? fields[sel] : null);
  c.api = async () => ({ polished: false, reason: 'LLM not configured', draft: { title: '', goal: '深度渗透', scope: ['mr-range'], budget: { max_rounds: 5, workers: 2, max_turns: 14, extend_rounds: 2 }, dropped: [] } });
  const toasts = [];
  c.toast = (msg, type) => { toasts.push({ msg, type }); };
  c.fieldErr = () => {}; c.refreshAuthGate = () => {}; c.hydrateIcons = () => {}; c.ic = () => ''; c.t = (s) => s;
  return vm.runInContext('polishIntent', c)().then(() => {
    assert.ok(toasts.some(x => x.type === 'warn' || x.type === 'err'), 'degradation must be visibly reported');
    assert.equal(fields['#nt-title'].value, 'keep', 'degraded polish must not overwrite user fields with empty text');
  });
});

test('MTX-22: polishIntent requires a non-empty intent before calling the API', () => {
  const c = ctxWith({}, ['polishIntent']);
  const fields = { '#nt-intent': { value: '   ' }, '#nt-scope': { value: 'mr-range' } };
  c.$ = (sel) => (sel in fields ? fields[sel] : null);
  let called = false;
  c.api = async () => { called = true; return {}; };
  const errs = [];
  c.fieldErr = (id, msg) => { errs.push({ id, msg }); };
  c.toast = () => {}; c.hydrateIcons = () => {}; c.ic = () => ''; c.t = (s) => s;
  return vm.runInContext('polishIntent', c)().then(() => {
    assert.equal(called, false, 'blank intent must not burn an LLM call');
    assert.ok(errs.some(e => e.id === 'nt-intent'), 'blank intent must show a field error');
  });
});

// ============================================================
// MTX-23: Skeptic 对照验证前端契约
// 后端三关裁决(verified_tp/verified_fp/needs_human/oscillating)必须在 UI
// 上可区分、可解释; Skeptic 徽章不得冒充人工裁决; 无证据时入口诚实禁用。
// ============================================================

test('MTX-23: trustBadge renders skeptic verdicts as distinct, explained badges', () => {
  const c = ctxWith({}, ['trustBadge']);
  const render = (f) => vm.runInContext('trustBadge', c)(f);
  const tp = render({ skeptic_verdict: 'verified_tp' });
  assert.ok(/对照验证通过/.test(tp), 'verified_tp must read as control-verified');
  const fp = render({ skeptic_verdict: 'verified_fp' });
  assert.ok(/对照验证未通过/.test(fp), 'verified_fp must be visibly distinct from tp');
  assert.notEqual(tp, fp, 'tp and fp must not render identically');
  const nh = render({ skeptic_verdict: 'needs_human' });
  assert.ok(/需人工/.test(nh), 'needs_human must say a human is required, not "safe"');
  const osc = render({ skeptic_verdict: 'oscillating' });
  assert.ok(/反复/.test(osc), 'oscillating must read as flip-flopping, never auto-resolved');
  // 无 skeptic 结果时不得伪造徽章(旧行为保持)。
  const none = render({ corroborated: true });
  assert.ok(!/对照验证/.test(none), 'no skeptic run must not invent a skeptic badge');
});

test('MTX-23: finding drawer exposes skeptic action gated on bound evidence', () => {
  const c = evCtx(['renderFindingDrawer', 'skepticNotice', 'trustBadge', 'cvssMeta', 'cvssBand']);
  c.fmtFull = () => '2026-01-01';
  c.CUR.view = 'task_detail';
  let html = '';
  c.$ = () => ({ set innerHTML(v) { html = v; }, get innerHTML() { return html; } });
  c.document = { body: { style: {} } };
  const withEv = { id: 'f1', task_id: 't1', title: 'x', severity: 'high', status: 'open', evidence: 'e', evidence_bindings: [{ traffic_id: 1, role: 'proof' }] };
  vm.runInContext('renderFindingDrawer', c)(withEv, null);
  assert.ok(/openSkepticModal\('f1'\)/.test(html), 'skeptic button must open the skeptic flow with the finding id');
  assert.ok(/skepticNotice/.test(declaration('renderFindingDrawer')), 'skeptic entry must carry the adjudication-boundary notice');
  html = '';
  const noEv = { id: 'f2', task_id: 't1', title: 'y', severity: 'low', status: 'open', evidence: '', evidence_bindings: [] };
  vm.runInContext('renderFindingDrawer', c)(noEv, null);
  assert.ok(/disabled/.test(html), 'without bound evidence the skeptic entry must be honestly disabled');
});

test('MTX-23: runSkeptic posts to the skeptic endpoint and refreshes the drawer', () => {
  const c = ctxWith({}, ['runSkeptic']);
  let sent = null;
  c.api = async (path, opts) => { sent = { path, method: opts && opts.method }; return { verdict: 'verified_tp', reason: 'r' }; };
  let refreshed = null;
  c.refreshFindingDrawer = async (fid) => { refreshed = fid; };
  const toasts = [];
  c.toast = (msg, type) => { toasts.push({ msg, type }); };
  c.t = (s, vars) => (vars ? s.replace(/\{(\w+)\}/g, (_, k) => vars[k]) : s);
  c.ic = () => '';
  return vm.runInContext('runSkeptic', c)('f9').then(() => {
    assert.ok(sent && sent.path === '/api/findings/f9/skeptic' && sent.method === 'POST', 'must POST the skeptic endpoint');
    assert.equal(refreshed, 'f9', 'drawer must refresh to show the persisted verdict');
    assert.ok(toasts.length > 0, 'verdict must be surfaced to the user');
  });
});

test('MTX-23: skepticNotice states the adjudication boundary (machine verdict, human decision)', () => {
  const src = declaration('skepticNotice');
  assert.ok(/人工/.test(src), 'notice must say the final adjudication stays human');
  assert.ok(/重放|对照/.test(src), 'notice must explain what skeptic actually does');
});

// ============================================================
// MTX-24: 时间差 oracle 入口 + 审计账本核验 UI 契约
// 时间盲注类漏洞的裁决必须走 time_based 参数(不是标记匹配);
// 无正常延迟参照时后端降级 needs_human, UI 必须把前置条件写明白。
// 审计链核验结果必须可见且失败态不冒充完整。
// ============================================================

test('MTX-24: skeptic entry opens a modal offering signal and time-based modes', () => {
  const c = evCtx(['renderFindingDrawer', 'skepticNotice', 'trustBadge', 'openSkepticModal', 'cvssMeta', 'cvssBand']);
  c.fmtFull = () => '2026-01-01';
  c.CUR.view = 'task_detail';
  let html = '';
  c.$ = () => ({ set innerHTML(v) { html = v; }, get innerHTML() { return html; } });
  c.document = { body: { style: {} } };
  const f = { id: 'f1', task_id: 't1', title: 'x', severity: 'high', status: 'open', evidence: 'e', evidence_bindings: [{ traffic_id: 1, role: 'proof' }] };
  vm.runInContext('renderFindingDrawer', c)(f, null);
  assert.ok(/openSkepticModal\('f1'\)/.test(html), 'skeptic button must open the mode-selection modal');
  let modal = null;
  c.openModal = (m) => { modal = m; };
  c.skepticNotice = () => 'notice';
  vm.runInContext('openSkepticModal', c)('f1');
  assert.ok(modal && /sk-mode/.test(modal.body), 'modal must expose a mode selector');
  assert.ok(/time/.test(modal.body), 'modal must offer the time-based mode');
  assert.ok(/sk-delay/.test(modal.body) && /sk-tol/.test(modal.body), 'time mode needs expected-delay and tolerance inputs');
  assert.ok(/基线|参照/.test(modal.body), 'modal must state the normal-latency reference precondition (baseline binding)');
  assert.ok(/submitSkeptic\('f1'\)/.test(modal.footer), 'footer must submit with the finding id');
});

test('MTX-24: submitSkeptic sends time_based params only in time mode', () => {
  const c = ctxWith({}, ['submitSkeptic', 'runSkeptic']);
  let sent = null;
  c.api = async (path, opts) => { sent = { path, body: JSON.parse(opts.body) }; return { verdict: 'verified_tp' }; };
  c.closeModal = () => {};
  c.refreshFindingDrawer = async () => {};
  c.toast = () => {};
  const fields = (mode, delay, tol) => (sel) => {
    if (sel === '#sk-mode') return { value: mode };
    if (sel === '#sk-delay') return { value: delay };
    if (sel === '#sk-tol') return { value: tol };
    return null;
  };
  c.$ = fields('signal', '5000', '300');
  return vm.runInContext('submitSkeptic', c)('f7').then(() => {
    assert.ok(sent && sent.path === '/api/findings/f7/skeptic', 'must POST the skeptic endpoint');
    assert.ok(!sent.body.time_based, 'signal mode must not enable the time oracle');
    c.$ = fields('time', '5000', '300');
    return vm.runInContext('submitSkeptic', c)('f7');
  }).then(() => {
    assert.equal(sent.body.time_based, true, 'time mode must set time_based');
    assert.equal(sent.body.delay_ms, 5000, 'expected delay must be sent in ms');
    assert.equal(sent.body.tolerance_ms, 300, 'tolerance must be sent in ms');
  });
});

test('MTX-24: runSkeptic accepts an explicit payload for the time oracle', () => {
  const c = ctxWith({}, ['runSkeptic']);
  let sent = null;
  c.api = async (path, opts) => { sent = JSON.parse(opts.body); return { verdict: 'needs_human' }; };
  c.refreshFindingDrawer = async () => {};
  c.toast = () => {};
  return vm.runInContext('runSkeptic', c)('f9', { time_based: true, delay_ms: 4000, tolerance_ms: 200 }).then(() => {
    assert.equal(sent.time_based, true);
    assert.equal(sent.delay_ms, 4000);
    assert.equal(sent.tolerance_ms, 200);
  });
});

test('MTX-24: audit ledger card distinguishes intact, broken and unreachable states', () => {
  const c = ctxWith({}, ['auditLedgerCard']);
  const ok = vm.runInContext('auditLedgerCard', c)({ ok: true, length: 12, tip_hash: 'ab'.repeat(32) }, null);
  assert.ok(/核验通过|完整/.test(ok), 'intact chain must read as verified');
  assert.ok(/12/.test(ok), 'chain length must be visible');
  const broken = vm.runInContext('auditLedgerCard', c)({ ok: false, broken_at: 2, reason: 'chain hash/link mismatch' }, null);
  assert.ok(/篡改|断链|不一致|失败/.test(broken), 'broken chain must be visibly alarming, never rendered as intact');
  assert.ok(/2/.test(broken), 'break location must be surfaced');
  assert.notEqual(ok, broken, 'intact and broken must not render identically');
  const unreach = vm.runInContext('auditLedgerCard', c)(null, 'timeout');
  assert.ok(/无法|失败|不可用/.test(unreach), 'unreachable verify API must not fake an intact chain');
});

test('MTX-24: verifyAuditLedger calls the verify endpoint and refreshes the card', () => {
  const c = ctxWith({}, ['verifyAuditLedger', 'auditLedgerCard']);
  let called = null;
  c.api = async (path) => { called = path; return { ok: true, length: 3, tip_hash: 'cd'.repeat(32) }; };
  let rendered = null;
  c.$ = (sel) => (sel === '#audit-card' ? { set innerHTML(v) { rendered = v; } } : null);
  c.toast = () => {};
  return vm.runInContext('verifyAuditLedger', c)().then(() => {
    assert.equal(called, '/api/audit/verify', 'must call the audit verify endpoint');
    assert.ok(rendered && /3/.test(rendered), 'card must refresh with the verify result');
  });
});

// ---------- 25. not-applicable 语义(凭证据关闭, 与 deferred/norole 互不覆盖) ----------

const NOT_APPLICABLE = 'not-applicable: route family absent: all probes returned 404 with empty body';

test('MTX-25: cellKind recognizes not-applicable as its own state, never as generic gap', () => {
  const c = ctxWith({});
  const kind = vm.runInContext('cellKind', c);
  assert.equal(kind(cell('invoices', 'authz', 'gap', NOT_APPLICABLE)), 'notapplicable');
  // 前缀语义互不覆盖: 三类 reason 各自归类
  assert.equal(kind(cell('orders', 'file', 'gap', DEFERRED)), 'deferred');
  assert.equal(kind(cell('admin', 'authz', 'gap', NO_ROLE)), 'norole');
  // tested 证据优先于任何标注(后端同语义)
  assert.equal(kind(cell('invoices', 'authz', 'tested', NOT_APPLICABLE)), 'tested');
});

test('MTX-25: progress denominator excludes not-applicable cells alongside credential gaps', () => {
  const cells = [
    cell('orders', 'authz', 'tested'),
    cell('orders', 'tamper', 'pending'),
    cell('admin', 'authz', 'gap', NO_ROLE),
    cell('invoices', 'authz', 'gap', NOT_APPLICABLE),
    cell('invoices', 'tamper', 'gap', NOT_APPLICABLE),
  ];
  const c = ctxWith(plan(cells));
  const summary = vm.runInContext('matrixSummary', c)(cells);
  assert.equal(summary.total, 5);
  assert.equal(summary.notapplicable, 2);
  assert.equal(summary.norole, 1);
  // 可测面 = 总数 - 无凭据 - 不适用; 否则纯静态站进度永远到不了头
  assert.equal(summary.testable, 2);
  assert.equal(summary.byDim.authz.notapplicable, 1);
});

test('MTX-25: not-applicable renders distinct badge, evidence reason and filter chip', () => {
  const cells = [
    cell('orders', 'authz', 'tested'),
    cell('invoices', 'authz', 'gap', NOT_APPLICABLE),
    cell('admin', 'authz', 'gap', NO_ROLE),
  ];
  const c = ctxWith(plan(cells));
  const out = vm.runInContext('paneModel', c)({});
  assert.ok(out.includes('不适用'), 'not-applicable badge missing');
  assert.ok(out.includes('notapplicable'), 'not-applicable filter chip missing');
  const rows = vm.runInContext('renderMatrixRows', c)(cells);
  // 证据原因必须可见(可审计), 不能被通用 hint 吞掉
  assert.ok(rows.includes('route family absent'), 'evidence reason must stay visible');
  assert.ok(!rows.includes('not-applicable:'), 'raw prefix must be stripped for readability');
});

test('MTX-25: sysMsg translates fact-chain and disposition lifecycle messages', () => {
  const c = ctxWith({});
  const sysMsg = vm.runInContext('sysMsg', c);
  const pairs = [
    ['intent waiting on facts', '意图挂起等待前置事实'],
    ['intent dispatched (precondition facts established)', '前置事实就绪，意图已放行'],
    ['fact established', '事实已确立'],
    ['fact invalidated', '事实已推翻'],
    ['not-applicable disposition reopened by contradicting traffic', '不适用声明被矛盾流量重开'],
    ['inherited global asset knowledge from earlier tasks (same authorized scope)', '已继承同授权范围的跨任务资产知识'],
    ['peer trace search', '检索同伴 worker 过程观察'],
  ];
  for (const [en, zh] of pairs) assert.equal(sysMsg(en), zh, `untranslated: ${en}`);
  // 开放尾巴: 前缀翻译 + 诊断信息保留
  assert.equal(sysMsg('fact rejected: evidence required'), '事实写回被拒：evidence required');
  // 未知消息仍原样保留
  assert.equal(sysMsg('brand new backend message'), 'brand new backend message');
});
