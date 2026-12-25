package server

// appmodel.go —— ADR-016 应用模型驱动规划(两阶段范式)。
//
// 范式: 抽象维度驱动 → 应用模型驱动。
//   Phase A(建模): 以测试工程师视角只读探查目标, 产出结构化应用模型
//     (业务实体/角色/流程状态机/模块入口/权限门), 落库 app_models。
//   Phase B(编译): 从模型编译测试矩阵(模块×维度), 派生轮数预算(Step 2)。
//   Phase C(执行): 按矩阵派单渗透; 发现新面回写模型增量重规划(Step 3)。
//
// 设计原则:
//   - 建模闸门是质量闸而非工作量闸: 小目标模型天然小, 1-2 轮过闸零额外开销;
//     大目标(多模块/多角色)才需要多轮建模。开销随目标复杂度自适应。
//   - 模型是权威事实: 覆盖度对模型计算(Step 2), 不再用抽象关键词自欺。
//   - 授权边界不可扩: 模型与编译产物永远 ⊆ 用户 scope; 建模目标经
//     targetInScope 硬校验, 与渗透意图同一套 core/scope 语义。
//   - 可复用: 模型按任务落库, resume 不重建; 显式 budget.modeling=off 回退
//     旧范式(滚动升级/回归对照用)。

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/charliezhang0216/mr.right/core/llm"
)

// ---------- 模型 schema ----------

type appModel struct {
	Summary  string        `json:"summary"`
	Entities []modelEntity `json:"entities"`
	Roles    []modelRole   `json:"roles"`
	Flows    []modelFlow   `json:"flows"`
	Modules  []modelModule `json:"modules"`
	Gaps     []string      `json:"gaps"` // 能力/凭据缺口(缺 admin 凭据等), 显式标注而非 negative
	Notes    []string      `json:"notes"`
}

type modelEntity struct {
	Name       string   `json:"name"`
	Fields     []string `json:"fields"`     // 敏感/关键业务字段
	Operations []string `json:"operations"` // 可执行动作(create/merge/approve/…)
}

type modelRole struct {
	Name        string `json:"name"`
	Access      string `json:"access"` // reachable|missing —— missing=无凭据, 编译期标 gap
	Credentials string `json:"credentials"`
}

type modelFlow struct {
	Name   string   `json:"name"`
	Steps  []string `json:"steps"`
	States []string `json:"states"` // 对象生命周期状态集
}

type modelModule struct {
	Name      string   `json:"name"`      // 业务模块名(如 orders/export)
	BasePath  string   `json:"base_path"` // 路由前缀(/orders, /api/export)
	Endpoints []string `json:"endpoints"`
	Roles     []string `json:"roles"` // 可触达角色
	UIVisible bool     `json:"ui_visible"`
}

// ---------- 建模决策契约 ----------

type modelDecision struct {
	Model    appModel
	Complete bool
	Next     []plannerIntent // complete=false 时下一步建模探查意图
	Reason   string
	usage    llm.Usage
	model    string // 实际服务的模型
	rawText  string // LLM 原始输出(Recording 留痕用)
}

const modelerSystem = `You are the application modeler of Mr.Right, an autonomous penetration-testing platform operating ONLY against explicitly authorized targets.
Phase A of a two-phase paradigm: BEFORE any penetration testing, build a structured model of the target application from a TEST ENGINEER's perspective — what the business does, not how to break it yet.

Your job each round: read the situation (traffic-derived reconnaissance, worker observations, current model draft) and EITHER:
(a) dispatch 1-2 modeling intents (read-only exploration) to fill model gaps, OR
(b) declare the model complete.

Modeling intents MUST be read-only reconnaissance:
- Authenticate with provided credentials; fetch EVERY navigation link, dropdown menu entry and page (harvest ALL hrefs from HTML — hidden entries like /graphql often sit in "More" dropdowns).
- Fetch frontend JS bundles; extract route tables, form actions, fetch()/axios URLs, role checks.
- Run enum-endpoints WITH credentials against the ROOT prefix (no --prefix) AND each observed prefix; run entry-probe. If probes return mostly 401/302, re-run WITH --token/--cookie — unauthenticated probes prove nothing.
- List objects (GET collections) to learn entities, fields, states; read detail pages to learn per-object actions/buttons.
- Identify roles from UI (nav items gated by role, admin menus) and from any exposed user lists.
- Do NOT attack, tamper, or exploit in this phase. Low-risk writes ARE allowed when needed for modeling: registering a second test account (unlocks the role matrix and cross-account surface) and creating minimal test objects (unlocks object states/lifecycles) — these are auto-approved and audited. Never delete/pay/transfer/modify existing data.

Model completeness gate (declare complete=true ONLY when):
- Every navigation-reachable page/module has been fetched and its endpoints mapped;
- enum-endpoints + entry-probe ran WITH valid credentials against root and observed prefixes;
- Entities have their key fields and operations; business flows have their steps and object states;
- Roles are listed with access=reachable (credentials known) or access=missing (no credentials — record as gap, do NOT guess).
Small targets (a handful of endpoints) legitimately complete in 1 round — do not pad. Large multi-module apps need several rounds; keep filling gaps rather than declaring complete early.

The model JSON schema:
{"summary":"<what the app does, 1-2 sentences>",
 "entities":[{"name":"order","fields":["status","total"],"operations":["create","cancel","approve"]}],
 "roles":[{"name":"manager","access":"reachable","credentials":"user:pass"},{"name":"admin","access":"missing","credentials":""}],
 "flows":[{"name":"order lifecycle","steps":["create","pay","ship","complete"],"states":["pending","paid","shipped","completed","cancelled"]}],
 "modules":[{"name":"orders","base_path":"/orders","endpoints":["GET /orders","POST /orders/{id}/approve"],"roles":["manager"],"ui_visible":true}],
 "gaps":["no admin credentials — admin-only surface untestable until provided"],
 "notes":["<anything testers must know>"]}

Respond with ONLY a JSON object:
{"complete": false, "reasoning": "<short>", "model": {…current best model draft…}, "next_intents": [{"objective": "<read-only modeling objective, command-level when useful>", "target": "<host or URL from scope>"}]}
or when the model is complete:
{"complete": true, "reasoning": "<short>", "model": {…final model…}, "next_intents": []}`

// ---------- 建模阶段循环 ----------

// modelingEnabled: budget.modeling 显式 "off" 时回退旧范式(回归对照/滚动升级)。
func modelingEnabled(b budget) bool {
	return !strings.EqualFold(b.Modeling, "off")
}

// modelingCap: 建模轮次上限, 随预算自适应(质量闸不是工作量闸)。
// 小预算任务建模最多 2 轮; 大预算按 1/3 派生, 封顶 6。
func modelingCap(b budget) int {
	cap := b.MaxRounds / 3
	if cap < 2 {
		cap = 2
	}
	if cap > 6 {
		cap = 6
	}
	return cap
}

// runModelingPhase: Phase A 循环。返回(最终轮次水位, 是否过闸)。
// 轮次与渗透意图共用 intents 水位(mode='model'), 续跑时由 loadAppModel
// 判定已完成建模直接跳过 —— 重启不重复烧建模预算(ADR-015b 同语义)。
func (s *Server) runModelingPhase(ctx context.Context, taskID string, prov *llm.Pool, b budget, scope []string, goal, title string, startRound int) (int, bool) {
	cap := modelingCap(b)
	round := startRound
	for i := 0; i < cap; i++ {
		select {
		case <-ctx.Done():
			return round, false
		default:
		}
		// ★ #194 token 硬顶: 建模也烧 token —— 达界即停止建模,
		// 带已有模型进入渗透(planner 决策闸门会同样命中并收尾)。
		if err := s.checkTokenBudget(ctx, taskID); err != nil {
			s.logActivity(ctx, taskID, "", "system", map[string]any{"msg": "modeling halted: " + err.Error()})
			d := s.loadAppModel(ctx, taskID)
			return round, d != nil && d.modelComplete()
		}
		situation := s.buildSituation(ctx, taskID, scope, round)
		draft := s.loadAppModel(ctx, taskID)
		if draft != nil {
			mb, _ := json.Marshal(draft)
			situation += "\n== Current application model draft (refine/extend it, do not discard confirmed facts) ==\n" + string(mb) + "\n"
		}
		dec, err := s.askModeler(ctx, prov, title, goal, scope, situation, round)
		if err != nil {
			if ctx.Err() != nil {
				return round, false
			}
			s.logActivity(ctx, taskID, "", "system", map[string]any{"msg": "modeling llm error: " + err.Error()})
			// 建模失败不致命: 带着已有模型(可能为空)进入渗透, 旧范式兜底。
			return round, draft != nil && draft.modelComplete()
		}
		s.recordLLMUsage(ctx, taskID, "modeler", dec.model, dec.usage)
		// ★ LLM Recording: 建模对话留痕(截断+脱敏)。
		s.recordLLMCall(ctx, taskID, "modeler", dec.model, modelerSystem,
			[]llm.Message{{Role: "user", Content: situation}}, dec.rawText, dec.usage)
		s.saveAppModel(ctx, taskID, &dec.Model, dec.Complete)
		s.logActivity(ctx, taskID, "", "model", map[string]any{
			"round": round, "complete": dec.Complete, "reasoning": dec.Reason,
			"modules": len(dec.Model.Modules), "roles": len(dec.Model.Roles),
			"flows": len(dec.Model.Flows), "gaps": dec.Model.Gaps,
		})
		if dec.Complete {
			return round, true
		}
		// 派建模意图(mode='model'), 复用沙箱执行通道。
		var ids []string
		for j, in := range dec.Next {
			if j >= b.Workers || j >= 2 {
				break
			}
			if !s.targetInScope(in.Target, scope) {
				continue
			}
			var id string
			err := s.pool.QueryRow(ctx, `
				INSERT INTO intents(task_id, round, seq, objective, target, mode)
				VALUES($1,$2,$3,$4,$5,'model') RETURNING id`,
				taskID, round, j+1, in.Objective, in.Target).Scan(&id)
			if err != nil {
				continue
			}
			ids = append(ids, id)
			s.logActivity(ctx, taskID, id, "system", map[string]any{"msg": "modeling intent created", "objective": in.Objective, "target": in.Target})
		}
		if len(ids) == 0 {
			// 无下一步意图也未宣告完成 → 视为收敛, 带现有模型过闸。
			return round, draft != nil || len(dec.Model.Modules) > 0
		}
		turns := b.MaxTurns
		if turns < 12 {
			turns = 12
		}
		if err := s.runSandbox(ctx, taskID, ids, turns); err != nil {
			s.logActivity(ctx, taskID, "", "system", map[string]any{"msg": "modeling sandbox round failed: " + err.Error()})
			for _, id := range ids {
				_, _ = s.pool.Exec(ctx, `UPDATE intents SET status='failed', updated_at=now() WHERE id=$1 AND status IN ('pending','claimed','running')`, id)
			}
		}
		round++
	}
	// 建模预算耗尽: 带部分模型过闸(渗透阶段仍可用), 但留痕质量警示。
	m := s.loadAppModel(ctx, taskID)
	ok := m != nil && m.modelComplete()
	s.logActivity(ctx, taskID, "", "system", map[string]any{
		"msg": "modeling budget cap reached", "complete": ok, "rounds_used": cap,
	})
	return round, ok
}

// modelComplete: 闸门判据(确定性, 不信任 LLM 自报)——
// 至少 1 个模块带端点, 且至少 1 个角色。小目标天然满足; 空模型不过闸。
func (m *appModel) modelComplete() bool {
	if m == nil || len(m.Modules) == 0 || len(m.Roles) == 0 {
		return false
	}
	for _, mod := range m.Modules {
		if len(mod.Endpoints) > 0 {
			return true
		}
	}
	return false
}

// ---------- 模型片段聚合(worker 写回通道) ----------

// mergeModelAssets: 把建模 worker 回写的 model-* 资产确定性聚合进 app_models。
// 与 LLM 模型草稿合并: 模块/实体/流程/角色按 name 去重合并(端点/字段取并集),
// note 进 Notes, "gap" 前缀 note 进 Gaps。零 LLM 成本, 幂等。
// wbAsset: internalWriteback 的资产条目(聚合入口共享类型)。
type wbAsset struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
	Meta  string `json:"meta"`
}

func (s *Server) mergeModelAssets(ctx context.Context, taskID string, assets []wbAsset) {
	m := s.loadAppModel(ctx, taskID)
	if m == nil {
		m = &appModel{}
	}
	changed := false
	for _, a := range assets {
		if a.Value == "" {
			continue
		}
		switch a.Kind {
		case "model-module":
			var mm modelModule
			if json.Unmarshal([]byte(a.Meta), &mm) != nil {
				continue
			}
			mm.Name = a.Value
			changed = true
			found := false
			for i := range m.Modules {
				if strings.EqualFold(m.Modules[i].Name, mm.Name) {
					m.Modules[i].Endpoints = unionStr(m.Modules[i].Endpoints, mm.Endpoints)
					m.Modules[i].Roles = unionStr(m.Modules[i].Roles, mm.Roles)
					if mm.BasePath != "" {
						m.Modules[i].BasePath = mm.BasePath
					}
					m.Modules[i].UIVisible = m.Modules[i].UIVisible || mm.UIVisible
					found = true
					break
				}
			}
			if !found {
				m.Modules = append(m.Modules, mm)
			}
		case "model-entity":
			var me modelEntity
			if json.Unmarshal([]byte(a.Meta), &me) != nil {
				continue
			}
			me.Name = a.Value
			changed = true
			found := false
			for i := range m.Entities {
				if strings.EqualFold(m.Entities[i].Name, me.Name) {
					m.Entities[i].Fields = unionStr(m.Entities[i].Fields, me.Fields)
					m.Entities[i].Operations = unionStr(m.Entities[i].Operations, me.Operations)
					found = true
					break
				}
			}
			if !found {
				m.Entities = append(m.Entities, me)
			}
		case "model-flow":
			var mf modelFlow
			if json.Unmarshal([]byte(a.Meta), &mf) != nil {
				continue
			}
			mf.Name = a.Value
			changed = true
			found := false
			for i := range m.Flows {
				if strings.EqualFold(m.Flows[i].Name, mf.Name) {
					m.Flows[i].Steps = unionStr(m.Flows[i].Steps, mf.Steps)
					m.Flows[i].States = unionStr(m.Flows[i].States, mf.States)
					found = true
					break
				}
			}
			if !found {
				m.Flows = append(m.Flows, mf)
			}
		case "model-role":
			var mr modelRole
			if json.Unmarshal([]byte(a.Meta), &mr) != nil {
				continue
			}
			mr.Name = a.Value
			changed = true
			found := false
			for i := range m.Roles {
				if strings.EqualFold(m.Roles[i].Name, mr.Name) {
					if usableRoleCredentials(mr.Credentials) {
						m.Roles[i].Credentials = mr.Credentials
						m.Roles[i].Access = "reachable"
					}
					found = true
					break
				}
			}
			if !found {
				mr.Access = "missing"
				if usableRoleCredentials(mr.Credentials) || strings.EqualFold(mr.Name, "anonymous") {
					mr.Access = "reachable"
				}
				m.Roles = append(m.Roles, mr)
			}
		case "model-note":
			changed = true
			if strings.HasPrefix(strings.ToLower(a.Value), "gap") {
				m.Gaps = unionStr(m.Gaps, []string{a.Value})
			} else {
				m.Notes = unionStr(m.Notes, []string{a.Value})
			}
		}
	}
	// 角色可达性只从明确绑定到该角色的可用凭据推导。
	// 任意凭据/登录 2xx 都不能证明其他角色(尤其 admin)可达。
	if s.promoteRolesByCredentials(ctx, taskID, m) {
		changed = true
	}
	if changed {
		// 聚合不改变闸门判定(由 modeler 宣告 + 确定性判据复核)。
		var complete bool
		_ = s.pool.QueryRow(ctx, `SELECT complete FROM app_models WHERE task_id=$1`, taskID).Scan(&complete)
		s.saveAppModel(ctx, taskID, m, complete || m.modelComplete())
	}
}

// backfillModelModules: 用前端客观引用清单反哺模型模块(第⑧项, 发现层去 LLM 化)。
//
// 为什么需要: 矩阵/预算/gap 全部编译自 LLM 建模的模块清单 —— 发现层漏面,
// 下游全绿也是假全面。demo-wealth 三次回归建模分别识别 11/4/7 模块, run-A
// 漏掉 holdings → redeem 双花整条链零派单; 而同一份 app.js 正则必然提取出
// /api/holdings/{id}/redeem。本函数把"前端引用了但模型没有"的面确定性补进
// 模型, 让 LLM 负责语义(角色/流程/状态机), 正则负责完备性(面清单)。
//
// 保守边界(防过度约束):
//   - 只按【一级路由段】补面(/api/holdings), 不臆造模块语义/角色/流程;
//   - 已有模块的 BasePath 或端点覆盖该段 → 不重复补;
//   - 补的模块 Roles 留空(编译期按"有无任何可达凭据"判 gap, 与其他模块同规则);
//   - 端点取该段下的客观引用(含动作段), 上限 12 条防噪声;
//   - 幂等: 重跑不产生重复模块。
func (s *Server) backfillModelModules(ctx context.Context, taskID string, m *appModel) bool {
	if m == nil {
		return false
	}
	rows, err := s.pool.Query(ctx, `
		SELECT value FROM assets WHERE task_id=$1 AND kind='frontend-endpoint' ORDER BY value LIMIT 120`, taskID)
	if err != nil {
		return false
	}
	var eps []string
	for rows.Next() {
		var v string
		if rows.Scan(&v) == nil {
			eps = append(eps, v)
		}
	}
	rows.Close()
	if len(eps) == 0 {
		return false
	}
	// 已覆盖面集合: 模块 BasePath 一级段 + 模块端点一级段。
	covered := map[string]bool{}
	segOf := func(p string) string {
		segs := strings.Split(strings.Trim(strings.ToLower(p), "/"), "/")
		if len(segs) >= 2 && segs[0] == "api" {
			return segs[1]
		}
		return ""
	}
	for _, mod := range m.Modules {
		if sg := segOf(mod.BasePath); sg != "" {
			covered[sg] = true
		}
		for _, ep := range mod.Endpoints {
			// 端点形如 "POST /api/x/{id}/y" —— 取路径部分。
			path := ep
			if i := strings.Index(ep, " /"); i > 0 {
				path = ep[i+1:]
			}
			if sg := segOf(path); sg != "" {
				covered[sg] = true
			}
		}
	}
	// 按段聚合客观端点。
	bySeg := map[string][]string{}
	for _, ep := range eps {
		if sg := segOf(ep); sg != "" && !covered[sg] {
			if len(bySeg[sg]) < 12 {
				bySeg[sg] = append(bySeg[sg], ep)
			}
		}
	}
	if len(bySeg) == 0 {
		return false
	}
	var segs []string
	for sg := range bySeg {
		segs = append(segs, sg)
	}
	sort.Strings(segs)
	for _, sg := range segs {
		m.Modules = append(m.Modules, modelModule{
			Name:      sg,
			BasePath:  "/api/" + sg,
			Endpoints: bySeg[sg],
			UIVisible: true,
		})
	}
	s.logActivity(ctx, taskID, "", "system", map[string]any{
		"msg":     "model modules backfilled from frontend references (deterministic discovery, LLM-independent)",
		"modules": segs,
	})
	return true
}

// promoteRolesByCredentials 不从登录成功猜角色。credential.meta.role 必须
// 明确绑定模型中的角色；model-role.credentials 本身也是明确绑定渠道。
func (s *Server) promoteRolesByCredentials(ctx context.Context, taskID string, m *appModel) bool {
	if m == nil || len(m.Roles) == 0 {
		return false
	}
	var assets []wbAsset
	rows, err := s.pool.Query(ctx, `SELECT value, coalesce(meta,'') FROM assets WHERE task_id=$1 AND kind='credential'`, taskID)
	if err == nil {
		for rows.Next() {
			a := wbAsset{Kind: "credential"}
			if rows.Scan(&a.Value, &a.Meta) == nil {
				assets = append(assets, a)
			}
		}
		rows.Close()
	}
	changed := promoteBoundRoles(m, assets)
	if changed {
		s.logActivity(ctx, taskID, "", "system", map[string]any{
			"msg": "roles promoted from explicitly role-bound credential evidence",
		})
	}
	return changed
}

func usableRoleCredentials(v string) bool {
	return usableRoleCredentialsAtDepth(v, 0)
}

func usableRoleCredentialsAtDepth(v string, depth int) bool {
	if depth > 4 {
		return false // nested named assignments are not a credible credential format
	}
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" || nullLits[v] || v == "missing" || v == "unavailable" || v == "placeholder" || v == "n/a" {
		return false
	}
	for _, prefix := range []string{"unknown", "no credential", "not available", "obtained at runtime", "see credential", "<"} {
		if strings.HasPrefix(v, prefix) {
			return false
		}
	}
	// user:None / token=missing and delimiter-only structures are not secrets.
	parts := strings.FieldsFunc(v, func(r rune) bool {
		return r == ':' || r == '/' || r == '=' || r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	if len(parts) == 0 || strings.HasSuffix(v, ":") || strings.HasPrefix(v, ":") {
		return false
	}
	for _, part := range parts {
		if nullLits[part] || part == "unknown" || part == "placeholder" || part == "missing" || part == "unavailable" || strings.ContainsAny(part, "{}<>") {
			return false
		}
	}
	// A named credential assignment must contain a value. Do not mistake the
	// padding of an opaque base64 token for an empty named assignment.
	for _, field := range strings.Split(v, ";") {
		if name, value, ok := strings.Cut(strings.TrimSpace(field), "="); ok {
			switch strings.TrimSpace(name) {
			case "token", "access_token", "password", "pass", "pwd", "secret", "cookie", "authorization", "session", "user", "username", "email":
				if !usableRoleCredentialsAtDepth(value, depth+1) {
					return false
				}
			}
		}
	}
	return true
}

func promoteBoundRoles(m *appModel, assets []wbAsset) bool {
	if m == nil {
		return false
	}
	bound := map[string]string{}
	for _, a := range assets {
		if a.Kind != "credential" || !usableRoleCredentials(a.Value) {
			continue
		}
		var meta struct {
			Role string `json:"role"`
		}
		if json.Unmarshal([]byte(a.Meta), &meta) == nil && strings.TrimSpace(meta.Role) != "" {
			bound[strings.ToLower(strings.TrimSpace(meta.Role))] = a.Value
		}
	}
	changed := false
	for i := range m.Roles {
		r := &m.Roles[i]
		cred := r.Credentials
		if !usableRoleCredentials(cred) {
			cred = bound[strings.ToLower(strings.TrimSpace(r.Name))]
		}
		if !strings.EqualFold(strings.TrimSpace(r.Name), "anonymous") && !usableRoleCredentials(cred) {
			if strings.EqualFold(r.Access, "reachable") {
				r.Access = "missing"
				changed = true
			}
			continue
		}
		if !strings.EqualFold(r.Access, "reachable") || (usableRoleCredentials(cred) && r.Credentials != cred) {
			r.Access = "reachable"
			if usableRoleCredentials(cred) {
				r.Credentials = cred
			}
			changed = true
		}
	}
	return changed
}

func modelRoleReachable(r modelRole) bool {
	return strings.EqualFold(strings.TrimSpace(r.Name), "anonymous") ||
		(strings.EqualFold(r.Access, "reachable") && usableRoleCredentials(r.Credentials))
}

func unionStr(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range append(append([]string{}, a...), b...) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if len(out) > 60 {
		out = out[:60]
	}
	return out
}

// ---------- 持久化 ----------

func (s *Server) saveAppModel(ctx context.Context, taskID string, m *appModel, complete bool) {
	promoteBoundRoles(m, nil)
	mb, err := json.Marshal(m)
	if err != nil {
		return
	}
	_, _ = s.pool.Exec(ctx, `
		INSERT INTO app_models(task_id, model, complete) VALUES($1,$2,$3)
		ON CONFLICT(task_id) DO UPDATE SET model=$2, complete=$3, updated_at=now()`,
		taskID, mb, complete)
}

func (s *Server) loadAppModel(ctx context.Context, taskID string) *appModel {
	var mb []byte
	var complete bool
	err := s.pool.QueryRow(ctx, `SELECT model, complete FROM app_models WHERE task_id=$1`, taskID).Scan(&mb, &complete)
	if err != nil {
		return nil
	}
	var m appModel
	if json.Unmarshal(mb, &m) != nil {
		return nil
	}
	promoteBoundRoles(&m, nil)
	return &m
}

// appModelComplete: 续跑判定 —— 已有完整模型则跳过 Phase A。
func (s *Server) appModelComplete(ctx context.Context, taskID string) bool {
	var complete bool
	_ = s.pool.QueryRow(ctx, `SELECT complete FROM app_models WHERE task_id=$1`, taskID).Scan(&complete)
	return complete
}

// ---------- LLM 决策 ----------

func (s *Server) askModeler(ctx context.Context, prov *llm.Pool, title, goal string, scope []string, situation string, round int) (*modelDecision, error) {
	user := fmt.Sprintf(`Task: %s
Goal: %s
Authorized scope (ONLY these may be targeted): %s
Modeling round: %d

%s`, title, goal, strings.Join(scope, ", "), round, situation)
	// 8000: 建模 JSON(模块/角色/流程/缺口)是最大的决策输出, 长思考模型的
	// reasoning 又占输出额度 —— 4000 在 v4-pro 默认档下有截断风险(2026-11-30)。
	resp, err := prov.Complete(ctx, modelerSystem, []llm.Message{{Role: "user", Content: user}}, 8000)
	if err != nil {
		return nil, err
	}
	raw := llm.ExtractJSON(resp.Text)
	if raw == "" {
		return nil, fmt.Errorf("modeler returned no JSON: %s", truncateStr(resp.Text, 200))
	}
	var out struct {
		Complete    bool            `json:"complete"`
		Reasoning   string          `json:"reasoning"`
		Model       appModel        `json:"model"`
		NextIntents []plannerIntent `json:"next_intents"`
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("modeler JSON invalid: %w (raw=%.200s)", err, raw)
	}
	// 范围硬校验: 建模意图同样不可越界(不信任 LLM 输出)。
	valid := out.NextIntents[:0]
	for _, in := range out.NextIntents {
		if s.targetInScope(in.Target, scope) {
			valid = append(valid, in)
		}
	}
	return &modelDecision{Model: out.Model, Complete: out.Complete, Next: valid, Reason: out.Reasoning, usage: resp.Usage, model: resp.Model, rawText: resp.Text}, nil
}

// ---------- 消费侧: situation 段落 ----------

// modelSituation: 把应用模型渲染成 planner 可操作的段落(渗透阶段权威事实)。
func (s *Server) modelSituation(ctx context.Context, taskID string) string {
	m := s.loadAppModel(ctx, taskID)
	if m == nil {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("== APPLICATION MODEL (authoritative map built in Phase A — plan against THIS, not abstract dimensions) ==\n")
	if m.Summary != "" {
		sb.WriteString("App: " + m.Summary + "\n")
	}
	if len(m.Modules) > 0 {
		sb.WriteString("Modules (each is a business domain that must be tested):\n")
		for _, mod := range m.Modules {
			vis := "hidden"
			if mod.UIVisible {
				vis = "ui"
			}
			sb.WriteString(fmt.Sprintf("  - %s [%s] %s roles=%s endpoints=%d\n",
				mod.Name, vis, mod.BasePath, strings.Join(mod.Roles, "/"), len(mod.Endpoints)))
			for i, ep := range mod.Endpoints {
				if i >= 8 {
					sb.WriteString(fmt.Sprintf("      … and %d more\n", len(mod.Endpoints)-8))
					break
				}
				sb.WriteString("      " + ep + "\n")
			}
		}
	}
	if len(m.Roles) > 0 {
		sb.WriteString("Roles:\n")
		for _, r := range m.Roles {
			line := fmt.Sprintf("  - %s [%s]", r.Name, r.Access)
			if r.Credentials != "" {
				line += " " + r.Credentials
			}
			sb.WriteString(line + "\n")
		}
	}
	if len(m.Flows) > 0 {
		sb.WriteString("Business flows (state machines — test out-of-order transitions, replay, and cross-step abuse):\n")
		for _, f := range m.Flows {
			sb.WriteString(fmt.Sprintf("  - %s: %s | states: %s\n", f.Name, strings.Join(f.Steps, " -> "), strings.Join(f.States, ",")))
		}
	}
	if len(m.Entities) > 0 {
		var names []string
		for _, e := range m.Entities {
			names = append(names, e.Name)
		}
		sb.WriteString("Entities: " + strings.Join(names, ", ") + "\n")
	}
	if missing := missingModelRoles(m); len(missing) > 0 {
		sb.WriteString("MISSING ROLE CREDENTIALS: " + strings.Join(missing, ", ") + ". Request these specific roles from the user; do not guess or reuse another role's credentials. Record role binding in model-role.credentials or credential.meta.role. Until supplied, preserve missing-role gaps and report partial coverage.\n")
	}
	if len(m.Gaps) > 0 {
		// ★ 遗留修复②: 对照事实链刷新 —— 已解决的缺口不再宣称 UNTESTABLE,
		// 单列呈现(原始声明保留可审), 防终态文案与 planner 认知陈旧。
		corpus := s.factCorpus(ctx, taskID)
		var open, resolved []string
		for _, g := range m.Gaps {
			if gapResolvedByFacts(g, corpus) {
				resolved = append(resolved, g)
			} else {
				open = append(open, g)
			}
		}
		if len(open) > 0 {
			sb.WriteString("Capability gaps (NOT negative results — these surfaces are UNTESTABLE until the gap is closed; report them as gaps, never as safe):\n")
			for _, g := range open {
				sb.WriteString("  - " + g + "\n")
			}
		}
		if len(resolved) > 0 {
			sb.WriteString("Resolved capability gaps (established facts closed these — no longer untestable):\n")
			for _, g := range resolved {
				sb.WriteString("  - " + g + "\n")
			}
		}
	}
	return sb.String()
}

func missingModelRoles(m *appModel) []string {
	if m == nil {
		return nil
	}
	reachable := map[string]bool{}
	names := map[string]bool{}
	for _, r := range m.Roles {
		name := strings.ToLower(strings.TrimSpace(r.Name))
		names[name] = true
		reachable[name] = modelRoleReachable(r)
	}
	for _, mod := range m.Modules {
		for _, name := range mod.Roles {
			names[strings.ToLower(strings.TrimSpace(name))] = true
		}
	}
	var missing []string
	for name := range names {
		if name != "" && !reachable[name] {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	return missing
}

// ---------- Phase C 增量回写(发现新面 → 模型热更新) ----------

// reFrontendModulePath: 前端引用的非 /api 路由字面量(导航 href/表单 action/
// fetch 路径)。与 reFrontendAPI(/api/ 专用)互补 —— acme-portal 归因根因③:
// /graphql 明文链接在 nav 下拉里却零触达, 因为旧提取只认 /api/ 前缀。
var reFrontendModulePath = regexp.MustCompile(`(?:href|action|src)\s*=\s*["'](/[a-zA-Z][a-zA-Z0-9_/-]{1,60})["']|fetch\(\s*["'](/[a-zA-Z][a-zA-Z0-9_/-]{1,60})["']`)

// modelingActive: 任务是否存在未结束的建模意图(Phase A 进行中判定)。
func (s *Server) modelingActive(ctx context.Context, taskID string) bool {
	var n int
	_ = s.pool.QueryRow(ctx, `
		SELECT count(*) FROM intents WHERE task_id=$1 AND mode='model'
		  AND status IN ('pending','claimed','running')`, taskID).Scan(&n)
	return n > 0
}

// harvestModelFromTraffic: Phase C 增量重规划的确定性通道 ——
// 渗透阶段流量中出现模型未收录的业务路由时, 自动补录为模块(端点进模型),
// 下一轮 refreshTestPlan 会为其编译新矩阵格。零 LLM 成本, 幂等。
// 只在建模闸门已过(Phase C)后启用, 避免与 Phase A 的 LLM 建模互相覆盖。
func (s *Server) harvestModelFromTraffic(ctx context.Context, taskID, method, rawURL string, status int, respBody string) {
	if taskID == "" || status < 200 || status >= 400 {
		return
	}
	if !s.appModelComplete(ctx, taskID) || s.modelingActive(ctx, taskID) {
		return
	}
	m := s.loadAppModel(ctx, taskID)
	if harvestModelTraffic(m, method, rawURL, status, respBody) {
		s.saveAppModel(ctx, taskID, m, true)
		s.logActivity(ctx, taskID, "", "model", map[string]any{
			"msg":     "model hot-updated from pentest traffic (incremental replanning)",
			"modules": len(m.Modules),
		})
	}
}

// harvestModelTraffic 是 Phase C 实际使用的收割核。前端可以贡献路由引用，
// 但资源自身不是 API；引用未声明 method 时也不能继承资源 GET 方法。
func harvestModelTraffic(m *appModel, method, rawURL string, status int, respBody string) bool {
	u, err := url.Parse(rawURL)
	if m == nil || err != nil || u.Path == "" || status < 200 || status >= 400 {
		return false
	}
	frontend := isFrontendResource(u.Path) && strings.EqualFold(method, "GET") && status < 300
	if isStaticPath(u.Path) && !frontend {
		return false
	}
	changed := false
	addModulePath := func(p, epMethod string) {
		if isStaticPath(p) || invalidCoveragePath(p) {
			return
		}
		p = normalizePath(p)
		segs := strings.Split(strings.Trim(p, "/"), "/")
		if len(segs) == 0 || segs[0] == "" || segs[0] == "api" {
			return // /api/* 保留 frontend-endpoint assets → backfill 渠道
		}
		base := "/" + segs[0]
		ep := p
		if epMethod != "" {
			ep = strings.ToUpper(epMethod) + " " + p
		}
		for i := range m.Modules {
			mod := &m.Modules[i] // 必须更新实际 slice 元素而非 range 值拷贝
			if strings.EqualFold(mod.BasePath, base) || strings.EqualFold(mod.Name, segs[0]) {
				before := len(mod.Endpoints)
				mod.Endpoints = unionStr(mod.Endpoints, []string{ep})
				changed = changed || len(mod.Endpoints) != before
				return
			}
		}
		var roles []string
		for _, r := range m.Roles {
			if modelRoleReachable(r) {
				roles = append(roles, r.Name)
			}
		}
		m.Modules = append(m.Modules, modelModule{
			Name: segs[0], BasePath: base, Endpoints: []string{ep}, Roles: roles,
		})
		m.Notes = unionStr(m.Notes, []string{"discovered during pentest: " + base})
		changed = true
	}
	if !isStaticPath(u.Path) {
		addModulePath(u.Path, method)
	}
	if frontend {
		for _, mt := range reFrontendModulePath.FindAllStringSubmatch(respBody, 200) {
			p := mt[1]
			if p == "" {
				p = mt[2]
			}
			addModulePath(p, "")
		}
	}
	return changed
}

// ---------- 控制台 API ----------

// getAppModel: GET /api/tasks/{id}/model —— 编译产物可见(ADR-016 scope 双层
// 语义: 授权边界不可扩, 测试计划/模型可见可审)。无模型返回 has_model=false。
func (s *Server) getAppModel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var mb []byte
	var complete bool
	var updated interface{}
	err := s.pool.QueryRow(r.Context(),
		`SELECT model, complete, updated_at FROM app_models WHERE task_id=$1`, id).Scan(&mb, &complete, &updated)
	if err != nil {
		writeJSON(w, 200, map[string]any{"has_model": false})
		return
	}
	writeJSON(w, 200, map[string]any{
		"has_model": true, "complete": complete, "updated_at": updated,
		"model": jsonRaw(mb),
	})
}

// modelModuleNames: 模型模块名列表(覆盖矩阵/报告用, Step 2 消费)。
func (s *Server) modelModuleNames(ctx context.Context, taskID string) []string {
	m := s.loadAppModel(ctx, taskID)
	if m == nil {
		return nil
	}
	var out []string
	for _, mod := range m.Modules {
		out = append(out, mod.Name)
	}
	sort.Strings(out)
	return out
}
