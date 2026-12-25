package server

// testplan.go —— ADR-016 Phase B 计划编译与覆盖矩阵。
//
// scope 双层语义:
//   授权边界(tasks.scope): 不可扩, 只有用户可改, 编译产物永远 ⊆ 它。
//   测试计划(test_plans):  可编译 —— 由应用模型 × LLM 能力边界生成,
//     控制台可见可审; 缺凭据/缺能力的格子标 gap 而非 negative。
//
// 覆盖双口径:
//   模块口径: 模型每个模块是否被真实触达(流量路径 + 意图/发现语料),
//     替代"15 个抽象维度关键词全绿"的自欺口径。
//   维度口径: 既有 attackSurface 关键词判定(保留, 报告并列呈现)。
//
// 预算派生(软上限): 轮数 ≈ 模块数 / workers × 每模块均轮 + 建模轮,
// 只抬高不压低用户显式预算; planner 仍可用既有 extend 机制申请延长。

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// ---------- 测试矩阵 ----------

type planCell struct {
	Module string `json:"module"`
	Dim    string `json:"dim"`
	Status string `json:"status"` // pending|tested|gap
	Reason string `json:"reason,omitempty"`
}

type testPlan struct {
	Cells          []planCell `json:"cells"`
	DerivedRounds  int        `json:"derived_rounds"`
	ModelingRounds int        `json:"modeling_rounds"`
	Gaps           []string   `json:"gaps"`
}

// cellDims: 每模块必测维度(通用, 零靶机特化)。
// authz=水平/垂直越权; tamper=写操作篡改; logic=业务流滥用(状态机/竞态/数值);
// injection=注入解析; file=文件/路径/SSRF; disclosure=信息泄露。
//
// ★ 扩维经过真实语料 A/B 回放(470 条历史 objective)才落地, 不照搬通用清单:
// 直接加 injection/session/file/disclosure 的宽正则会让单维归属 174→153、
// 歧义 151→246(负向)。session 尤其糟(单加即 -16), 因为几乎每条 objective
// 都含 login/session/token —— 故 session 不单列维度, 仍由 authz 覆盖。
// 收紧为强特征词后 6 维: 单维归属 174→188(+14), 无命中 145→114(-31)。
// 每个新维度都必须在 hasDimensionControl 里有确定性对照判据, 否则只是
// 永远 pending 的假格子。
var cellDims = []string{"authz", "tamper", "logic", "injection", "file", "disclosure"}

// compileTestPlan: 从应用模型编译测试矩阵。
// gap 判定(确定性): 模块全部角色 access=missing → 整模块格标 gap
// (LLM 变不出凭据, 不浪费轮次撞 403, 也不许报 negative)。
func compileTestPlan(m *appModel, b budget) *testPlan {
	if m == nil || len(m.Modules) == 0 {
		return nil
	}
	p := &testPlan{Gaps: append([]string{}, m.Gaps...)}
	for _, mod := range m.Modules {
		gap := !moduleHasReachableRole(m, mod)
		for _, d := range cellDims {
			c := planCell{Module: mod.Name, Dim: d, Status: "pending"}
			if gap {
				c.Status = "gap"
				c.Reason = "no reachable role credentials for this module"
			}
			p.Cells = append(p.Cells, c)
		}
	}
	// 预算派生(软上限): 每模块约 2 轮(3 格 / workers 并发), 加建模轮。
	workers := b.Workers
	if workers < 1 {
		workers = 1
	}
	testable := 0
	for _, c := range p.Cells {
		if c.Status != "gap" {
			testable++
		}
	}
	p.DerivedRounds = (testable/workers + 1) * 2
	if p.DerivedRounds < b.MaxRounds {
		p.DerivedRounds = b.MaxRounds // 只抬高不压低
	}
	// ★ 过度约束防护: 派生抬升幅度封顶 2× 用户显式预算 —— 小靶机/小预算
	// 任务不被大模型拖进长尾烧钱(mr-range 4 轮预算曾被 6 模块模型抬到 20)。
	// 大目标需要更深时由用户显式给预算, 或走 extend 机制。
	if ceil := b.MaxRounds * 2; p.DerivedRounds > ceil {
		p.DerivedRounds = ceil
	}
	if p.DerivedRounds > 40 {
		p.DerivedRounds = 40 // 防模型爆炸(异常大模型)烧穿预算
	}
	// ★ 扩维后必须诚实标注预算不足, 而不是制造永远跑不到的假 pending 格:
	// 6 维 × 13 模块 = 78 格, 2× 天花板下只有 10 轮 → 每格 0.13 轮。
	// 这里不擅自抬高天花板(那会违背防烧钱初衷), 而是把「本轮预算覆盖不到的
	// 维度」显式标为 budget-deferred, 让报告与 planner 看到真实缺口,
	// 由用户显式加预算或 extend 机制补足。
	markBudgetDeferredCells(p, b, workers)
	p.ModelingRounds = modelingCap(b)
	return p
}

// markBudgetDeferredCells 把本轮预算覆盖不到的格显式标为 gap/budget-deferred。
//
// 为什么需要: 维度从 3 扩到 6 后格数翻倍, 而派生轮数受 2× 用户预算天花板约束。
// 若全部留 pending, 报告会把「预算根本没排到」误读成「测了没结论」——那是假全面。
// 这里按维度优先级保留可排入预算的格, 其余诚实标注缺口原因。
//
// 优先级: authz/tamper/logic 是资金与权限直接相关的核心面, 先保证;
// injection/file/disclosure 为扩展面, 预算不足时延后并留痕。
// 已 tested 的格永不降级(由 refreshPlanCells 按真实证据重算)。
func markBudgetDeferredCells(p *testPlan, b budget, workers int) {
	if p == nil || workers < 1 {
		return
	}
	// 一轮可并发推进的格数 ≈ workers; 留 1 轮余量给复查。
	capacity := p.DerivedRounds * workers
	if capacity <= 0 {
		return
	}
	core := map[string]bool{"authz": true, "tamper": true, "logic": true}
	// 已有真实证据的格不占额度也永不延后(它已经测过了)。
	used := 0
	for _, c := range p.Cells {
		if c.Status == "tested" {
			used++
		}
	}
	// 先给核心维度占额度, 再给扩展维度。
	for _, pass := range []bool{true, false} {
		for i := range p.Cells {
			c := &p.Cells[i]
			if c.Status == "tested" || core[c.Dim] != pass {
				continue
			}
			// 已是 budget-deferred 的格保持标注, 不重复占额度。
			if strings.HasPrefix(c.Reason, "budget-deferred:") {
				continue
			}
			if c.Status == "gap" {
				continue // missing-role 缺口独立存在, 不改写其原因
			}
			if used < capacity {
				used++
				continue
			}
			c.Status = "gap"
			c.Reason = "budget-deferred: round budget exhausted by higher-priority dimensions; raise max_rounds or extend_rounds to cover this cell"
		}
	}
}

// ---------- 覆盖判定(双口径) ----------

// moduleCoverage: 模型模块 × 真实触达。触达证据两路:
//  1. egress 流量路径前缀命中模块 base_path(ground truth);
//  2. 渗透意图 objective / 发现标题语料含模块名或 base_path(兜底:
//     HTTPS CONNECT 留痕只有 host:443 无路径, 见 ADR-015c 已知限制)。
//
// 返回(已触达模块, 未触达模块, gap 模块)。
func (s *Server) moduleCoverage(ctx context.Context, taskID string) (touched, untouched, gapMods []string) {
	m := s.loadAppModel(ctx, taskID)
	if m == nil || len(m.Modules) == 0 {
		return nil, nil, nil
	}
	// 语料: 渗透意图(排除建模轮) + 发现标题
	var corpus strings.Builder
	if rows, err := s.pool.Query(ctx,
		`SELECT objective FROM intents WHERE task_id=$1 AND status='done' AND mode<>'model'`, taskID); err == nil {
		for rows.Next() {
			var o string
			if rows.Scan(&o) == nil {
				corpus.WriteString(strings.ToLower(o) + " ")
			}
		}
		rows.Close()
	}
	if rows, err := s.pool.Query(ctx,
		`SELECT title FROM findings WHERE task_id=$1`, taskID); err == nil {
		for rows.Next() {
			var t string
			if rows.Scan(&t) == nil {
				corpus.WriteString(strings.ToLower(t) + " ")
			}
		}
		rows.Close()
	}
	text := corpus.String()
	// 模块 touched 仍是展示口径；矩阵维度不从它推导。
	var paths []string
	requests, _ := s.loadCoverageRequests(ctx, taskID)
	for _, r := range requests {
		if r.path() != "" && r.Status >= 200 && r.Status < 300 {
			paths = append(paths, strings.ToLower(r.path()))
		}
	}
	for _, mod := range m.Modules {
		if !moduleHasReachableRole(m, mod) {
			gapMods = append(gapMods, mod.Name)
			continue
		}
		hit := strings.Contains(text, strings.ToLower(mod.Name))
		if !hit && mod.BasePath != "" {
			bp := strings.ToLower(strings.TrimSuffix(mod.BasePath, "/"))
			hit = strings.Contains(text, bp)
			if !hit {
				for _, p := range paths {
					if p == bp || strings.HasPrefix(p, bp+"/") {
						hit = true
						break
					}
				}
			}
		}
		if hit {
			touched = append(touched, mod.Name)
		} else {
			untouched = append(untouched, mod.Name)
		}
	}
	sort.Strings(touched)
	sort.Strings(untouched)
	sort.Strings(gapMods)
	return
}

// ---------- 持久化与刷新 ----------

func (s *Server) saveTestPlan(ctx context.Context, taskID string, p *testPlan) {
	pb, err := json.Marshal(p)
	if err != nil {
		return
	}
	_, _ = s.pool.Exec(ctx, `
		INSERT INTO test_plans(task_id, plan) VALUES($1,$2)
		ON CONFLICT(task_id) DO UPDATE SET plan=$2, updated_at=now()`, taskID, pb)
}

func (s *Server) loadTestPlan(ctx context.Context, taskID string) *testPlan {
	var pb []byte
	if err := s.pool.QueryRow(ctx, `SELECT plan FROM test_plans WHERE task_id=$1`, taskID).Scan(&pb); err != nil {
		return nil
	}
	var p testPlan
	if json.Unmarshal(pb, &p) != nil {
		return nil
	}
	return &p
}

// refreshPlanStatus: 用独立实际请求/对照重算矩阵测试尝试状态。
// gap 格不变(凭据缺口不是测出来的); 每轮 planner 决策前调用, 幂等。
func (s *Server) refreshPlanStatus(ctx context.Context, taskID string) {
	p := s.loadTestPlan(ctx, taskID)
	if p == nil {
		return
	}
	m := s.loadAppModel(ctx, taskID)
	requests, err := s.loadCoverageRequests(ctx, taskID)
	changed := false
	if err == nil {
		changed = refreshPlanCells(p, m, requests)
	}
	// ★ not-applicable(P0): 证据重算之后再落声明 —— tested 优先于声明,
	// 声明被矛盾流量重开时标注同步擦除(activeDispositions 已幂等重开)。
	if applyPlanDispositions(p, s.activeDispositions(ctx, taskID)) {
		changed = true
	}
	if changed {
		s.saveTestPlan(ctx, taskID, p)
	}
}

func moduleHasReachableRole(m *appModel, mod modelModule) bool {
	if m == nil {
		return false
	}
	for _, r := range m.Roles {
		if !modelRoleReachable(r) {
			continue
		}
		if len(mod.Roles) == 0 {
			return true
		}
		for _, name := range mod.Roles {
			if strings.EqualFold(strings.TrimSpace(name), strings.TrimSpace(r.Name)) {
				return true
			}
		}
	}
	return false
}

// 不用 POST/order/admin 这类泛词代替实际测试维度。
var planDimEvidence = map[string]*regexp.Regexp{
	"authz":  regexp.MustCompile(`(?i)\bauthz\b|\bidor\b|cross[- ](?:account|tenant|owner|role|user)|access[- ]control|authoriz|unauthoriz|越权|权限校验`),
	"tamper": regexp.MustCompile(`(?i)tamper|mass[- ]assignment|over[- ]posting|field[- ]manipulation|篡改`),
	"logic":  regexp.MustCompile(`(?i)\blogic\b|business[- ]logic|workflow[- ]abuse|state[- ]machine|out[- ]of[- ]order|\brace\b|\bparallel\b|replay|double[- ](?:spend|credit|refund|submit)|numeric|precision|negative (?:amount|quantity)|业务逻辑|状态机|竞态|重放`),
	// 强特征词 only: 泛词(upload/exposed/injection 单独出现)会与既有维度
	// 共现造成歧义, 回放实测反而降低单维归属。
	"injection":  regexp.MustCompile(`(?i)sql[- ]injection|\bsqli\b|command[- ]injection|\bxss\b|\bssti\b|template[- ]injection|注入`),
	"file":       regexp.MustCompile(`(?i)path[- ]traversal|\blfi\b|\brfi\b|\bssrf\b|directory[- ]traversal|上传绕过|路径遍历`),
	"disclosure": regexp.MustCompile(`(?i)information[- ]disclosure|sensitive[- ]data[- ](?:leak|exposure)|stack[- ]trace|debug[- ](?:page|endpoint)|信息泄露|敏感信息泄露`),
}

// 一个意图只能归属一个维度；同维度的同义词可以共现，多维混杂不填格。
func planObjectiveDimension(objective string) string {
	dim := ""
	for _, d := range cellDims {
		if planDimEvidence[d].MatchString(objective) {
			if dim != "" {
				return ""
			}
			dim = d
		}
	}
	return dim
}

type coverageInput struct {
	query, body any
	parsed      bool
	nonempty    bool
}

// 保留数字精度，同时把1/1.0等序列化差异归为同值；区别数字与字符串。
type coverageNumber string

func normalizeCoverageJSON(v any) any {
	switch v := v.(type) {
	case json.Number:
		literal := string(v)
		if len(literal) > 128 {
			return v
		}
		if i := strings.IndexAny(literal, "eE"); i >= 0 {
			exponent, err := strconv.Atoi(literal[i+1:])
			if err != nil || exponent > 1000 || exponent < -1000 {
				return v // 攻击输入可能有极大指数，保守原值比较，不放大内存
			}
		}
		if n, ok := new(big.Rat).SetString(literal); ok {
			return coverageNumber(n.RatString())
		}
	case map[string]any:
		for k, value := range v {
			v[k] = normalizeCoverageJSON(value)
		}
	case []any:
		for i, value := range v {
			v[i] = normalizeCoverageJSON(value)
		}
	}
	return v
}

// 无Content-Type留痕：只认完整JSON容器、显式key=value form或合法query。
// 空{} / []不提供篡改字段；原始/不可解析body仍可用于相同输入的对照比较。
func requestCoverageInput(r coverageRequest) coverageInput {
	in := coverageInput{parsed: true}
	u, err := url.Parse(r.URL)
	if err != nil {
		return coverageInput{parsed: false}
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		in.query, in.parsed = u.RawQuery, false
	} else {
		in.query = q
		for name := range q {
			if name == "" {
				in.parsed = false
			} else {
				in.nonempty = true
			}
		}
	}
	body := strings.TrimSpace(r.ReqBody)
	if body == "" {
		return in
	}
	in.body = body
	if json.Valid([]byte(body)) {
		var v any
		decoder := json.NewDecoder(strings.NewReader(body))
		decoder.UseNumber()
		if decoder.Decode(&v) == nil {
			switch v := v.(type) {
			case map[string]any:
				in.body = nil
				if len(v) > 0 {
					in.body, in.nonempty = normalizeCoverageJSON(v), true
				}
				return in
			case []any:
				in.body = nil
				if len(v) > 0 {
					in.body, in.nonempty = normalizeCoverageJSON(v), true
				}
				return in
			}
		}
	} else if !strings.HasPrefix(body, "{") && !strings.HasPrefix(body, "[") && strings.Contains(body, "=") {
		if form, err := url.ParseQuery(body); err == nil && len(form) > 0 {
			valid := true
			for name := range form {
				valid = valid && name != ""
			}
			if valid {
				in.body, in.nonempty = form, true
				return in
			}
		}
	}
	in.parsed = false
	return in
}

func sameCoverageInput(a, b coverageInput) bool {
	return reflect.DeepEqual(a.query, b.query) && reflect.DeepEqual(a.body, b.body)
}

// 对照必须是独立请求，成功2xx、同具体对象和方法，且认证上下文已知。
// authz只改变认证；tamper需要实际非空字段/值变化；logic需要实际重放或变化写。
func hasDimensionControl(requests []coverageRequest, testIndex int, dim string) bool {
	r := requests[testIndex]
	auth := strings.TrimSpace(r.AuthContext)
	// authz/disclosure 允许 GET(读越权/读泄露); injection/file 的 GET 型
	// (查询串注入、路径遍历)同样是真实攻击面, 但其对照必须是「输入真的变了」,
	// 由下面的 !sameInput 保证, 不会把普通浏览算成测试。
	// tamper/logic 仍必须是写方法。
	readCapable := dim == "authz" || dim == "disclosure" || dim == "injection" || dim == "file"
	if auth == "" || !readCapable && !writeCoverageMethod(r.Method) {
		return false
	}
	input := requestCoverageInput(r)
	for i, control := range requests {
		controlAuth := strings.TrimSpace(control.AuthContext)
		if i == testIndex || control.Status < 200 || control.Status >= 300 || controlAuth == "" || !sameCoverageObject(r, control) {
			continue
		}
		baseline := requestCoverageInput(control)
		sameInput := sameCoverageInput(input, baseline)
		switch dim {
		case "authz":
			if auth != controlAuth && sameInput {
				return true
			}
		case "tamper":
			if auth == controlAuth && input.parsed && baseline.parsed && input.nonempty && !sameInput {
				return true
			}
		case "logic":
			if auth == controlAuth && (sameInput || input.parsed && baseline.parsed && input.nonempty) {
				return true
			}
		case "injection", "file":
			// 注入/文件类: 同身份同对象下, 相对基线实际改变了输入
			// (payload 与正常值不同)才算一次有对照的尝试。
			// 只重复正常请求不是注入测试。
			if auth == controlAuth && input.parsed && baseline.parsed && input.nonempty && !sameInput {
				return true
			}
		case "disclosure":
			// 信息泄露: 同身份同对象的重复读取即可构成对照
			// (读响应本身就是证据), 但必须存在独立的第二次请求。
			if auth == controlAuth && sameInput {
				return true
			}
		}
	}
	return false
}

// refreshPlanCells: 完成非建模意图只提供单一维度，独立请求对照提供实际证据。
// tested仅表示维度相关尝试，不是安全结论；缺认证、单请求、混杂意图均pending。
// 按证据重算非gap格，可降回pending；missing-role gap永远不靠触达清掉。
func refreshPlanCells(p *testPlan, m *appModel, requests []coverageRequest) bool {
	if p == nil || m == nil {
		return false
	}
	changed := false
	for i := range p.Cells {
		c := &p.Cells[i]
		// missing-role gap 永不靠触达清掉(LLM 变不出凭据);
		// 但 budget-deferred 只是排期问题, 一旦真有对照证据就必须翻绿,
		// 否则实际测过的面会被永久记成缺口。
		if planDimEvidence[c.Dim] == nil {
			continue
		}
		if c.Status == "gap" && !strings.HasPrefix(c.Reason, "budget-deferred:") {
			continue
		}
		// 无证据时必须保留 budget-deferred 标注, 否则重算会把「预算没排到」
		// 擦成普通 pending, 缺口重新变成假全面。有证据才翻 tested。
		status, reason := "pending", ""
		if strings.HasPrefix(c.Reason, "budget-deferred:") {
			status, reason = c.Status, c.Reason
		}
		for _, mod := range m.Modules {
			if !strings.EqualFold(c.Module, mod.Name) || !moduleHasReachableRole(m, mod) {
				continue
			}
			for j, r := range requests {
				if planObjectiveDimension(r.Objective) != c.Dim || !plausibleCoverageResponse(r, c.Dim) {
					continue
				}
				for _, ep := range mod.Endpoints {
					method, path := splitModelEndpoint(ep)
					if requestMatchesEndpoint(r, method, path) && hasDimensionControl(requests, j, c.Dim) {
						status = "tested"
						reason = "dimension-specific test attempt with independent request/control evidence; not a safety verdict"
						break
					}
				}
				if status == "tested" {
					break
				}
			}
		}
		if c.Status != status || c.Reason != reason {
			c.Status, c.Reason = status, reason
			changed = true
		}
	}
	return changed
}

// refreshTestPlan: 模型热更新后重编译矩阵，按实际请求重算，不继承旧tested。
// 派生轮数重算(只升不降)。每轮 planner 决策前调用, 幂等。
func (s *Server) refreshTestPlan(ctx context.Context, taskID string) {
	m := s.loadAppModel(ctx, taskID)
	if m == nil {
		return
	}
	// ★ 第⑧项: 发现层确定性兜底 —— 前端引用了但 LLM 建模漏掉的面,
	// 用客观清单补进模型再编译矩阵。否则漏面 = 零派单 = 假全面
	// (run-A 漏 holdings → redeem 双花整条链从未被测)。
	changed := s.backfillModelModules(ctx, taskID, m)
	changed = s.promoteRolesByCredentials(ctx, taskID, m) || changed
	if changed {
		var complete bool
		_ = s.pool.QueryRow(ctx, `SELECT complete FROM app_models WHERE task_id=$1`, taskID).Scan(&complete)
		s.saveAppModel(ctx, taskID, m, complete)
	}
	var b budget
	var budgetB []byte
	if err := s.pool.QueryRow(ctx, `SELECT budget FROM tasks WHERE id=$1`, taskID).Scan(&budgetB); err == nil {
		_ = json.Unmarshal(budgetB, &b)
	}
	old := s.loadTestPlan(ctx, taskID)
	requests, err := s.loadCoverageRequests(ctx, taskID)
	if err != nil {
		requests = nil // 不能沿用旧tested掩盖证据读取失败
	}
	if fresh := recompileTestPlan(m, b, old, requests); fresh != nil {
		// ★ not-applicable(P0): 重编译会重建全部格, 声明必须在最后重新落上,
		// 否则每轮 refresh 都把不适用标注擦掉 → 缺口复活 → resume 秒停。
		applyPlanDispositions(fresh, s.activeDispositions(ctx, taskID))
		s.saveTestPlan(ctx, taskID, fresh)
	}
}

func recompileTestPlan(m *appModel, b budget, old *testPlan, requests []coverageRequest) *testPlan {
	fresh := compileTestPlan(m, b)
	if fresh == nil {
		return nil
	}
	if old != nil && fresh.DerivedRounds < old.DerivedRounds {
		fresh.DerivedRounds = old.DerivedRounds
	}
	// 只继承预算，不继承格状态或旧理由；真实证据可重建tested，凭据缺口仍gap。
	refreshPlanCells(fresh, m, requests)
	// ★ 预算延后标注必须在「预算最终确定 + 证据重算」之后:
	// 继承旧预算会抬高 DerivedRounds, 且已 tested 的格不该再被延后。
	workers := b.Workers
	if workers < 1 {
		workers = 1
	}
	markBudgetDeferredCells(fresh, b, workers)
	return fresh
}

// ---------- planner 消费 ----------

// planSituation: 测试矩阵渲染成 planner 段落 —— 未测格是派单方向,
// gap 格显式禁止浪费预算/报 negative。
func (s *Server) planSituation(ctx context.Context, taskID string) string {
	p := s.loadTestPlan(ctx, taskID)
	if p == nil || (len(p.Cells) == 0 && len(p.Gaps) == 0) {
		return ""
	}
	var pending, tested, gaps, na []string
	for _, c := range p.Cells {
		switch {
		case c.Status == "tested":
			tested = append(tested, c.Module+"/"+c.Dim)
		case strings.HasPrefix(c.Reason, "not-applicable:"):
			na = append(na, c.Module+"/"+c.Dim+" — "+strings.TrimPrefix(c.Reason, "not-applicable: "))
		case c.Status == "gap":
			gaps = append(gaps, c.Module+"/"+c.Dim)
		default:
			pending = append(pending, c.Module+"/"+c.Dim)
		}
	}
	var sb strings.Builder
	sb.WriteString("== COMPILED TEST PLAN (module × dimension matrix — the real scope derived from the application model) ==\n")
	sb.WriteString(fmt.Sprintf("Tested cells: %d/%d (dimension-related test attempts, NOT safety verdicts). Derived round budget: %d.\n", len(tested), len(p.Cells), p.DerivedRounds))
	if len(p.Gaps) > 0 {
		// ★ 遗留修复②: 已被事实链解决的缺口不再要求写进终态摘要 ——
		// 原始声明保留, 单列"已解决"供审, 不静默吞掉。
		corpus := s.factCorpus(ctx, taskID)
		var open, resolved []string
		for _, gap := range p.Gaps {
			if gapResolvedByFacts(gap, corpus) {
				resolved = append(resolved, gap)
			} else {
				open = append(open, gap)
			}
		}
		if len(open) > 0 {
			sb.WriteString("Explicit plan gaps (must remain in the final partial-coverage summary):\n")
			for _, gap := range open {
				sb.WriteString("  - " + gap + "\n")
			}
		}
		if len(resolved) > 0 {
			sb.WriteString("Resolved plan gaps (established facts closed these — do NOT re-list them as open gaps):\n")
			for _, gap := range resolved {
				sb.WriteString("  - " + gap + "\n")
			}
		}
	}
	if len(pending) > 0 {
		sb.WriteString("★ UNTESTED cells (dispatch intents against these BEFORE declaring done; spread across modules, do not deep-dive one module while others stay untested):\n")
		for i, c := range pending {
			if i >= 30 {
				sb.WriteString(fmt.Sprintf("  … and %d more\n", len(pending)-30))
				break
			}
			sb.WriteString("  - " + c + "\n")
		}
	}
	if len(gaps) > 0 {
		sb.WriteString("GAP cells (no reachable credentials — UNTESTABLE, do NOT burn rounds on them, do NOT report them as safe; list them as gaps in the final summary):\n")
		for i, c := range gaps {
			if i >= 12 {
				sb.WriteString(fmt.Sprintf("  … and %d more\n", len(gaps)-12))
				break
			}
			sb.WriteString("  - " + c + "\n")
		}
	}
	if len(na) > 0 {
		sb.WriteString("NOT-APPLICABLE cells (evidence-backed: the surface does NOT exist on this target — closed, NOT 'safe'; do NOT dispatch intents for them, and state them as not-applicable in the final summary):\n")
		for i, c := range na {
			if i >= 12 {
				sb.WriteString(fmt.Sprintf("  … and %d more\n", len(na)-12))
				break
			}
			sb.WriteString("  - " + c + "\n")
		}
	}
	return sb.String()
}

// planGaps: 未测格 + gap 格(扩展轮准入与 done-gate 用)。
// ★ 遗留修复②: 显式缺口文本对照 established facts 过滤已解决项 ——
// modeler 早期写的 "no admin session obtained" 在事实链建立 admin 会话后
// 不得继续卡 done-gate / 污染终态 partial 文案。原始 p.Gaps 保留可审,
// 过滤只发生在消费侧; 事实 invalidated 后缺口自动复活(每次现算)。
func (s *Server) planGaps(ctx context.Context, taskID string) []string {
	p := s.loadTestPlan(ctx, taskID)
	if p == nil {
		return nil
	}
	gaps := planCellGaps(p)
	return filterResolvedPlanGaps(gaps, s.factCorpus(ctx, taskID))
}

func planCellGaps(p *testPlan) []string {
	if p == nil {
		return nil
	}
	out := append([]string{}, p.Gaps...)
	for _, c := range p.Cells {
		if c.Status == "tested" {
			continue
		}
		// ★ not-applicable(P0): 凭真实流量证据声明"该面不存在"的格不再算缺口。
		// 不适用 ≠ 安全 —— 矩阵/报告仍如实呈现, 只是不再阻塞收敛(resume 秒停修复)。
		// 矛盾流量会让声明自动重开(见 activeDispositions), 不是永久后门。
		if strings.HasPrefix(c.Reason, "not-applicable:") {
			continue
		}
		out = append(out, c.Module+"/"+c.Dim)
	}
	return out
}

// ---------- 控制台 API ----------

// getTestPlan: GET /api/tasks/{id}/plan —— 编译产物可见可审。
func (s *Server) getTestPlan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p := s.loadTestPlan(r.Context(), id)
	if p == nil {
		writeJSON(w, 200, map[string]any{"has_plan": false})
		return
	}
	touched, untouched, gapMods := s.moduleCoverage(r.Context(), id)
	writeJSON(w, 200, map[string]any{
		"has_plan": true, "plan": p,
		"module_coverage": map[string]any{
			"touched": touched, "untouched": untouched, "gap": gapMods,
		},
	})
}
