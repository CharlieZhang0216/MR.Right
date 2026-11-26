package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 扩维必须每个维度都有确定性对照判据, 否则是永远 pending 的假格子。
func TestEveryCellDimHasControlBranch(t *testing.T) {
	for _, d := range cellDims {
		if planDimEvidence[d] == nil {
			t.Errorf("dim %q has no objective evidence pattern", d)
		}
	}
	// 每维造一对「测试 + 独立基线」请求, 必须能判定为有对照。
	mk := func(method, url, auth, body string) coverageRequest {
		return coverageRequest{Method: method, URL: url, Status: 200, AuthContext: auth, ReqBody: body}
	}
	for _, tc := range []struct {
		dim            string
		test, baseline coverageRequest
	}{
		{"authz", mk("GET", "http://t/api/orders/7", "hmac:B", ""), mk("GET", "http://t/api/orders/7", "hmac:A", "")},
		{"tamper", mk("POST", "http://t/api/orders", "hmac:A", `{"amount":999}`), mk("POST", "http://t/api/orders", "hmac:A", `{"amount":1}`)},
		{"logic", mk("POST", "http://t/api/redeem", "hmac:A", `{"amount":1}`), mk("POST", "http://t/api/redeem", "hmac:A", `{"amount":1}`)},
		{"injection", mk("POST", "http://t/api/search", "hmac:A", `{"q":"' OR 1=1--"}`), mk("POST", "http://t/api/search", "hmac:A", `{"q":"normal"}`)},
		{"file", mk("GET", "http://t/api/file?name=../../etc/passwd", "hmac:A", ""), mk("GET", "http://t/api/file?name=report.pdf", "hmac:A", "")},
		{"disclosure", mk("GET", "http://t/api/debug", "hmac:A", ""), mk("GET", "http://t/api/debug", "hmac:A", "")},
	} {
		reqs := []coverageRequest{tc.test, tc.baseline}
		if !hasDimensionControl(reqs, 0, tc.dim) {
			t.Errorf("dim %q: a genuine test+baseline pair must yield control evidence", tc.dim)
		}
	}
}

// GET 型注入/文件测试必须可取证(查询串注入、路径遍历是真实攻击面),
// 但 tamper/logic 仍必须是写方法, 不能把普通浏览算成测试。
func TestReadCapableDimsAreExplicit(t *testing.T) {
	get := coverageRequest{Method: "GET", URL: "http://t/api/x?a=1", Status: 200, AuthContext: "hmac:A"}
	base := coverageRequest{Method: "GET", URL: "http://t/api/x?a=2", Status: 200, AuthContext: "hmac:A"}
	reqs := []coverageRequest{get, base}
	for _, d := range []string{"tamper", "logic"} {
		if hasDimensionControl(reqs, 0, d) {
			t.Errorf("dim %q must require a write method; plain GET browsing is not a test", d)
		}
	}
	if !hasDimensionControl(reqs, 0, "injection") {
		t.Error("GET query injection with a changed input must count as a controlled attempt")
	}
}

// 单请求(无独立对照)不得算 tested —— 任何维度都不行。
func TestNoControlMeansNoTested(t *testing.T) {
	solo := []coverageRequest{{Method: "POST", URL: "http://t/api/x", Status: 200, AuthContext: "hmac:A", ReqBody: `{"a":1}`}}
	for _, d := range cellDims {
		if hasDimensionControl(solo, 0, d) {
			t.Errorf("dim %q: a single request without an independent baseline must not count", d)
		}
	}
}

// 预算不足必须诚实标注, 而不是留一堆假装能测的 pending 格。
func TestBudgetDeferredIsExplicit(t *testing.T) {
	m := &appModel{}
	for _, name := range []string{"orders", "payments", "holdings", "transfers", "admin", "profile", "uploads"} {
		m.Modules = append(m.Modules, modelModule{Name: name, BasePath: "/" + name,
			Endpoints: []string{"GET /" + name}, Roles: []string{"user"}})
	}
	m.Roles = []modelRole{{Name: "user", Access: "reachable", Credentials: "u:p"}}
	p := compileTestPlan(m, budget{MaxRounds: 4, Workers: 2})
	if p == nil {
		t.Fatal("plan must compile")
	}
	deferred := 0
	for _, c := range p.Cells {
		if strings.HasPrefix(c.Reason, "budget-deferred:") {
			deferred++
			if c.Status != "gap" {
				t.Errorf("deferred cell must be gap, got %q", c.Status)
			}
		}
	}
	if deferred == 0 {
		t.Fatal("7 modules x 6 dims under a 4-round budget must defer some cells explicitly")
	}
	// 核心维度优先保留: 被延后的不应全是核心维度。
	coreDeferred := 0
	for _, c := range p.Cells {
		if strings.HasPrefix(c.Reason, "budget-deferred:") {
			switch c.Dim {
			case "authz", "tamper", "logic":
				coreDeferred++
			}
		}
	}
	if coreDeferred == deferred {
		t.Error("core dimensions must be prioritized over extension dimensions")
	}
}

// 重算无证据时不得把 budget-deferred 擦成普通 pending —— 那会让
// 「预算根本没排到」重新伪装成「测了没结论」。
func TestBudgetDeferredSurvivesEvidenceFreeRefresh(t *testing.T) {
	m := &appModel{
		Modules: []modelModule{{Name: "orders", BasePath: "/orders",
			Endpoints: []string{"POST /orders"}, Roles: []string{"user"}}},
		Roles: []modelRole{{Name: "user", Access: "reachable", Credentials: "u:p"}},
	}
	p := &testPlan{Cells: []planCell{{Module: "orders", Dim: "injection", Status: "gap",
		Reason: "budget-deferred: round budget exhausted by higher-priority dimensions"}}}
	refreshPlanCells(p, m, nil)
	if p.Cells[0].Status != "gap" || !strings.HasPrefix(p.Cells[0].Reason, "budget-deferred:") {
		t.Errorf("evidence-free refresh erased the deferral: %+v", p.Cells[0])
	}
}

// 继承旧预算抬高 DerivedRounds 后, 延后标注必须按最终预算重算,
// 且已 tested 的格永不被延后。
func TestRecompileDefersAgainstFinalBudget(t *testing.T) {
	m := &appModel{Roles: []modelRole{{Name: "user", Access: "reachable", Credentials: "u:p"}}}
	for _, n := range []string{"orders", "payments", "holdings", "transfers", "profile", "uploads", "admin"} {
		m.Modules = append(m.Modules, modelModule{Name: n, BasePath: "/" + n,
			Endpoints: []string{"POST /" + n}, Roles: []string{"user"}})
	}
	old := compileTestPlan(m, budget{MaxRounds: 4, Workers: 2})
	old.DerivedRounds = 10
	fresh := recompileTestPlan(m, budget{MaxRounds: 4, Workers: 2}, old, nil)
	if fresh.DerivedRounds != 10 {
		t.Fatalf("inherited budget lost: %d", fresh.DerivedRounds)
	}
	deferred := 0
	for _, c := range fresh.Cells {
		if strings.HasPrefix(c.Reason, "budget-deferred:") {
			deferred++
		}
	}
	// 7 模块 × 6 维 = 42 格, 最终预算 10 轮 × 2 workers = 20 容量 → 必须有延后。
	if deferred == 0 {
		t.Fatalf("recompile must defer cells against the FINAL budget: %+v", fresh)
	}
}

// budget-deferred 只是排期问题: 真有对照证据时必须翻绿, 不能永久锁死。
// 而 missing-role gap 永远不靠触达清掉。
func TestBudgetDeferredClearsOnEvidenceButRoleGapDoesNot(t *testing.T) {
	m := &appModel{
		Modules: []modelModule{{Name: "orders", BasePath: "/orders",
			Endpoints: []string{"POST /orders"}, Roles: []string{"user"}}},
		Roles: []modelRole{{Name: "user", Access: "reachable", Credentials: "u:p"}},
	}
	objective := "test mass-assignment tamper on orders amount field"
	reqs := []coverageRequest{
		{Method: "POST", URL: "http://t/orders", Status: 200, AuthContext: "hmac:A", ReqBody: `{"amount":999}`, Objective: objective},
		{Method: "POST", URL: "http://t/orders", Status: 200, AuthContext: "hmac:A", ReqBody: `{"amount":1}`, Objective: objective},
	}
	deferred := &testPlan{Cells: []planCell{{Module: "orders", Dim: "tamper", Status: "gap",
		Reason: "budget-deferred: round budget exhausted by higher-priority dimensions"}}}
	refreshPlanCells(deferred, m, reqs)
	if deferred.Cells[0].Status != "tested" {
		t.Errorf("budget-deferred cell with real control evidence must turn tested, got %q (%s)",
			deferred.Cells[0].Status, deferred.Cells[0].Reason)
	}

	roleGap := &testPlan{Cells: []planCell{{Module: "orders", Dim: "tamper", Status: "gap",
		Reason: "no reachable role credentials for this module"}}}
	refreshPlanCells(roleGap, m, reqs)
	if roleGap.Cells[0].Status != "gap" {
		t.Error("missing-role gap must never be cleared by traffic")
	}
}

// ── 真实语料离线核对(opt-in, 通用工具, 非单靶机断言) ────────────────────
//
// 为什么需要: 合成夹具只能证明"逻辑分支存在", 证不了"真实规模下标注真的生效"。
// 实测过一次假绿: 单测全过, 但线上 78 格 0 条 budget-deferred —— 因为标注只在
// compileTestPlan 里做, 而每轮 planner 走 recompileTestPlan 会把它擦掉。
// 这个入口用导出的真实 app_model / budget / traffic 重跑同一条重编译路径,
// 核对「延后标注在最终预算下确实存在, 且与格子总数自洽」。
//
// 用法(数据来自任意任务, 不绑定某个靶机):
//
//	MRR_PLAN_RECHECK_DIR=/path/to/dir go test ./server -run TestRealCorpusPlanRecheck
//
// 目录需含: appmodel.json({"model":…}) / budget.json / requests.json(row_to_json 数组) /
// 可选 oldplan.json(继承预算用)。未设置则 Skip, 不影响常规门禁。
func TestRealCorpusPlanRecheck(t *testing.T) {
	dir := os.Getenv("MRR_PLAN_RECHECK_DIR")
	if dir == "" {
		t.Skip("optional real-corpus recheck: MRR_PLAN_RECHECK_DIR not set")
	}
	readJSON := func(name string, v any) bool {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return false
		}
		if err := json.Unmarshal(b, v); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return true
	}
	var wrap struct {
		Model appModel `json:"model"`
	}
	if !readJSON("appmodel.json", &wrap) {
		t.Fatal("appmodel.json required")
	}
	m := &wrap.Model
	var b budget
	if !readJSON("budget.json", &b) {
		t.Fatal("budget.json required")
	}
	var rows []struct {
		Method      string `json:"method"`
		URL         string `json:"url"`
		StatusCode  int    `json:"status_code"`
		Denied      bool   `json:"denied"`
		ReqBody     string `json:"req_body"`
		RespBody    string `json:"resp_body"`
		Objective   string `json:"objective"`
		AuthContext string `json:"auth_context"`
	}
	readJSON("requests.json", &rows)
	reqs := make([]coverageRequest, 0, len(rows))
	for _, r := range rows {
		reqs = append(reqs, coverageRequest{Method: r.Method, URL: r.URL, Status: r.StatusCode,
			Denied: r.Denied, ReqBody: r.ReqBody, RespBody: r.RespBody,
			Objective: r.Objective, AuthContext: r.AuthContext})
	}
	var old *testPlan
	var oldPlan testPlan
	if readJSON("oldplan.json", &oldPlan) {
		old = &oldPlan
	}

	fresh := recompileTestPlan(m, b, old, reqs)
	if fresh == nil {
		t.Fatal("recompile returned nil for a non-empty model")
	}
	workers := b.Workers
	if workers < 1 {
		workers = 1
	}
	capacity := fresh.DerivedRounds * workers
	var pending, tested, roleGap, deferred int
	for _, c := range fresh.Cells {
		switch {
		case c.Status == "tested":
			tested++
		case strings.HasPrefix(c.Reason, "budget-deferred:"):
			deferred++
		case c.Status == "gap":
			roleGap++
		default:
			pending++
		}
	}
	t.Logf("cells=%d derived=%d workers=%d capacity=%d | tested=%d pending=%d deferred=%d role-gap=%d",
		len(fresh.Cells), fresh.DerivedRounds, workers, capacity, tested, pending, deferred, roleGap)

	// 自洽性(与靶机无关): 排期内的格数不得超过容量。
	if schedulable := tested + pending; schedulable > capacity {
		t.Errorf("schedulable cells %d exceed capacity %d — deferral did not take effect", schedulable, capacity)
	}
	// 真实规模下若格数超容量, 必须出现显式延后标注, 而不是留一堆假 pending。
	if len(fresh.Cells)-roleGap > capacity && deferred == 0 {
		t.Errorf("%d testable cells vs capacity %d but zero budget-deferred marks", len(fresh.Cells)-roleGap, capacity)
	}
	// missing-role 缺口不得被延后标注覆盖掉原因。
	for _, c := range fresh.Cells {
		if c.Reason == "no reachable role credentials for this module" && c.Status != "gap" {
			t.Errorf("missing-role cell %s/%s lost gap status", c.Module, c.Dim)
		}
	}
}
