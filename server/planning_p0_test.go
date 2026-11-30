package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func p0Model() *appModel {
	return &appModel{
		Roles: []modelRole{{Name: "user", Access: "reachable", Credentials: "alice:secret"}},
		Modules: []modelModule{{Name: "orders", BasePath: "/api/orders", Roles: []string{"user"}, Endpoints: []string{
			"GET /api/orders", "GET /api/orders/{id}", "POST /api/orders/{id}/approve",
		}}},
	}
}

func p0Request(objective string) coverageRequest {
	return coverageRequest{Method: "POST", URL: "http://example.test/api/orders/12345/approve", Status: 200, ReqBody: `{"amount":-1}`, RespBody: `{"ok":true}`, Objective: objective, AuthContext: "synthetic:alice"}
}

func p0Control(r coverageRequest, dim string) coverageRequest {
	control := r
	control.Objective, control.Status, control.RespBody = "", 200, `{"ok":true}`
	switch dim {
	case "authz":
		control.AuthContext = "synthetic:bob"
	case "disclosure":
		// 泄露类对照是「同身份同对象的独立第二次读取」, 输入不变。
	default:
		// tamper/logic/injection/file: 基线是正常值, 测试请求是异常值。
		control.ReqBody = `{"amount":1}`
	}
	return control
}

func p0DimensionRequests(dim, objective string) []coverageRequest {
	r := p0Request(objective)
	return []coverageRequest{p0Control(r, dim), r}
}

func p0CellStatus(p *testPlan, dim string) string {
	for _, c := range p.Cells {
		if c.Module == "orders" && c.Dim == dim {
			return c.Status
		}
	}
	return "absent"
}

func TestPlannerCompletionGateP0(t *testing.T) {
	for _, done := range []bool{true, false} {
		for _, gap := range []string{"orders/tamper", "surface:/api/orders/{id}/approve", "missing-role:admin"} {
			name := gap
			if done {
				name += "/done"
			} else {
				name += "/empty"
			}
			t.Run(name, func(t *testing.T) {
				calls, checks := 0, 0
				status, result := runPlannerRounds(context.Background(), 1, 3, 2, 5, plannerRoundOps{
					refresh: func() int { return 3 },
					gaps:    func() []string { checks++; return []string{gap} },
					decide: func(round, limit int, notice string) (*plannerDecision, error) {
						calls++
						if calls == 2 && !strings.Contains(notice, gap) {
							t.Fatal("missing deterministic veto in follow-up planning")
						}
						return &plannerDecision{done: done, summary: "all coverage completed"}, nil
					},
					execute: func(int, *plannerDecision) error { t.Fatal("empty/done should not execute"); return nil },
				})
				if status != "stopped" || !strings.Contains(result, "partial coverage") || !strings.Contains(result, gap) || strings.Contains(result, "all coverage completed") {
					t.Fatalf("false completion: %s %s", status, result)
				}
				if calls != 2 || checks < 2 {
					t.Fatalf("veto must be checked with one bounded replan, calls=%d checks=%d", calls, checks)
				}
			})
		}
	}
}

func TestPlannerNormalClosureP0(t *testing.T) {
	for _, done := range []bool{true, false} {
		calls := 0
		status, result := runPlannerRounds(context.Background(), 1, 3, 0, 3, plannerRoundOps{
			refresh: func() int { return 3 }, gaps: func() []string { return nil },
			decide: func(int, int, string) (*plannerDecision, error) {
				calls++
				return &plannerDecision{done: done, summary: "verified completion"}, nil
			},
			execute: func(int, *plannerDecision) error { t.Fatal("no work expected"); return nil },
		})
		if status != "done" || result != "verified completion" || calls != 1 {
			t.Fatalf("closed coverage should converge normally: %s %s calls=%d", status, result, calls)
		}
	}
}

func TestPlannerVetoThenRealWorkP0(t *testing.T) {
	gaps := []string{"orders/logic"}
	calls, executed := 0, 0
	status, _ := runPlannerRounds(context.Background(), 1, 3, 0, 3, plannerRoundOps{
		refresh: func() int { return 3 }, gaps: func() []string { return gaps },
		decide: func(int, int, string) (*plannerDecision, error) {
			calls++
			if calls == 2 {
				return &plannerDecision{intents: []plannerIntent{{Objective: "business logic", Target: "example.test"}}}, nil
			}
			return &plannerDecision{done: true}, nil
		},
		execute: func(int, *plannerDecision) error { executed++; gaps = nil; return nil },
	})
	if status != "done" || calls != 3 || executed != 1 {
		t.Fatalf("valid follow-up work should recover: status=%s calls=%d executed=%d", status, calls, executed)
	}
}

func TestPlannerBudgetBoundAndFinalEvidenceP0(t *testing.T) {
	for _, closeOnLast := range []bool{false, true} {
		calls, refreshes := 0, 0
		gaps := []string{"orders/logic"}
		status, result := runPlannerRounds(context.Background(), 1, 1, 1, 4, plannerRoundOps{
			refresh: func() int { refreshes++; return refreshes * 100 }, // 不断抬高派生值也不能突破天花板
			gaps:    func() []string { return gaps },
			decide: func(round, limit int, notice string) (*plannerDecision, error) {
				calls++
				if limit > 4 {
					t.Fatal("budget ceiling increased")
				}
				return &plannerDecision{intents: []plannerIntent{{Objective: "logic", Target: "example.test"}}}, nil
			},
			execute: func(round int, _ *plannerDecision) error {
				if closeOnLast && round == 4 {
					gaps = nil
				}
				return nil
			},
		})
		if calls != 4 || refreshes != 5 {
			t.Fatalf("rounds must remain bounded and final evidence refreshed: calls=%d refresh=%d", calls, refreshes)
		}
		if closeOnLast && status != "done" || !closeOnLast && (status != "stopped" || !strings.Contains(result, "partial coverage: budget exhausted")) {
			t.Fatalf("wrong budget outcome: close=%v %s %s", closeOnLast, status, result)
		}
	}
}

func TestPlannerNoRoundsAndCancellationP0(t *testing.T) {
	ops := plannerRoundOps{
		refresh: func() int { return 1 }, gaps: func() []string { return []string{"missing-role:admin"} },
		decide:  func(int, int, string) (*plannerDecision, error) { t.Fatal("no planning budget"); return nil, nil },
		execute: func(int, *plannerDecision) error { t.Fatal("no execution budget"); return nil },
	}
	status, result := runPlannerRounds(context.Background(), 3, 1, 0, 1, ops)
	if status != "stopped" || !strings.Contains(result, "missing-role:admin") {
		t.Fatalf("exhausted resumed task must retain gap: %s %s", status, result)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if status, result := runPlannerRounds(ctx, 1, 1, 0, 1, ops); status != "" || result != "" {
		t.Fatalf("cancellation must not overwrite stop status: %s %s", status, result)
	}
}

func TestPlanRequiresActualDimensionP0(t *testing.T) {
	for _, dim := range []string{"authz", "tamper", "logic"} {
		m := p0Model()
		p := compileTestPlan(m, budget{MaxRounds: 3, Workers: 1})
		objective := map[string]string{"authz": "Test cross-account authorization", "tamper": "Tamper writable fields", "logic": "Test out-of-order state machine"}[dim]
		if !refreshPlanCells(p, m, p0DimensionRequests(dim, objective)) {
			t.Fatalf("real %s test should clear its cell", dim)
		}
		for _, other := range cellDims {
			want := "pending"
			if other == dim {
				want = "tested"
			}
			if got := p0CellStatus(p, other); got != want {
				t.Fatalf("one %s request cleared %s: %s", dim, other, got)
			}
		}
		if refreshPlanCells(p, m, p0DimensionRequests(dim, objective)) {
			t.Fatal("status refresh must be idempotent")
		}
	}
}

func TestPlanShallowAndInvalidRequestsP0(t *testing.T) {
	cases := []struct {
		name string
		edit func(*coverageRequest)
	}{
		{"module-name-only", func(r *coverageRequest) { r.Objective = "Explore orders admin module" }},
		{"unattributed-or-modeling", func(r *coverageRequest) { r.Objective = "" }},
		{"GET-list-only", func(r *coverageRequest) { r.Method = "GET"; r.URL = "http://example.test/api/orders" }},
		{"wrong-GET", func(r *coverageRequest) { r.Method = "GET" }},
		{"wrong-PUT", func(r *coverageRequest) { r.Method = "PUT" }},
		{"404", func(r *coverageRequest) { r.Status = 404 }},
		{"405", func(r *coverageRequest) { r.Status = 405 }},
		{"500", func(r *coverageRequest) { r.Status = 500 }},
		{"status-zero", func(r *coverageRequest) { r.Status = 0 }},
		{"denied", func(r *coverageRequest) { r.Denied = true }},
		{"None", func(r *coverageRequest) { r.URL = "http://example.test/api/orders/None/approve" }},
		{"empty-tamper-body", func(r *coverageRequest) { r.ReqBody = "" }},
		{"unrelated-action", func(r *coverageRequest) { r.URL = "http://example.test/api/orders/12345/cancel" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := p0Model()
			p := compileTestPlan(m, budget{MaxRounds: 3, Workers: 1})
			r := p0Request("tamper fields")
			control := p0Control(r, "tamper")
			tc.edit(&r)
			if refreshPlanCells(p, m, []coverageRequest{control, r}) || p0CellStatus(p, "tamper") != "pending" {
				t.Fatalf("invalid request inflated coverage: %+v", r)
			}
		})
	}
}

func TestPlanNegativeNeedsPositiveControlP0(t *testing.T) {
	for _, tc := range []struct {
		dim, objective, body string
		status               int
	}{
		{"authz", "cross-account authorization", `{"error":"forbidden"}`, 403},
		{"tamper", "tamper amount", `{"error":"invalid amount"}`, 422},
		{"logic", "out-of-order state machine", `{"error":"invalid state"}`, 409},
		{"logic", "business logic", `{"error":"insufficient balance"}`, 403},
	} {
		m := p0Model()
		p := compileTestPlan(m, budget{MaxRounds: 3, Workers: 1})
		r := p0Request(tc.objective)
		r.Status, r.RespBody = tc.status, tc.body
		if !plausibleCoverageResponse(r, tc.dim) {
			t.Fatalf("real business/auth rejection must remain usable test evidence: %+v", tc)
		}
		if refreshPlanCells(p, m, []coverageRequest{r}) {
			t.Fatal("rejection without a testable control must remain pending")
		}
		for _, edit := range []func(*coverageRequest){
			func(c *coverageRequest) { c.Method = "GET" },
			func(c *coverageRequest) { c.Denied = true },
			func(c *coverageRequest) { c.URL = "http://example.test/api/orders/None/approve" },
		} {
			invalidControl := p0Control(r, tc.dim)
			edit(&invalidControl)
			if refreshPlanCells(p, m, []coverageRequest{r, invalidControl}) {
				t.Fatal("wrong-method/denied/placeholder control cannot prove testability")
			}
		}
		control := p0Control(r, tc.dim)
		if !refreshPlanCells(p, m, []coverageRequest{r, control}) || p0CellStatus(p, tc.dim) != "tested" {
			t.Fatalf("real 4xx + positive control should count for %s", tc.dim)
		}
	}
}

func TestPlanMissingRoleNeverClearedP0(t *testing.T) {
	m := p0Model()
	m.Modules[0].Roles = []string{"unknown-role"}
	p := compileTestPlan(m, budget{MaxRounds: 3, Workers: 1})
	var requests []coverageRequest
	for dim, objective := range map[string]string{
		"authz": "cross-account authorization", "tamper": "tamper fields", "logic": "business logic",
		"injection": "sql-injection probe", "file": "path-traversal probe", "disclosure": "information-disclosure probe",
	} {
		requests = append(requests, p0DimensionRequests(dim, objective)...)
	}
	if refreshPlanCells(p, m, requests) {
		t.Fatal("even independent dimension-specific controls cannot clear missing-role")
	}
	if len(planCellGaps(p)) != len(cellDims) {
		t.Fatal("gap cells must participate in completion gate")
	}
	for _, c := range p.Cells {
		if c.Status != "gap" {
			t.Fatalf("unknown role was treated as reachable: %+v", c)
		}
	}
	m.Roles = append(m.Roles, modelRole{Name: "unknown-role", Access: "reachable", Credentials: "staff:secret"})
	p = compileTestPlan(m, budget{MaxRounds: 3, Workers: 1})
	if !refreshPlanCells(p, m, requests) || len(planCellGaps(p)) != 0 {
		t.Fatal("real role and independent single-dimension evidence should permit normal closure")
	}
}

func TestActionEvidenceP0(t *testing.T) {
	candidate := "/api/orders/{id}/approve"
	cases := []struct {
		name string
		edit func(*coverageRequest)
	}{
		{"wrong-GET", func(r *coverageRequest) { r.Method = "GET" }},
		{"wrong-PUT", func(r *coverageRequest) { r.Method = "PUT" }},
		{"404", func(r *coverageRequest) { r.Status = 404 }},
		{"405", func(r *coverageRequest) { r.Status = 405 }},
		{"500", func(r *coverageRequest) { r.Status = 500 }},
		{"redirect", func(r *coverageRequest) { r.Status = 302 }},
		{"zero", func(r *coverageRequest) { r.Status = 0 }},
		{"denied", func(r *coverageRequest) { r.Denied = true }},
		{"auth-reject", func(r *coverageRequest) { r.Status = 403; r.RespBody = `{"error":"forbidden"}` }},
		{"business-reject-no-control", func(r *coverageRequest) { r.Status = 400; r.RespBody = `{"error":"invalid amount"}` }},
	}
	for _, literal := range []string{"None", "null", "undefined", "nil", "NaN", "placeholder", "{id}", ":id", "%4eone"} {
		value := literal
		cases = append(cases, struct {
			name string
			edit func(*coverageRequest)
		}{literal, func(r *coverageRequest) { r.URL = "http://example.test/api/orders/" + value + "/approve" }})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := p0Request("Exercise approval action")
			tc.edit(&r)
			if gaps := actionCoverageGaps([]string{candidate}, p0Model(), []coverageRequest{r}); len(gaps) != 1 {
				t.Fatalf("invalid request cleared action gap: %+v", r)
			}
		})
	}
	if gaps := actionCoverageGaps([]string{candidate}, p0Model(), []coverageRequest{p0Request("")}); len(gaps) != 1 {
		t.Fatal("unattributed/modeling/failed-intent POST 2xx must retain action gap")
	}
	attempt := p0Request("Exercise approval action")
	if gaps := actionCoverageGaps([]string{candidate}, p0Model(), []coverageRequest{p0Control(attempt, "logic"), attempt}); len(gaps) != 0 {
		t.Fatalf("completed valid POST must close action gap: %v", gaps)
	}
	read := coverageRequest{Method: "GET", URL: "http://example.test/api/reports/export", Status: 200, Objective: "Exercise export action", AuthContext: "synthetic:alice"}
	readControl := read
	readControl.Objective = ""
	if gaps := actionCoverageGaps([]string{"GET /api/reports/export"}, nil, []coverageRequest{readControl, read}); len(gaps) != 0 {
		t.Fatal("explicit GET export action should work")
	}
	if gaps := actionCoverageGaps([]string{candidate}, nil, []coverageRequest{{Method: "GET", URL: "http://example.test/api/orders/12345/approve", Status: 200, Objective: "Exercise approval action"}}); len(gaps) != 1 {
		t.Fatal("path-only action must not be covered by a shallow GET")
	}
}

func TestActionGapListNotTruncatedP0(t *testing.T) {
	var candidates []string
	for i := 1; i <= 70; i++ {
		candidates = append(candidates, "/api/family"+strings.Repeat("a", i)+"/confirm")
	}
	if gaps := actionCoverageGaps(candidates, nil, nil); len(gaps) != len(candidates) {
		t.Fatalf("hard action gaps must not be truncated: %d/%d", len(gaps), len(candidates))
	}
}

func TestPromoteBoundRolesP0(t *testing.T) {
	m := &appModel{Roles: []modelRole{
		{Name: "user", Access: "missing", Credentials: "unknown"},
		{Name: "admin", Access: "missing"},
		{Name: "auditor", Access: "missing", Credentials: "auditor:secret"},
		{Name: "anonymous", Access: "missing"},
	}, Modules: []modelModule{{Name: "staff", Roles: []string{"unknown-role"}}}}
	assets := []wbAsset{
		{Kind: "credential", Value: "root:secret"},
		{Kind: "credential", Value: "alice:secret", Meta: `{"role":"USER"}`},
		{Kind: "credential", Value: "None", Meta: `{"role":"admin"}`},
		{Kind: "credential", Value: "someone:secret", Meta: `{"role":"unmodeled"}`},
	}
	if !promoteBoundRoles(m, assets) {
		t.Fatal("bound credentials and anonymous should promote")
	}
	if m.Roles[0].Access != "reachable" || m.Roles[0].Credentials != "alice:secret" || m.Roles[1].Access != "missing" || m.Roles[2].Access != "reachable" || m.Roles[3].Access != "reachable" {
		t.Fatalf("incorrect role promotion: %+v", m.Roles)
	}
	missing := missingModelRoles(m)
	if len(missing) != 2 || missing[0] != "admin" || missing[1] != "unknown-role" {
		t.Fatalf("planner must request specific missing roles: %v", missing)
	}
	if promoteBoundRoles(m, assets) {
		t.Fatal("promotion must be idempotent")
	}
}

func TestUnboundCredentialDoesNotPromoteRolesP0(t *testing.T) {
	for _, meta := range []string{"", "admin", `{"role":"not-admin"}`, `{"role":"admin"}`} {
		m := &appModel{Roles: []modelRole{{Name: "admin", Access: "missing"}}}
		value := "ordinary:secret"
		if meta == `{"role":"admin"}` {
			value = "unknown credentials"
		}
		if promoteBoundRoles(m, []wbAsset{{Kind: "credential", Value: value, Meta: meta}}) || m.Roles[0].Access != "missing" {
			t.Fatalf("unbound/unusable credential promoted admin: meta=%s", meta)
		}
	}
}

func TestHarvestFrontendResourcesP0(t *testing.T) {
	body := `<a href="/graphql">More</a><form action="/orders/approve"></form><script>fetch('/notes/list')</script><a href="/api/new-surface">API</a><script src="/app.js"></script>`
	for _, path := range []string{"/", "/app.js", "/app.mjs", "/index.html"} {
		t.Run(path, func(t *testing.T) {
			m := &appModel{Roles: []modelRole{{Name: "user", Access: "reachable"}}}
			if !harvestModelTraffic(m, "GET", "http://example.test"+path, 200, body) {
				t.Fatal("frontend references never reached actual harvesting core")
			}
			if len(m.Modules) != 3 {
				t.Fatalf("frontend/API sources must not become static modules: %+v", m.Modules)
			}
			for _, mod := range m.Modules {
				if mod.Name != "graphql" && mod.Name != "orders" && mod.Name != "notes" {
					t.Fatalf("unexpected module: %+v", mod)
				}
			}
			if harvestModelTraffic(m, "GET", "http://example.test"+path, 200, body) {
				t.Fatal("repeat harvest should be idempotent")
			}
		})
	}
	for _, path := range []string{"/style.css", "/logo.png", "/font.woff2"} {
		m := &appModel{}
		if harvestModelTraffic(m, "GET", "http://example.test"+path, 200, body) || len(m.Modules) != 0 {
			t.Errorf("non-frontend static resource harvested: %s", path)
		}
	}
}

func TestHarvestExistingModuleEndpointPersistsP0(t *testing.T) {
	m := &appModel{Modules: []modelModule{{Name: "orders", BasePath: "/orders", Endpoints: []string{"GET /orders"}}}}
	if !harvestModelTraffic(m, "POST", "http://example.test/orders/12345/approve", 200, "") {
		t.Fatal("new endpoint must update existing module")
	}
	b, err := json.Marshal(m) // saveAppModel序列化数据；不访问DB
	if err != nil {
		t.Fatal(err)
	}
	var saved appModel
	if err := json.Unmarshal(b, &saved); err != nil {
		t.Fatal(err)
	}
	if len(saved.Modules) != 1 || !containsStr(saved.Modules[0].Endpoints, "POST /orders/{id}/approve") {
		t.Fatalf("range copy lost appended endpoint: %s", b)
	}
	if harvestModelTraffic(m, "POST", "http://example.test/orders/12345/approve", 200, "") {
		t.Fatal("endpoint append must be idempotent")
	}
	if harvestModelTraffic(m, "POST", "http://example.test/orders/None/approve", 200, "") {
		t.Fatal("placeholder object should not enter model")
	}
}

func TestRoleCredentialPlaceholdersP0(t *testing.T) {
	for _, value := range []string{"", "None", "unknown", "alice:None", "token=undefined", "alice:{password}", "obtained at runtime (see credential assets)"} {
		if usableRoleCredentials(value) {
			t.Errorf("unusable credential accepted: %q", value)
		}
	}
	for _, value := range []string{"alice:secret", "Bearer abcdef0123456789", "session_token=YWJjZA=="} {
		if !usableRoleCredentials(value) {
			t.Errorf("valid credential rejected: %q", value)
		}
	}
}

func TestPlannerExtensionClosedFrontierP0(t *testing.T) {
	gaps := []string{"orders/logic"}
	calls := 0
	status, _ := runPlannerRounds(context.Background(), 1, 1, 2, 3, plannerRoundOps{
		refresh: func() int { return 1 }, gaps: func() []string { return gaps },
		decide: func(int, int, string) (*plannerDecision, error) {
			calls++
			return &plannerDecision{intents: []plannerIntent{{Objective: "state machine", Target: "example.test"}}}, nil
		},
		execute: func(int, *plannerDecision) error { gaps = nil; return nil },
	})
	if status != "done" || calls != 1 {
		t.Fatalf("closed coverage should not burn extension rounds: status=%s calls=%d", status, calls)
	}
}

// ★ 2026-11-30 长思考模型空决策容错(P2-13)。
// v4-pro low 档偶发把全部输出额度花在 reasoning 上, content 为空 →
// askPlanner "returned no JSON"。旧行为一次空响应直接判任务 failed ——
// 冒烟实测: worker 已验证 critical RCE 并回写, 第二轮 planner 空响应把
// 整个任务打成 failed。空响应是瞬态异常, 不是任务失败:
//   - 单次空决策 → 有界重试(带确定性提醒), 重试成功则任务继续;
//   - 连续两次空决策 → 按预算耗尽口径收尾(stopped/partial), 已有发现保留;
//   - 非空错误(配置/网络硬失败)仍然立即 failed, 不吞错。
func TestPlannerEmptyDecisionRetriesThenRecovers(t *testing.T) {
	calls, executed := 0, 0
	status, _ := runPlannerRounds(context.Background(), 1, 1, 0, 1, plannerRoundOps{
		refresh: func() int { return 1 }, gaps: func() []string { return nil },
		decide: func(round, limit int, notice string) (*plannerDecision, error) {
			calls++
			if calls == 1 {
				return nil, fmt.Errorf("planner returned no JSON: ")
			}
			if calls == 2 { // 重试必须紧跟首次空响应, 且携带确定性提醒
				if !strings.Contains(notice, "empty") && !strings.Contains(notice, "previous response") {
					t.Fatalf("retry must carry an explicit empty-output notice, calls=%d round=%d notice=%q", calls, round, notice)
				}
			}
			return &plannerDecision{intents: []plannerIntent{{Objective: "verify rce", Target: "a.test"}}}, nil
		},
		execute: func(int, *plannerDecision) error { executed++; return nil },
	})
	// 1 轮预算: 空响应重试不烧轮次 → 恰好 2 次 decide + 1 次执行, 任务 done。
	if status != "done" || calls != 2 || executed != 1 {
		t.Fatalf("one empty decision must not kill the task or burn a round: status=%s calls=%d executed=%d", status, calls, executed)
	}
}

func TestPlannerRepeatedEmptyDecisionsDegradeNotFail(t *testing.T) {
	gaps := []string{"injection"}
	status, result := runPlannerRounds(context.Background(), 1, 3, 0, 3, plannerRoundOps{
		refresh: func() int { return 3 }, gaps: func() []string { return gaps },
		decide: func(int, int, string) (*plannerDecision, error) {
			return nil, fmt.Errorf("planner returned no JSON: ")
		},
		execute: func(int, *plannerDecision) error { t.Fatal("nothing to execute"); return nil },
	})
	if status != "stopped" || !strings.Contains(result, "partial coverage") || !strings.Contains(result, "injection") {
		t.Fatalf("repeated empty output must degrade to partial coverage, not failed: %s %s", status, result)
	}
}

func TestPlannerHardErrorStillFailsFast(t *testing.T) {
	calls := 0
	status, result := runPlannerRounds(context.Background(), 1, 3, 0, 3, plannerRoundOps{
		refresh: func() int { return 3 }, gaps: func() []string { return nil },
		decide: func(int, int, string) (*plannerDecision, error) {
			calls++
			return nil, fmt.Errorf("all llm profiles failed: pro-main(fatal): http 401")
		},
		execute: func(int, *plannerDecision) error { t.Fatal("no work"); return nil },
	})
	if status != "failed" || calls != 1 || !strings.Contains(result, "401") {
		t.Fatalf("hard errors must fail fast without retry: %s %s calls=%d", status, result, calls)
	}
}

// ★ P2-14: 截断决策容错(2026-11-30 demo-wealth 灰盒实测)。
// v4-pro 把 6000 输出额度花在 reasoning+长 reasoning 字段上, JSON 在字符串
// 中间被 max_tokens 拦腰截断 → "planner JSON invalid: unexpected end of JSON
// input"。这与空决策同属「输出额度瞬态异常」, 不是任务失败: 已验证发现必须
// 保留, 同轮有界重试一次(提醒压缩输出), 连续两次仍坏则降级 partial coverage。
func TestPlannerTruncatedDecisionRetriesThenRecovers(t *testing.T) {
	calls, executed := 0, 0
	status, _ := runPlannerRounds(context.Background(), 1, 1, 0, 1, plannerRoundOps{
		refresh: func() int { return 1 }, gaps: func() []string { return nil },
		decide: func(round, limit int, notice string) (*plannerDecision, error) {
			calls++
			if calls == 1 {
				return nil, fmt.Errorf(`planner JSON invalid: unexpected end of JSON input (raw={"done":false,"reasoning":"long...)`)
			}
			if calls == 2 {
				if !strings.Contains(notice, "truncated") && !strings.Contains(notice, "shorter") {
					t.Fatalf("retry must carry an explicit truncation notice, notice=%q", notice)
				}
			}
			return &plannerDecision{intents: []plannerIntent{{Objective: "verify idor", Target: "a.test"}}}, nil
		},
		execute: func(int, *plannerDecision) error { executed++; return nil },
	})
	if status != "done" || calls != 2 || executed != 1 {
		t.Fatalf("one truncated decision must not kill the task or burn a round: status=%s calls=%d executed=%d", status, calls, executed)
	}
}

func TestPlannerRepeatedTruncationDegradesNotFail(t *testing.T) {
	gaps := []string{"authz"}
	status, result := runPlannerRounds(context.Background(), 1, 3, 0, 3, plannerRoundOps{
		refresh: func() int { return 3 }, gaps: func() []string { return gaps },
		decide: func(int, int, string) (*plannerDecision, error) {
			return nil, fmt.Errorf("planner JSON invalid: unexpected end of JSON input (raw={\"done\":false)")
		},
		execute: func(int, *plannerDecision) error { t.Fatal("nothing to execute"); return nil },
	})
	if status != "stopped" || !strings.Contains(result, "partial coverage") || !strings.Contains(result, "authz") {
		t.Fatalf("repeated truncation must degrade to partial coverage, not failed: %s %s", status, result)
	}
}

// 非截断的格式坏(完整 JSON 但类型错)不重试 —— 重试同样结果, 立即 failed。
func TestPlannerMalformedNonTruncatedStillFailsFast(t *testing.T) {
	calls := 0
	status, _ := runPlannerRounds(context.Background(), 1, 3, 0, 3, plannerRoundOps{
		refresh: func() int { return 3 }, gaps: func() []string { return nil },
		decide: func(int, int, string) (*plannerDecision, error) {
			calls++
			return nil, fmt.Errorf(`planner JSON invalid: json: cannot unmarshal string into Go struct field .done of type bool (raw={"done":"yes"})`)
		},
		execute: func(int, *plannerDecision) error { t.Fatal("no work"); return nil },
	})
	if status != "failed" || calls != 1 {
		t.Fatalf("non-truncation malformed JSON must fail fast: %s calls=%d", status, calls)
	}
}
