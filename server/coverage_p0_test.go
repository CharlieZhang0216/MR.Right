package server

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

var coverageP0Objectives = map[string]string{
	"authz":  "Test cross-account authorization",
	"tamper": "Tamper writable fields",
	"logic":  "Test business logic replay",
}

func assertCoverageP0(t *testing.T, requests []coverageRequest, testedDim string) {
	t.Helper()
	m := p0Model()
	p := compileTestPlan(m, budget{MaxRounds: 3, Workers: 1})
	refreshPlanCells(p, m, requests)
	for _, dim := range cellDims {
		want := "pending"
		if dim == testedDim {
			want = "tested"
		}
		if got := p0CellStatus(p, dim); got != want {
			t.Fatalf("%s=%s, want %s; requests=%+v", dim, got, want, requests)
		}
	}
	if refreshPlanCells(p, m, requests) {
		t.Fatal("unchanged request evidence must refresh idempotently")
	}
}

func TestCoverageSingletonAndMixedIntentP0(t *testing.T) {
	for dim, objective := range coverageP0Objectives {
		t.Run("single-normal/"+dim, func(t *testing.T) {
			r := p0Request(objective)
			r.ReqBody = `{}`
			assertCoverageP0(t, []coverageRequest{r}, "")
		})
		t.Run("single-nonempty/"+dim, func(t *testing.T) {
			assertCoverageP0(t, []coverageRequest{p0Request(objective)}, "")
		})
	}
	for _, objective := range []string{
		"authz tamper logic",
		"authz logic",
		"tamper logic",
		"authz tamper business logic",
		"cross-account authorization and tamper fields",
		"tamper fields and replay",
		"IDOR and state machine",
		"越权 篡改 业务逻辑",
	} {
		t.Run(objective, func(t *testing.T) {
			r := p0Request(objective)
			// Both same-auth mutation and cross-auth controls are present: only
			// the ambiguous intent, not absent request evidence, prevents coverage.
			assertCoverageP0(t, []coverageRequest{p0Control(r, "authz"), p0Control(r, "tamper"), r}, "")
			r.ReqBody = `{}`
			assertCoverageP0(t, []coverageRequest{r}, "")
		})
	}
	for _, objective := range []string{"", "   ", "Explore orders", "Exercise POST approval"} {
		r := p0Request(objective)
		assertCoverageP0(t, []coverageRequest{p0Control(r, "tamper"), r}, "")
	}
	if got := planObjectiveDimension("authz IDOR cross-account authorization 越权"); got != "authz" {
		t.Fatalf("same-dimension synonyms must not be treated as mixed intent: %q", got)
	}
}

func TestCoverageIndependentKnownContextControlP0(t *testing.T) {
	cases := []struct {
		name string
		edit func(*coverageRequest, *coverageRequest)
	}{
		{"missing-test-auth", func(r, c *coverageRequest) { r.AuthContext = "" }},
		{"missing-control-auth", func(r, c *coverageRequest) { c.AuthContext = "" }},
		{"both-missing-auth", func(r, c *coverageRequest) { r.AuthContext, c.AuthContext = "", "" }},
		{"whitespace-auth", func(r, c *coverageRequest) { r.AuthContext = " \t" }},
		{"denied-test", func(r, c *coverageRequest) { r.Denied = true }},
		{"404-test", func(r, c *coverageRequest) { r.Status = 404 }},
		{"405-test", func(r, c *coverageRequest) { r.Status = 405 }},
		{"redirect-test", func(r, c *coverageRequest) { r.Status = 302 }},
		{"failed-test", func(r, c *coverageRequest) { r.Status = 500 }},
		{"zero-status-test", func(r, c *coverageRequest) { r.Status = 0 }},
		{"placeholder-test", func(r, c *coverageRequest) { r.URL = "http://example.test/api/orders/None/approve" }},
		{"unexpanded-template-test", func(r, c *coverageRequest) { r.URL = "http://example.test/api/orders/{id}/approve" }},
		{"unattributed-test", func(r, c *coverageRequest) { r.Objective = "" }},
		{"unattributed-both", func(r, c *coverageRequest) { r.Objective, c.Objective = "", "" }},
		{"different-object", func(r, c *coverageRequest) { c.URL = "http://example.test/api/orders/12346/approve" }},
		{"different-origin", func(r, c *coverageRequest) { c.URL = "http://other.test/api/orders/12345/approve" }},
		{"different-scheme", func(r, c *coverageRequest) { c.URL = "https://example.test/api/orders/12345/approve" }},
		{"different-action", func(r, c *coverageRequest) { c.URL = "http://example.test/api/orders/12345/cancel" }},
		{"different-method", func(r, c *coverageRequest) { c.Method = "PUT" }},
		{"placeholder-control", func(r, c *coverageRequest) { c.URL = "http://example.test/api/orders/None/approve" }},
		{"denied-control", func(r, c *coverageRequest) { c.Denied = true }},
		{"404-control", func(r, c *coverageRequest) { c.Status = 404 }},
		{"405-control", func(r, c *coverageRequest) { c.Status = 405 }},
		{"redirect-control", func(r, c *coverageRequest) { c.Status = 302 }},
		{"failed-control", func(r, c *coverageRequest) { c.Status = 500 }},
		{"negative-controls-only", func(r, c *coverageRequest) { r.Status, c.Status = 422, 422 }},
		{"CONNECT-only", func(r, c *coverageRequest) {
			r.URL, c.URL = "example.test:443", "example.test:443"
			r.AuthContext, c.AuthContext = "", ""
		}},
	}
	for dim, objective := range coverageP0Objectives {
		for _, tc := range cases {
			t.Run(dim+"/"+tc.name, func(t *testing.T) {
				r := p0Request(objective)
				c := p0Control(r, dim)
				tc.edit(&r, &c)
				assertCoverageP0(t, []coverageRequest{c, r}, "")
			})
		}
		t.Run(dim+"/valid-modeling-control", func(t *testing.T) {
			requests := p0DimensionRequests(dim, objective)
			if requests[0].Objective != "" || len(requests) < 2 {
				t.Fatal("control must be an independent request with no test attribution")
			}
			assertCoverageP0(t, requests, dim)
		})
	}
}

func TestCoverageAuthzActualAuthenticationContrastP0(t *testing.T) {
	for _, status := range []int{200, 401, 403} {
		r := p0Request("authz IDOR cross-account authorization")
		r.Status, r.RespBody = status, `{"error":"forbidden"}`
		c := p0Control(r, "authz")
		assertCoverageP0(t, []coverageRequest{c, r}, "authz")
		c.AuthContext = r.AuthContext
		assertCoverageP0(t, []coverageRequest{c, r}, "")
	}
	r := p0Request("authz")
	r.Method, r.URL, r.ReqBody = "GET", "http://example.test/api/orders/12345", ""
	c := p0Control(r, "authz")
	r.Status, r.RespBody, r.AuthContext = 403, `{"error":"forbidden"}`, "synthetic:anonymous"
	assertCoverageP0(t, []coverageRequest{c, r}, "authz")

	for _, edit := range []func(*coverageRequest){
		func(c *coverageRequest) { c.ReqBody = `{"amount":2}` },
		func(c *coverageRequest) { c.URL += "?owner=other" },
	} {
		r := p0Request("authz")
		c := p0Control(r, "authz")
		edit(&c)
		assertCoverageP0(t, []coverageRequest{c, r}, "")
	}
	r = p0Request("authz")
	r.URL += "?a=1&b=2"
	r.ReqBody = `{"amount":1,"nested":{"x":2}}`
	c = p0Control(r, "authz")
	c.URL = "http://example.test/api/orders/12345/approve?b=2&a=1"
	c.ReqBody = ` {"nested":{"x":2.0},"amount":1e0} `
	assertCoverageP0(t, []coverageRequest{c, r}, "authz")
}

func TestCoverageTamperRealParsedMutationP0(t *testing.T) {
	cases := []struct {
		name, testBody, controlBody, testQuery, controlQuery string
		want                                                 bool
	}{
		{"json-value", `{"amount":-1}`, `{"amount":1}`, "", "", true},
		{"json-field-added", `{"amount":1,"owner":"other"}`, `{"amount":1}`, "", "", true},
		{"json-field-removed", `{"amount":1}`, `{"amount":1,"owner":"self"}`, "", "", true},
		{"json-default-control", `{"owner":"other"}`, `{}`, "", "", true},
		{"json-nested", `{"nested":{"amount":-1}}`, `{"nested":{"amount":1}}`, "", "", true},
		{"json-array-value", `[1,-1]`, `[1,1]`, "", "", true},
		{"json-number-type", `{"amount":"1"}`, `{"amount":1}`, "", "", true},
		{"large-number-difference", `{"amount":9007199254740993}`, `{"amount":9007199254740992}`, "", "", true},
		{"large-exponent-bounded", `{"amount":1e999999999}`, `{"amount":1}`, "", "", true},
		{"form-value", "amount=-1&scene=normal", "amount=1&scene=normal", "", "", true},
		{"query-value", "", "", "?amount=-1", "?amount=1", true},
		{"query-with-empty-json", `{}`, `{}`, "?amount=-1", "?amount=1", true},
		{"unchanged-query-empty-body-format", `{}`, "", "?amount=1", "?amount=1", false},
		{"unchanged-query-empty-container-format", `{}`, `[]`, "?amount=1", "?amount=1", false},
		{"json-unchanged", `{"amount":1}`, `{"amount":1}`, "", "", false},
		{"json-order-only", `{"amount":1,"x":2}`, ` {"x":2,"amount":1} `, "", "", false},
		{"json-number-format-only", `{"amount":1e0}`, `{"amount":1.0}`, "", "", false},
		{"form-order-only", "amount=1&scene=normal", "scene=normal&amount=1", "", "", false},
		{"query-order-only", "", "", "?a=1&b=2", "?b=2&a=1", false},
		{"query-encoding-only", "", "", "?name=a+b", "?name=a%20b", false},
		{"empty-json-test", `{}`, `{"amount":1}`, "", "", false},
		{"empty-json-both", `{}`, `{}`, "", "", false},
		{"empty-array-test", `[]`, `[1]`, "", "", false},
		{"empty-body", "", `{"amount":1}`, "", "", false},
		{"bare-query", "", "", "?", "", false},
		{"opaque-body", "changed fields", "normal fields", "", "", false},
		{"json-scalar", `-1`, `1`, "", "", false},
		{"invalid-json", `{"amount":`, `{"amount":1}`, "", "", false},
		{"invalid-json-equals", `{"amount":"a=b"`, `{"amount":1}`, "", "", false},
		{"json-trailing-data", `{"amount":-1}{}`, `{"amount":1}`, "", "", false},
		{"invalid-form", "amount=%zz", "amount=1", "", "", false},
		{"empty-form-name", "=-1", "amount=1", "", "", false},
		{"invalid-query", "", "", "?amount=%zz", "?amount=1", false},
		{"empty-query-name", "", "", "?=-1", "?amount=1", false},
		{"opaque-control", `{"amount":-1}`, "not parseable", "", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := p0Request("tamper fields")
			c := p0Control(r, "tamper")
			r.ReqBody, c.ReqBody = tc.testBody, tc.controlBody
			r.URL, c.URL = r.URL+tc.testQuery, c.URL+tc.controlQuery
			want := ""
			if tc.want {
				want = "tamper"
			}
			assertCoverageP0(t, []coverageRequest{c, r}, want)
		})
	}
	r := p0Request("tamper")
	c := p0Control(r, "tamper")
	c.AuthContext = "synthetic:bob"
	assertCoverageP0(t, []coverageRequest{c, r}, "")
	r.Method, c.Method = "GET", "GET"
	r.URL, c.URL = "http://example.test/api/orders/12345", "http://example.test/api/orders/12345"
	c.AuthContext = r.AuthContext
	assertCoverageP0(t, []coverageRequest{c, r}, "")
}

func TestCoverageLogicActualRepeatedOrChangedWriteP0(t *testing.T) {
	for _, status := range []int{200, 409, 422} {
		for _, repeated := range []bool{true, false} {
			r := p0Request("business logic replay")
			c := p0Control(r, "logic")
			r.Status, r.RespBody = status, `{"error":"invalid state"}`
			if repeated {
				r.ReqBody, c.ReqBody = `{}`, `{}` // two actual identical writes, not an objective claim
			}
			assertCoverageP0(t, []coverageRequest{c, r}, "logic")
		}
	}
	r := p0Request("business logic replay")
	c := p0Control(r, "logic")
	r.ReqBody, c.ReqBody = "", ""
	assertCoverageP0(t, []coverageRequest{c, r}, "logic")
	c.AuthContext = "synthetic:bob"
	assertCoverageP0(t, []coverageRequest{c, r}, "")
	c.AuthContext = r.AuthContext
	r.Method, c.Method = "GET", "GET"
	r.URL, c.URL = "http://example.test/api/orders/12345", "http://example.test/api/orders/12345"
	assertCoverageP0(t, []coverageRequest{c, r}, "")
}

func TestCoverageActionEachDeclaredMethodP0(t *testing.T) {
	path := "/api/orders/{id}/approve"
	m := p0Model()
	m.Modules[0].Endpoints = []string{"GET " + path, "POST " + path, "PUT " + path}
	var requests []coverageRequest
	for i, method := range []string{"GET", "POST", "PUT"} {
		gaps := actionCoverageGaps([]string{path, path}, m, requests)
		if len(gaps) != 3-i {
			t.Fatalf("method gaps collapsed: %v", gaps)
		}
		for _, remaining := range []string{"GET", "POST", "PUT"}[i:] {
			found := false
			for _, gap := range gaps {
				found = found || strings.HasPrefix(gap, remaining+" "+path+" ")
			}
			if !found {
				t.Fatalf("missing %s-specific gap: %v", remaining, gaps)
			}
		}
		r := p0Request("Exercise approval action")
		r.Method = method
		c := r
		c.Objective = ""
		requests = append(requests, c, r)
	}
	if gaps := actionCoverageGaps([]string{path}, m, requests); len(gaps) != 0 {
		t.Fatalf("each declared method was tested: %v", gaps)
	}
	get := p0Request("Exercise approval action")
	get.Method = "GET"
	if gaps := actionCoverageGaps([]string{"POST " + path}, m, []coverageRequest{get}); len(gaps) != 1 || !strings.HasPrefix(gaps[0], "POST ") {
		t.Fatalf("explicit POST was cleared by GET: %v", gaps)
	}
	post := p0Request("Exercise approval action")
	if gaps := actionCoverageGaps([]string{path, "PUT " + path}, nil, []coverageRequest{post}); len(gaps) != 1 || !strings.HasPrefix(gaps[0], "PUT ") {
		t.Fatalf("path-only write improperly cleared a different declared method: %v", gaps)
	}
}

func TestCoverageActionCompletedIntentAndPositiveControlP0(t *testing.T) {
	path := "/api/orders/{id}/approve"
	for _, objective := range []string{"", "   "} {
		r := p0Request(objective) // loader emits empty for modeling/failed/pending/unassigned
		if gaps := actionCoverageGaps([]string{path}, p0Model(), []coverageRequest{r}); len(gaps) != 1 {
			t.Fatalf("unattributed 2xx cleared action: %v", gaps)
		}
	}
	r := p0Request("Exercise approval action")
	r.Status, r.RespBody = 409, `{"error":"invalid state"}`
	if gaps := actionCoverageGaps([]string{path}, p0Model(), []coverageRequest{r}); len(gaps) != 1 {
		t.Fatal("negative attempt alone must retain action gap")
	}
	c := p0Control(r, "logic")
	if gaps := actionCoverageGaps([]string{path}, p0Model(), []coverageRequest{c, r}); len(gaps) != 0 {
		t.Fatalf("completed negative action plus independent normal control should count: %v", gaps)
	}
	for _, edit := range []func(*coverageRequest){
		func(c *coverageRequest) { c.URL = "http://example.test/api/orders/12346/approve" },
		func(c *coverageRequest) { c.Method = "GET" },
		func(c *coverageRequest) { c.Denied = true },
		func(c *coverageRequest) { c.Status = 404 },
		func(c *coverageRequest) { c.Status = 405 },
	} {
		bad := c
		edit(&bad)
		if gaps := actionCoverageGaps([]string{path}, p0Model(), []coverageRequest{bad, r}); len(gaps) != 1 {
			t.Fatalf("invalid normal control cleared negative action: %+v", bad)
		}
	}
	for _, status := range []int{0, 302, 404, 405, 500} {
		bad := r
		bad.Status = status
		if gaps := actionCoverageGaps([]string{path}, p0Model(), []coverageRequest{c, bad}); len(gaps) != 1 {
			t.Fatalf("status %d cleared action using unrelated unattributed success", status)
		}
	}
	for _, object := range []string{"None", "null", "undefined", "placeholder", "{id}", ":id", "%4eone"} {
		bad := r
		bad.URL = "http://example.test/api/orders/" + object + "/approve"
		if gaps := actionCoverageGaps([]string{path}, p0Model(), []coverageRequest{c, bad}); len(gaps) != 1 {
			t.Fatalf("placeholder %s cleared action", object)
		}
	}
}

func TestCoveragePlanRecompileDiscardsOldTestedP0(t *testing.T) {
	m := p0Model()
	old := compileTestPlan(m, budget{MaxRounds: 3, Workers: 1})
	old.DerivedRounds = 20
	for i := range old.Cells {
		old.Cells[i].Status, old.Cells[i].Reason = "tested", "legacy module touched"
	}
	for _, requests := range [][]coverageRequest{
		nil,
		{p0Request("authz tamper business logic")},
		func() []coverageRequest {
			requests := p0DimensionRequests("tamper", "tamper")
			for i := range requests {
				requests[i].AuthContext = ""
			}
			return requests
		}(),
	} {
		fresh := recompileTestPlan(m, budget{MaxRounds: 3, Workers: 1}, old, requests)
		if fresh.DerivedRounds != 20 || len(planCellGaps(fresh)) != len(cellDims) {
			t.Fatalf("legacy tested leaked into recomputed plan or budget lost: %+v", fresh)
		}
		for _, cell := range fresh.Cells {
			if cell.Status != "pending" || cell.Reason != "" {
				t.Fatalf("old state/reason inherited: %+v", cell)
			}
		}
	}
	requests := p0DimensionRequests("tamper", "tamper")
	fresh := recompileTestPlan(m, budget{MaxRounds: 3, Workers: 1}, old, requests)
	if p0CellStatus(fresh, "tamper") != "tested" || len(planCellGaps(fresh)) != len(cellDims)-1 || !strings.Contains(fresh.Cells[1].Reason, "not a safety verdict") {
		t.Fatalf("real evidence must rebuild only its attempted dimension: %+v", fresh)
	}
	if !refreshPlanCells(fresh, m, nil) || p0CellStatus(fresh, "tamper") != "pending" {
		t.Fatal("coverage refresh must also revoke unsupported stale tested")
	}
	m.Modules[0].Roles = []string{"missing-admin"}
	fresh = recompileTestPlan(m, budget{MaxRounds: 3, Workers: 1}, old, requests)
	for _, cell := range fresh.Cells {
		if cell.Status != "gap" {
			t.Fatalf("old tested overrode new missing-role gap: %+v", cell)
		}
	}
	if old.Cells[0].Status != "tested" {
		t.Fatal("recompilation must not mutate previous plan")
	}
}

func TestCoverageExplicitPlanGapsVetoDoneP0(t *testing.T) {
	for _, cells := range [][]planCell{nil, {{Module: "orders", Dim: "authz", Status: "tested"}}} {
		p := &testPlan{Cells: cells, Gaps: []string{"missing independent auth evidence", "external role unavailable"}}
		if got := planCellGaps(p); !reflect.DeepEqual(got, p.Gaps) {
			t.Fatalf("explicit gaps absent when cells were tested: %v", got)
		}
		got := planCellGaps(p)
		got[0] = "changed"
		if p.Gaps[0] == "changed" {
			t.Fatal("returned gaps must not alias persistent plan gaps")
		}
		calls := 0
		status, result := runPlannerRounds(context.Background(), 1, 3, 0, 3, plannerRoundOps{
			refresh: func() int { return 3 },
			gaps:    func() []string { return planCellGaps(p) },
			decide: func(int, int, string) (*plannerDecision, error) {
				calls++
				return &plannerDecision{done: true, summary: "everything safe"}, nil
			},
			execute: func(int, *plannerDecision) error { t.Fatal("done decision must not execute"); return nil },
		})
		if status != "stopped" || calls != 2 || !strings.Contains(result, p.Gaps[0]) || strings.Contains(result, "everything safe") {
			t.Fatalf("explicit plan gap escaped done veto: %s %s calls=%d", status, result, calls)
		}
	}
	p := &testPlan{Gaps: []string{"explicit"}, Cells: []planCell{
		{Module: "orders", Dim: "authz", Status: "tested"},
		{Module: "orders", Dim: "tamper", Status: "pending"},
		{Module: "orders", Dim: "logic", Status: "gap"},
	}}
	if got := planCellGaps(p); !reflect.DeepEqual(got, []string{"explicit", "orders/tamper", "orders/logic"}) {
		t.Fatalf("explicit and cell gaps must both survive: %v", got)
	}
}
