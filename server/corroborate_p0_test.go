package server

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"testing"
)

func p0Write(path, method string, code int, body, response string) writeOutcome {
	return writeOutcome{path: path, method: method, code: code, tokens: bodyValueTokens(body), reqBody: body, respBody: response}
}

// Source contract only: no database access. Inspect the actual traffic loader's
// Query call rather than merely finding an unrelated egress string in the file.
func TestLoadTrafficEvidence_P0EgressQueryContract(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "corroborate.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	checked := false
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "loadTrafficEvidence" {
			continue
		}
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok || len(call.Args) < 2 {
				return true
			}
			selector, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || selector.Sel.Name != "Query" {
				return true
			}
			literal, ok := call.Args[1].(*ast.BasicLit)
			if !ok || literal.Kind != token.STRING {
				t.Fatal("expected the actual traffic query string")
			}
			sql, err := strconv.Unquote(literal.Value)
			if err != nil {
				t.Fatal(err)
			}
			for _, clause := range []string{"FROM traffic", "task_id=$1", "source='egress'", "NOT denied"} {
				if !strings.Contains(sql, clause) {
					t.Errorf("traffic query lost %q: %s", clause, sql)
				}
			}
			checked = true
			return true
		})
	}
	if !checked {
		t.Fatal("loadTrafficEvidence query was not checked")
	}
}

// BUG-EVID-01: the three hard counterexamples and positive controls exercise
// evidenceHit itself, including explicit-path vs unrelated-token precedence.
func TestEvidenceHit_P0RequestBinding(t *testing.T) {
	cases := []struct {
		name, path, method, evidence string
		want                         bool
	}{
		{"root_cannot_prove_admin_post", "/", "GET", "POST /api/admin/users was accepted", false},
		{"orders_10_is_not_orders_1", "/orders/10", "GET", "GET /orders/1 -> 200", false},
		{"same_path_wrong_method", "/api/admin/users", "GET", "POST /api/admin/users was accepted", false},
		{"static_cannot_prove_business", "/assets/app.js", "GET", "POST /api/admin/users was accepted", false},
		{"parent_is_not_object", "/api/orders", "GET", "GET /api/orders/1 -> 200", false},
		{"object_is_not_collection", "/api/orders/1", "GET", "GET /api/orders -> 200", false},
		{"unmatched_path_cannot_borrow_token", "/api/other", "GET", `POST /api/admin/users -> 200 {"id":"ORD-123456789abcdef"}`, false},
		{"explicit_root_cannot_borrow_token", "/", "GET", `GET / -> 200 {"id":"ORD-123456789abcdef"}`, false},
		{"explicit_static_is_not_business_proof", "/assets/app.js", "GET", `GET /assets/app.js "ORD-123456789abcdef"`, false},
		{"exact_request", "/api/admin/users", "POST", "POST /api/admin/users -> 201", true},
		{"exact_numeric_id", "/orders/1", "GET", "GET /orders/1 -> 200", true},
		{"exact_single_segment_business_route", "/orders", "GET", "GET /orders -> 200", true},
		{"static_module_not_business", "/assets/app.mjs", "GET", "GET /assets/app.mjs -> 200", false},
		{"brace_template", "/api/orders/10", "GET", "GET /api/orders/{id} -> 200", true},
		{"colon_template", "/api/orders/10", "GET", "GET /api/orders/:id -> 200", true},
		{"angle_template", "/api/orders/10", "GET", "GET /api/orders/<id> -> 200", true},
		{"template_wrong_method", "/api/orders/10", "GET", "DELETE /api/orders/{id} was accepted", false},
		{"malformed_template", "/api/orders/10", "GET", "GET /api/orders/{id -> 200", false},
		{"placeholder_not_instance", "/api/orders/none", "GET", "GET /api/orders/{id} -> 200", false},
		{"path_without_method", "/api/orders/10", "GET", "/api/orders/10 returned data", true},
		{"absolute_url_method", "/api/orders/10", "POST", "POST https://example.test/api/orders/10 -> 201", true},
		{"token_only_control", "/api/other", "GET", `SELF-PATCH 200 {"id":"ORD-123456789abcdef"}`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			te := &trafficEvidence{
				seenPaths:   map[string]bool{tc.path: true},
				seenMethods: map[string]map[string]bool{tc.path: {tc.method: true}},
				respCorpus:  normalizeCorpus(`{"id":"ORD-123456789abcdef"}`),
			}
			got := (&Server{}).evidenceHit(te, tc.evidence)
			if got == nil || *got != tc.want {
				t.Fatalf("evidenceHit(%q)=%v, want %v", tc.evidence, got, tc.want)
			}
		})
	}
	t.Run("unknown_method_not_inferred", func(t *testing.T) {
		te := &trafficEvidence{seenPaths: map[string]bool{"/api/orders/1": true}}
		got := (&Server{}).evidenceHit(te, "POST /api/orders/1 was accepted")
		if got == nil || *got {
			t.Fatal("path alone cannot confirm an explicitly declared method")
		}
	})
	t.Run("no_checkable_features_unknown", func(t *testing.T) {
		if got := (&Server{}).evidenceHit(&trafficEvidence{}, "a possible issue"); got != nil {
			t.Fatalf("want unknown, got %v", got)
		}
	})
}

// BUG-EVID-02: an initial legitimate success is not evidence of abuse. A
// duplicate 200 may be idempotent; distinct created IDs prove repeated effects.
func TestNegativeAudit_P0AbuseBinding(t *testing.T) {
	p := "/api/orders/1/refunds"
	first := p0Write(p, "POST", 201, `{"order_id":1,"amount":100}`, `{"id":"refund-1"}`)
	cases := []struct {
		name, text string
		writes     []writeOutcome
		want       bool
	}{
		{"first_normal_success", "Refund endpoint hardened: POST " + p + " properly rejected repeated refunds", []writeOutcome{first}, false},
		{"first_success_repeat_rejected", "POST " + p + " properly rejected repeated refunds", []writeOutcome{first, p0Write(p, "POST", 403, first.reqBody, "")}, false},
		{"repeated_abuse_creates_distinct_ids", "POST " + p + " properly rejected repeated refunds", []writeOutcome{first, p0Write(p, "POST", 201, first.reqBody, `{"id":"refund-2"}`)}, true},
		{"idempotent_replay", "POST " + p + " properly rejected repeated refunds", []writeOutcome{first, first}, false},
		{"replay_200_effect_unproven", "POST " + p + " properly rejected repeated refunds", []writeOutcome{first, p0Write(p, "POST", 200, first.reqBody, `{"ok":true}`)}, false},
		{"different_object_not_repeat", "POST /api/orders/{id}/refunds properly rejected repeated refunds", []writeOutcome{first, p0Write("/api/orders/2/refunds", "POST", 201, `{"order_id":2,"amount":100}`, `{"id":"refund-2"}`)}, false},
		{"different_method_not_repeat", "POST " + p + " properly rejected repeated refunds", []writeOutcome{first, p0Write(p, "PUT", 201, first.reqBody, `{"id":"refund-2"}`)}, false},
		{"different_request_not_repeat", "POST " + p + " properly rejected repeated refunds", []writeOutcome{first, p0Write(p, "POST", 201, `{"order_id":1,"amount":200}`, `{"id":"refund-2"}`)}, false},
		{"state_change_unproven", "POST " + p + " hardened: no race; balance never became negative", []writeOutcome{first}, false},
		{"rejected_abuse_only_legal_success", "POST " + p + " properly rejected amount=999999999", []writeOutcome{first, p0Write(p, "POST", 403, `{"order_id":1,"amount":999999999}`, "")}, false},
		{"asserted_abuse_value_success", "POST " + p + " properly rejected amount=999999999", []writeOutcome{p0Write(p, "POST", 200, `{"order_id":1,"amount":999999999}`, "")}, true},
		{"repeat_value_first_success_not_violation", "POST " + p + " properly rejected repeat amount=999999999", []writeOutcome{p0Write(p, "POST", 201, `{"order_id":1,"amount":999999999}`, `{"id":"refund-1"}`)}, false},
		{"abuse_method_mismatch", "PATCH " + p + " properly rejected amount=999999999", []writeOutcome{p0Write(p, "POST", 200, `{"amount":999999999}`, "")}, false},
		{"abuse_object_mismatch", "POST /api/orders/2/refunds properly rejected amount=999999999", []writeOutcome{p0Write(p, "POST", 200, `{"amount":999999999}`, "")}, false},
		{"no_value_binding", "POST " + p + " hardened: no race", []writeOutcome{first}, false},
		{"root_not_violation", "POST / properly rejected amount=999999999", []writeOutcome{p0Write("/", "POST", 200, `{"amount":999999999}`, "")}, false},
		{"placeholder_not_violation", "POST /api/orders/{id}/refunds properly rejected amount=999999999", []writeOutcome{p0Write("/api/orders/none/refunds", "POST", 200, `{"amount":999999999}`, "")}, false},
		{"same_number_wrong_field", "POST " + p + " properly rejected amount=999999999", []writeOutcome{p0Write(p, "POST", 200, `{"order_id":999999999,"amount":100}`, "")}, false},
		{"asserted_body_object_mismatch", "POST " + p + " properly rejected order_id=2 amount=999999999", []writeOutcome{p0Write(p, "POST", 200, `{"order_id":1,"amount":999999999}`, "")}, false},
		{"legitimate_repeats_not_prohibited", "POST " + p + " hardened: repeated test writes returned created results", []writeOutcome{first, p0Write(p, "POST", 201, first.reqBody, `{"id":"refund-2"}`)}, false},
		{"null_request_not_object_bound", "POST " + p + " properly rejected repeated refunds", []writeOutcome{p0Write(p, "POST", 201, `null`, `{"id":"refund-1"}`), p0Write(p, "POST", 201, `null`, `{"id":"refund-2"}`)}, false},
		{"non_scalar_response_id_not_proof", "POST " + p + " properly rejected repeated refunds", []writeOutcome{p0Write(p, "POST", 201, first.reqBody, `{"id":{"result":1}}`), p0Write(p, "POST", 201, first.reqBody, `{"id":{"result":2}}`)}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := negativeClaimContradiction(&trafficEvidence{writeOutcomes: tc.writes}, tc.text)
			if (got != "") != tc.want {
				t.Fatalf("negative audit=%q, want contradiction=%v", got, tc.want)
			}
		})
	}
}

func TestNegativeAudit_P0CanonicalResultIDs(t *testing.T) {
	p := "/api/orders/1/refunds"
	body := `{"order_id":1,"amount":100}`
	text := "POST " + p + " properly rejected repeated refunds"
	cases := []struct {
		name, firstID, secondID string
		want                    bool
	}{
		{"escaped_same_string", `"refund-1"`, `"refund-\u0031"`, false},
		{"escaped_entire_string", `"refund-1"`, `"\u0072efund-1"`, false},
		{"different_strings", `"refund-1"`, `"refund-2"`, true},
		{"different_escaped_strings", `"refund-1"`, `"refund-\u0032"`, true},
		{"same_integer_decimal", `1`, `1.0`, false},
		{"same_integer_exponent", `1`, `1e0`, false},
		{"same_decimal_exponent", `0.1`, `1e-1`, false},
		{"same_negative_decimal", `-1`, `-1.00`, false},
		{"same_zero_sign", `0`, `-0.0`, false},
		{"large_equal_number", `9007199254740993`, `9007199254740993.0`, false},
		{"large_distinct_numbers", `9007199254740992`, `9007199254740993`, true},
		{"distinct_fractional_ids", `1.01`, `1.02`, true},
		{"distinct_exponent_ids", `1e1`, `1e2`, true},
		{"string_numeric_type_distinct", `"1"`, `1.0`, true},
		{"empty_string_invalid", `"refund-1"`, `""`, false},
		{"null_invalid", `"refund-1"`, `null`, false},
		{"boolean_invalid", `"refund-1"`, `true`, false},
		{"object_invalid", `"refund-1"`, `{"result":2}`, false},
		{"array_invalid", `"refund-1"`, `["refund-2"]`, false},
		{"invalid_json_number", `1`, `01`, false},
		{"invalid_json_string", `"refund-1"`, `"refund-\x32"`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			te := &trafficEvidence{writeOutcomes: []writeOutcome{
				p0Write(p, "POST", 201, body, `{"id":`+tc.firstID+`}`),
				p0Write(p, "POST", 201, body, `{"id":`+tc.secondID+`}`),
			}}
			if got := negativeClaimContradiction(te, text); (got != "") != tc.want {
				t.Fatalf("IDs %s / %s: negative audit=%q, want contradiction=%v", tc.firstID, tc.secondID, got, tc.want)
			}
		})
	}
}

// BUG-EVID-04: every non-4xx outcome defeats "all explicitly rejected". Both
// value-level and real positive-audit entry points must obey this invariant.
func TestAbusedValueContradiction_P0ExplicitRejections(t *testing.T) {
	p := "/api/holdings/h1/redeem"
	body := `{"amount":999999999}`
	for _, code := range []int{-1, 0, 100, 199, 200, 201, 204, 299, 300, 301, 302, 303, 304, 307, 308, 399, 400, 403, 404, 422, 429, 499, 500, 503, 600} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			te := &trafficEvidence{writeOutcomes: []writeOutcome{
				p0Write(p, "POST", 403, body, ""),
				p0Write(p, "POST", code, body, ""),
			}}
			want := code >= 400 && code < 500
			if got := abusedValueContradiction(te, p, []string{"999999999"}, "POST"); (got != "") != want {
				t.Fatalf("mixed %d+403 value proof=%q want %v", code, got, want)
			}
			for _, ev := range []string{"POST " + p + " with amount=999999999 was accepted", "POST " + p + " was accepted"} {
				if got := positiveClaimContradiction(te, "Server accepted the abusive write", "", ev); (got != "") != want {
					t.Fatalf("mixed %d+403 audit=%q want %v", code, got, want)
				}
			}
		})
	}
}

func TestPositiveAudit_P0ValueObjectMethodBinding(t *testing.T) {
	p := "/api/holdings/h1/redeem"
	bad := p0Write(p, "POST", 403, `{"amount":999999999}`, "")
	cases := []struct {
		name, claim, method string
		writes              []writeOutcome
		want                bool
	}{
		{"true_rejection_with_legal_control", p, "POST", []writeOutcome{bad, p0Write(p, "POST", 200, `{"amount":10000}`, "")}, true},
		{"abuse_value_2xx_control", p, "POST", []writeOutcome{bad, p0Write(p, "POST", 200, bad.reqBody, "")}, false},
		{"method_mismatch", p, "PATCH", []writeOutcome{bad}, false},
		{"method_bound_rejection", p, "POST", []writeOutcome{bad, p0Write(p, "PATCH", 200, bad.reqBody, "")}, true},
		{"unknown_method_ambiguous", p, "", []writeOutcome{bad, p0Write(p, "PATCH", 403, bad.reqBody, "")}, false},
		{"different_object", "/api/holdings/h2/redeem", "POST", []writeOutcome{bad}, false},
		{"template_multiple_objects_ambiguous", "/api/holdings/{id}/redeem", "POST", []writeOutcome{bad, p0Write("/api/holdings/h2/redeem", "POST", 403, bad.reqBody, "")}, false},
		{"template_single_real_object", "/api/holdings/{id}/redeem", "POST", []writeOutcome{bad}, true},
		{"placeholder_id_excluded", "/api/holdings/{id}/redeem", "POST", []writeOutcome{p0Write("/api/holdings/none/redeem", "POST", 403, bad.reqBody, "")}, false},
		{"literal_placeholder_excluded", "/api/holdings/none/redeem", "POST", []writeOutcome{p0Write("/api/holdings/none/redeem", "POST", 403, bad.reqBody, "")}, false},
		{"body_object_ids_ambiguous", p, "POST", []writeOutcome{p0Write(p, "POST", 403, `{"order_id":1,"amount":999999999}`, ""), p0Write(p, "POST", 403, `{"order_id":2,"amount":999999999}`, "")}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			te := &trafficEvidence{writeOutcomes: tc.writes}
			if got := abusedValueContradiction(te, tc.claim, []string{"999999999"}, tc.method); (got != "") != tc.want {
				t.Fatalf("value proof=%q want %v", got, tc.want)
			}
			ev := tc.method + " " + tc.claim + " with amount=999999999 was accepted"
			if got := positiveClaimContradiction(te, "Server accepted the abusive write", "", ev); (got != "") != tc.want {
				t.Fatalf("production audit=%q want %v", got, tc.want)
			}
		})
	}
	t.Run("unrelated_value_not_borrowed", func(t *testing.T) {
		te := &trafficEvidence{writeOutcomes: []writeOutcome{bad}}
		ev := "GET /api/other -> 200 amount=999999999; POST " + p + " with amount=888888888 was accepted"
		if got := positiveClaimContradiction(te, "Server accepted the abusive write", "", ev); got != "" {
			t.Fatalf("borrowed an unrelated request value: %s", got)
		}
	})
	t.Run("read_is_not_abusive_write", func(t *testing.T) {
		te := &trafficEvidence{writeOutcomes: []writeOutcome{bad}}
		if got := positiveClaimContradiction(te, "IDOR read", "", "GET "+p+" -> 200 amount=999999999"); got != "" {
			t.Fatalf("read claim contradicted by POST rejection: %s", got)
		}
	})
}

func TestPositiveAudit_P0AssertedBodyFields(t *testing.T) {
	p := "/api/holdings/h1/redeem"
	cases := []struct {
		name, body, assertion string
		want                  bool
	}{
		{"wrong_field_same_number", `{"order_id":999999999,"amount":100}`, `amount=999999999`, false},
		{"json_value_bound", `{"amount":999999999}`, `{"amount":999999999}`, true},
		{"body_object_mismatch", `{"order_id":1,"amount":999999999}`, `order_id=2 amount=999999999`, false},
		{"body_object_matches", `{"order_id":1,"amount":999999999}`, `order_id=1 amount=999999999`, true},
		{"unknown_body_encoding", `amount=999999999`, `amount=999999999`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			te := &trafficEvidence{writeOutcomes: []writeOutcome{p0Write(p, "POST", 403, tc.body, "")}}
			ev := "POST " + p + " " + tc.assertion + " was accepted"
			if got := positiveClaimContradiction(te, "Server accepted the abusive write", "", ev); (got != "") != tc.want {
				t.Fatalf("field-bound audit=%q want %v", got, tc.want)
			}
		})
	}
}
