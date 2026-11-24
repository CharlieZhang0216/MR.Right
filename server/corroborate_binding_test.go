package server

import "testing"

// These minimal counterexamples run through the production entry points.
func TestEvidenceHit_P0URLQueryBinding(t *testing.T) {
	te := &trafficEvidence{
		seenPaths:   map[string]bool{"/orders/1": true},
		seenMethods: map[string]map[string]bool{"/orders/1": {"GET": true}},
	}
	evidence := "POST https://example.test/orders/2?next=/orders/1 was accepted"
	if got := (&Server{}).evidenceHit(te, evidence); got == nil || *got {
		t.Fatalf("URL query borrowed GET evidence: hit=%v claims=%+v", got, evidenceRequests(evidence))
	}
}

func TestPositiveAudit_P0DeclaredWriteSuccessBinding(t *testing.T) {
	p := "/api/orders/1/refunds"
	te := &trafficEvidence{writeOutcomes: []writeOutcome{
		p0Write(p, "POST", 403, `{"order_id":1}`, ""),
	}}
	if got := positiveClaimContradiction(te, "Server accepted the abusive write", "", "POST "+p+" -> 200"); got == "" {
		t.Fatal("explicit fabricated POST success bypassed all-403 rejection proof")
	}
}

func TestPositiveAudit_P0CaseSensitiveObjectBinding(t *testing.T) {
	p := "/api/refunds"
	te := &trafficEvidence{writeOutcomes: []writeOutcome{
		p0Write(p, "POST", 403, `{"order_id":"A","amount":999999999}`, ""),
	}}
	for _, tc := range []struct {
		id   string
		want bool
	}{
		{"a", false},
		{"A", true},
	} {
		t.Run(tc.id, func(t *testing.T) {
			evidence := "POST " + p + ` order_id="` + tc.id + `" amount=999999999 was accepted`
			if got := positiveClaimContradiction(te, "Server accepted the abusive write", "", evidence); (got != "") != tc.want {
				t.Fatalf("object %q: contradiction=%q want %v", tc.id, got, tc.want)
			}
		})
	}
}

func TestEvidenceRequests_P0URLTokenAndStatementBinding(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		paths      []string
		methods    []string
	}{
		{"query_and_fragment", "POST https://example.test/orders/2?next=/orders/1#detail=/orders/3 was accepted", []string{"/orders/2"}, []string{"POST"}},
		{"query_without_path", "POST https://example.test?next=/orders/1 was accepted", []string{"/"}, []string{"POST"}},
		{"semicolon_inside_query", "POST https://example.test/orders/2?next=/orders/1;fallback=/orders/3 was accepted; GET /orders/4 -> 200", []string{"/orders/2", "/orders/4"}, []string{"POST", "GET"}},
		{"mixed_same_line", `POST https://example.test/orders/2?next=/orders/1 order_id="A" was accepted, GET /orders/1 -> 200`, []string{"/orders/2", "/orders/1"}, []string{"POST", "GET"}},
		{"mixed_newline", "POST https://example.test/orders/2?next=/orders/1 was accepted\nGET /orders/1 -> 200", []string{"/orders/2", "/orders/1"}, []string{"POST", "GET"}},
		{"quoted_uppercase_url", "POST `HTTPS://example.test/ORDERS/2?next=/orders/1#x=/orders/3` was accepted", []string{"/ORDERS/2"}, []string{"POST"}},
		{"url_token_boundary", "POST prefixhttps://example.test/orders/1 was accepted", nil, nil},
		{"path_token_boundary", "GET /orders/1+suffix -> 200", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := evidenceRequests(tc.text)
			if len(claims) != len(tc.paths) {
				t.Fatalf("claims=%+v want paths=%v", claims, tc.paths)
			}
			for i, claim := range claims {
				if claim.path != tc.paths[i] || claim.method != tc.methods[i] {
					t.Fatalf("claim %d=%+v want %s %s", i, claim, tc.methods[i], tc.paths[i])
				}
			}
		})
	}
	for _, tc := range []struct {
		path, method, evidence string
		want                   bool
	}{
		{"/orders/2", "POST", "POST https://example.test/orders/2?next=/orders/1 was accepted", true},
		{"/orders/2", "GET", "POST https://example.test/orders/2?next=/orders/1 was accepted", false},
		{"/orders/1", "GET", "POST https://example.test/orders/2?next=/orders/1 was accepted; GET /orders/1 -> 200", true},
		{"/orders/1", "POST", "POST https://example.test/orders/2?next=/orders/1 was accepted; GET /orders/1 -> 200", false},
		{"/orders/3", "GET", "POST https://example.test/orders/2#next=/orders/3 was accepted", false},
	} {
		te := &trafficEvidence{
			seenPaths:   map[string]bool{tc.path: true},
			seenMethods: map[string]map[string]bool{tc.path: {tc.method: true}},
		}
		if got := (&Server{}).evidenceHit(te, tc.evidence); got == nil || *got != tc.want {
			t.Errorf("%s %s, %q: hit=%v want %v", tc.method, tc.path, tc.evidence, got, tc.want)
		}
	}
}

func TestPositiveAudit_P0DeclaredSuccessControls(t *testing.T) {
	p := "/api/orders/1/refunds"
	body := `{"order_id":1}`
	bad := p0Write(p, "POST", 403, body, "")
	for _, tc := range []struct {
		name, title, evidence string
		writes                []writeOutcome
		want                  bool
	}{
		{"explicit_201", "Server accepted the abusive write", "POST " + p + " -> 201", []writeOutcome{bad}, true},
		{"unknown_method_success", "Server accepted the abusive write", p + " -> 200", []writeOutcome{bad}, false},
		{"auxiliary_get_only", "Server accepted the abusive write", "GET " + p + " -> 200", []writeOutcome{bad}, false},
		{"auxiliary_get_and_rejected_write", "Server accepted the abusive write", "GET /api/orders/1 -> 200; POST " + p + " -> 403", []writeOutcome{bad}, false},
		{"auxiliary_get_and_fabricated_write", "Server accepted the abusive write", "GET /api/orders/1 -> 200; POST " + p + " -> 200", []writeOutcome{bad}, true},
		{"pure_negative", "Refund endpoint hardened", "POST " + p + " properly rejected order_id=1", []writeOutcome{bad}, false},
		{"mixed_success", "Server accepted the abusive write", "POST " + p + " -> 200", []writeOutcome{bad, p0Write(p, "POST", 200, body, "")}, false},
		{"mixed_redirect", "Server accepted the abusive write", "POST " + p + " -> 200", []writeOutcome{bad, p0Write(p, "POST", 302, body, "")}, false},
		{"mixed_unknown", "Server accepted the abusive write", "POST " + p + " -> 200", []writeOutcome{bad, p0Write(p, "POST", 0, body, "")}, false},
		{"mixed_server_error", "Server accepted the abusive write", "POST " + p + " -> 200", []writeOutcome{bad, p0Write(p, "POST", 503, body, "")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := positiveClaimContradiction(&trafficEvidence{writeOutcomes: tc.writes}, tc.title, "", tc.evidence); (got != "") != tc.want {
				t.Fatalf("contradiction=%q want %v", got, tc.want)
			}
		})
	}
}

func TestAudits_P0TypedBodyObjectBinding(t *testing.T) {
	p := "/api/refunds"
	for _, tc := range []struct {
		name, bodyID, claimID string
		want                  bool
	}{
		{"different_case", `"A"`, `"a"`, false},
		{"exact_case", `"A"`, `"A"`, true},
		{"escaped_equivalent", `"A"`, `"\u0041"`, true},
		{"escaped_body_equivalent", `"\u0041"`, `"A"`, true},
		{"escaped_different_case", `"A"`, `"\u0061"`, false},
		{"escaped_quote_equivalent", `"A\"B"`, `"A\u0022B"`, true},
		{"string_vs_number", `"1"`, `1`, false},
		{"number_vs_string", `1`, `"1"`, false},
		{"equivalent_numbers", `1.0`, `1e0`, true},
		{"large_distinct_numbers", `9007199254740992`, `9007199254740993`, false},
		{"large_equivalent_numbers", `9007199254740993`, `9007199254740993.0`, true},
		{"string_space_is_significant", `" A "`, `"A"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := `{"Order_ID":` + tc.bodyID + `,"Amount":999999999}`
			assertion := "POST " + p + " ORDER_ID=" + tc.claimID + " AMOUNT=999999999"
			te := &trafficEvidence{writeOutcomes: []writeOutcome{p0Write(p, "POST", 403, body, "")}}
			if got := positiveClaimContradiction(te, "Server accepted the abusive write", "", assertion+" was accepted"); (got != "") != tc.want {
				t.Fatalf("positive contradiction=%q want %v", got, tc.want)
			}
			te.writeOutcomes[0].code = 200
			if got := negativeClaimContradiction(te, assertion+" was properly rejected"); (got != "") != tc.want {
				t.Fatalf("negative contradiction=%q want %v", got, tc.want)
			}
			claims := evidenceRequests(assertion)
			if len(claims) != 1 || claims[0].statement != assertion {
				t.Fatalf("statement lost original case/escaping: %+v", claims)
			}
		})
	}
}

func TestPositiveAudit_P0MixedURLBodyBinding(t *testing.T) {
	te := &trafficEvidence{writeOutcomes: []writeOutcome{
		p0Write("/api/refunds", "POST", 403, `{"order_id":"A","amount":999999999}`, ""),
	}}
	for _, tc := range []struct {
		evidence string
		want     bool
	}{
		{`GET https://example.test/orders/2?next=/api/refunds -> 200; POST /api/refunds order_id="a" amount=999999999 was accepted`, false},
		{`GET https://example.test/orders/2?next=/api/refunds -> 200; POST /api/refunds order_id="A" amount=999999999 was accepted`, true},
		{`POST https://example.test/api/refunds?next=/orders/1 order_id="A" amount=888888888 was accepted; GET /orders/1 amount=999999999 -> 200`, false},
		{`POST https://example.test/api/refunds?next=/orders/1 order_id="A" amount=999999999 was accepted, GET /orders/1 -> 200`, true},
	} {
		if got := positiveClaimContradiction(te, "Server accepted the abusive write", "", tc.evidence); (got != "") != tc.want {
			t.Errorf("%q: contradiction=%q want %v", tc.evidence, got, tc.want)
		}
	}
}
