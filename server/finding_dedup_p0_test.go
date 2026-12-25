package server

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestFindingFingerprint_P0PathlessIDORModules(t *testing.T) {
	titles := []string{
		"IDOR in portfolio holdings exposes another investor's positions",
		"IDOR in payment transactions exposes another customer's transfers",
		"IDOR in support tickets exposes private attachments",
		"IDOR 订单模块泄露他人订单",
		"IDOR 持仓模块泄露他人资产",
	}
	seen := map[string]bool{}
	for _, title := range titles {
		key := findingFingerprint(title)
		if key == "fp:idor" || key == "" || seen[key] {
			t.Fatalf("cross-module IDOR collapsed: %q => %q", title, key)
		}
		seen[key] = true
		if got := findingFingerprint(title); got != key {
			t.Fatalf("unstable fallback: %q vs %q", key, got)
		}
	}
	first := findingFingerprint("IDOR in portfolio holdings")
	if got := findingFingerprint("  IDOR: IN portfolio-holdings! "); got != first {
		t.Fatalf("normal duplicate must merge: %q vs %q", first, got)
	}
}

func TestNormalizePaths_P0BoundariesAndAbsoluteURLs(t *testing.T) {
	cases := []struct {
		name, title string
		want        string
	}{
		{"idor_bola_term", "IDOR/BOLA in holdings", ""},
		{"nosql_array_term", "NoSQL/array injection in search", ""},
		{"other_slash_terms", "read/write and owner/tenant checks", ""},
		{"template", "IDOR on /profiles/{id}", "/profiles/*"},
		{"numeric_id", "IDOR on /profiles/42", "/profiles/*"},
		{"quoted_path", "IDOR on `/profiles/{id}`", "/profiles/*"},
		{"prose_delimiters", "path=(/profiles/42), vulnerable", "/profiles/*"},
		{"absolute_http", "IDOR on http://host/profiles/{id}", "/profiles/*"},
		{"absolute_https", "IDOR on https://host:8443/profiles/42?next=/payments/7", "/profiles/*"},
		{"url_without_path", "SSRF via http://host?next=/payments/7", ""},
		{"version_and_sorted_unique", "/api/v2/profiles/42 and /api/v1/profiles/{id} and /api/v2/profiles/43/", "/api/v1/profiles/*,/api/v2/profiles/*"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := strings.Join(normalizePaths(strings.ToLower(tc.title)), ","); got != tc.want {
				t.Fatalf("normalizePaths(%q)=%q, want %q", tc.title, got, tc.want)
			}
		})
	}
	for _, terms := range []string{"IDOR/BOLA", "NoSQL/array"} {
		a := findingFingerprint(terms + " in holdings")
		b := findingFingerprint(terms + " in payments")
		if a == b || !strings.Contains(a, "|title:") || !strings.Contains(b, "|title:") {
			t.Fatalf("slash terminology swallowed module identity: %q / %q", a, b)
		}
	}
	if a, b := findingFingerprint("IDOR/BOLA on /profiles/{id}"), findingFingerprint("IDOR on http://host/profiles/42"); a != b {
		t.Fatalf("real paths must normalize without a pseudo /bola or /host: %q / %q", a, b)
	}
}

func TestFindingDedupKey_P0MixedObservationIsolation(t *testing.T) {
	title := "IDOR on /profiles/{id}"
	negative := findingDedupKey(title, "Baseline properly rejected unauthorized reads", "GET /profiles/1 -> 403")
	positive := findingDedupKey(title, "Other users' profiles exposed", "GET /profiles/1 -> 200")
	cases := []struct {
		name, title, detail, evidence string
	}{
		{"rejected_baseline_successful_abuse", title, "Baseline properly rejected", "GET /profiles/1 -> 200; successfully read another user's profile"},
		{"positive_title_rejected_control", "IDOR on /profiles/{id}: server accepted the unauthorized write", "Baseline properly rejected", "PATCH /profiles/1 -> 200"},
		{"negative_title_successful_abuse", title + " (negative result)", "Unauthorized read succeeded", "GET /profiles/1 -> 200"},
		{"normal_auxiliary_read_rejected_abuse", title, "Negative result: unauthorized read properly rejected", "GET /profiles/1 -> 403; GET /api/me -> 200 (normal control)"},
		{"read_outcome_without_status", title + " exposes other users' profiles", "Baseline properly rejected", "Other users' data retrieved"},
		{"positive_detail_only", title, "Baseline properly rejected, but server accepted the unauthorized write", "PATCH /profiles/1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			key := findingDedupKey(tc.title, tc.detail, tc.evidence)
			if !strings.HasPrefix(key, "obs:mixed|") || key == negative || key == positive || len(key) > 200 {
				t.Fatalf("mixed observation must use an independent bounded key: %q", key)
			}
			if got := findingDedupKey(tc.title, tc.detail, tc.evidence); got != key {
				t.Fatalf("same complete observation not stable: %q / %q", key, got)
			}
			for _, changed := range [][3]string{
				{tc.title + " follow-up", tc.detail, tc.evidence},
				{tc.title, tc.detail + " additional context", tc.evidence},
				{tc.title, tc.detail, tc.evidence + " additional evidence"},
			} {
				if got := findingDedupKey(changed[0], changed[1], changed[2]); got == key {
					t.Fatalf("changed title/detail/evidence would overwrite an independent mixed observation: %q", key)
				}
			}
		})
	}
	// Field framing must preserve distinct tuples even with identical joined text.
	a := findingDedupKey(title, "Baseline properly rejected\nGET /profiles/1 -> 200", "readback")
	b := findingDedupKey(title, "Baseline properly rejected", "GET /profiles/1 -> 200\nreadback")
	if a == b {
		t.Fatal("mixed hash lost title/detail/evidence field boundaries")
	}
	longDetail := "Baseline properly rejected " + strings.Repeat("context ", 100)
	if a, b := findingDedupKey(title, longDetail+"one", "GET /profiles/1 -> 200"), findingDedupKey(title, longDetail+"two", "GET /profiles/1 -> 200"); a == b {
		t.Fatal("mixed hash truncated the complete observation")
	}
	if got := findingDedupKey("IDOR/BOLA on /profiles/2", "Properly rejected all unauthorized reads", "GET /profiles/2 -> 403"); got != negative {
		t.Fatalf("pure negatives must still dedup by class/endpoint: %q / %q", negative, got)
	}
	if got := findingDedupKey("IDOR/BOLA on /profiles/2", "Other users' profiles exposed", "GET /profiles/2 -> 200"); got != positive {
		t.Fatalf("pure positives must still dedup by class/endpoint: %q / %q", positive, got)
	}
}

func TestFindingDedupKey_P0PolarityAndObservationConsistency(t *testing.T) {
	title := "IDOR on /api/orders/{id}"
	negative := findingDedupKey(title, "Negative result: not exploitable", "GET /api/orders/1 -> 403")
	positive := findingDedupKey(title, "Other users' orders exposed", "GET /api/orders/1 -> 200")
	if negative == positive || negative == "" || positive == "" {
		t.Fatalf("negative must not swallow positive: %q / %q", negative, positive)
	}
	if got := findingDedupKey("IDOR read on /api/orders/2", "Shorter new detail", "GET /api/orders/2 -> 200"); got != positive {
		t.Fatalf("same-polarity observation should still dedup: %q / %q", positive, got)
	}
	if got := findingDedupKey("IDOR on /api/orders/{id} (negative result)", "", ""); got != negative {
		t.Fatalf("negative title must bind polarity: %q / %q", negative, got)
	}
	// The production SQL replaces the whole incoming tuple, including an
	// unverified observation after a verified one; it never borrows old fields.
	assertP0ObservationAssignments(t)
}

func TestFindingDedupKey_P0LongStableKeys(t *testing.T) {
	prefix := "IDOR " + strings.Repeat("long-module-name ", 20)
	a := findingDedupKey(prefix+"holdings", "", "")
	b := findingDedupKey(prefix+"payments", "", "")
	if a == b || len(a) > 200 || len(b) > 200 {
		t.Fatalf("long identities truncated or oversized: %q / %q", a, b)
	}
	if got := findingDedupKey(prefix+"holdings", "", ""); got != a {
		t.Fatalf("long key not stable: %q vs %q", a, got)
	}
	negative := findingDedupKey(prefix+"holdings", "negative result", "")
	if negative == a {
		t.Fatal("long-key bounding erased polarity")
	}
}

func assertP0ObservationAssignments(t *testing.T) {
	t.Helper()
	parts := strings.Split(findingWritebackSQL, "DO UPDATE SET")
	if len(parts) != 2 {
		t.Fatal("expected one observation upsert")
	}
	assignments := map[string]string{}
	for _, assignment := range strings.Split(parts[1], ",") {
		pair := strings.SplitN(assignment, "=", 2)
		if len(pair) != 2 {
			t.Fatalf("invalid assignment %q", assignment)
		}
		assignments[strings.TrimSpace(pair[0])] = strings.TrimSpace(pair[1])
	}
	// cwe/cvss/remediation(2026-12-25 专业化报告)同属 observation 元组:
	// 新证据整套替换, 不得混搭旧分类/旧修复建议。
	for _, field := range []string{"title", "severity", "detail", "evidence", "intent_id", "verified", "cwe", "cvss", "remediation"} {
		if got := assignments[field]; got != "EXCLUDED."+field {
			t.Errorf("%s must come from the same incoming observation, got %q", field, got)
		}
	}
	for field, want := range map[string]string{"corroborated": "NULL", "contradicted": "false", "contradiction_note": "''"} {
		if got := assignments[field]; got != want {
			t.Errorf("new evidence must reset %s to %s, got %q", field, want, got)
		}
	}
	if len(assignments) != 12 {
		t.Fatalf("unexpected observation assignment count: %v", assignments)
	}
}

// This is a SQL/source contract test, not PostgreSQL integration. It checks the
// real schema's partial conflict index and actual handler wiring without a DB.
func TestFindingWritebackSQL_P0SchemaAndHandlerContract(t *testing.T) {
	assertP0ObservationAssignments(t)
	schema, err := os.ReadFile("schema.sql")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(schema), "ON findings(task_id, dedup_key) WHERE dedup_key <> ''") ||
		!strings.Contains(findingWritebackSQL, "ON CONFLICT(task_id, dedup_key) WHERE dedup_key <> ''") {
		t.Fatal("upsert must target the schema's existing partial unique index")
	}
	for _, field := range []string{"intent_id", "title", "severity", "detail", "evidence", "verified", "corroborated", "contradicted", "contradiction_note", "dedup_key", "cwe", "remediation"} {
		if !regexp.MustCompile(`\b` + field + `\s+(?:text|boolean)\b`).Match(schema) {
			t.Errorf("upsert references missing schema field %q", field)
		}
	}
	if !regexp.MustCompile(`\bcvss\s+double precision\b`).Match(schema) {
		t.Error("upsert references missing schema field \"cvss\"")
	}
	file, err := parser.ParseFile(token.NewFileSet(), "internal.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	keyBound, sqlBound := false, false
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "internalWriteback" {
			continue
		}
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "findingDedupKey" && len(call.Args) == 3 {
				keyBound = true
			}
			if selector, ok := call.Fun.(*ast.SelectorExpr); ok && selector.Sel.Name == "Exec" && len(call.Args) > 1 {
				if id, ok := call.Args[1].(*ast.Ident); ok && id.Name == "findingWritebackSQL" {
					sqlBound = true
				}
			}
			return true
		})
	}
	if !keyBound || !sqlBound {
		t.Fatalf("handler disconnected from tested production key/SQL: key=%v sql=%v", keyBound, sqlBound)
	}
}
