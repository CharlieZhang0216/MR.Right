package server

import "testing"

func TestEvidencePathCaseSensitiveBindingP0(t *testing.T) {
	te := &trafficEvidence{
		seenPaths:   map[string]bool{"/orders/A": true},
		seenMethods: map[string]map[string]bool{"/orders/A": {"GET": true}},
	}
	for _, tc := range []struct {
		evidence string
		want     bool
	}{
		{"GET /orders/A -> 200", true},
		{"GET /orders/a -> 200", false},
		{"GET https://example.test/orders/A -> 200", true},
		{"GET https://example.test/orders/a -> 200", false},
	} {
		if got := (&Server{}).evidenceHit(te, tc.evidence); got == nil || *got != tc.want {
			t.Fatalf("case binding %q got=%v want=%v", tc.evidence, got, tc.want)
		}
	}
	te.writeOutcomes = []writeOutcome{p0Write("/orders/A/refunds", "POST", 403, `{"amount":999999999}`, "")}
	for _, tc := range []struct {
		path string
		want bool
	}{{"/orders/A/refunds", true}, {"/orders/a/refunds", false}} {
		if got := positiveClaimContradiction(te, "Server accepted the abusive write", "", "POST "+tc.path+" amount=999999999 was accepted"); (got != "") != tc.want {
			t.Fatalf("positive case binding %s got=%q want=%v", tc.path, got, tc.want)
		}
	}
	if specificEndpoint("/APP.JS") || specificEndpoint("/PAGE.HTML") {
		t.Fatal("uppercase static resources must remain excluded")
	}
}
