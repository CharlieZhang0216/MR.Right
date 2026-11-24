package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

const testEgressSecret = "egress-test-secret-0123456789abcdef"

func TestIndependentInternalCredentials(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cfg   Config
		valid bool
	}{
		{"empty", Config{}, false},
		{"no-runner", Config{EgressToken: testEgressSecret}, false},
		{"no-egress", Config{InternalToken: "runner-test"}, false},
		{"short-egress", Config{InternalToken: "runner-test", EgressToken: "short"}, false},
		{"shared", Config{InternalToken: testEgressSecret, EgressToken: testEgressSecret}, false},
		{"independent", Config{InternalToken: "runner-test", EgressToken: testEgressSecret}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validateInternalCredentials(tc.cfg) == nil; got != tc.valid {
				t.Fatalf("valid=%v want=%v", got, tc.valid)
			}
		})
	}
}

func TestIndependentTrafficRoute(t *testing.T) {
	s := &Server{cfg: Config{InternalToken: "runner-test", EgressToken: testEgressSecret}}
	h := s.Routes()
	for _, tc := range []struct {
		path, token string
		want        int
	}{
		{"/api/internal/traffic", "", 403},
		{"/api/internal/traffic", "runner-test", 403},
		{"/api/internal/traffic", "wrong", 403},
		// Malformed JSON reaches decode only with the proper credential; no DB involved.
		{"/api/internal/traffic", testEgressSecret, 400},
		{"/api/internal/writeback", testEgressSecret, 403},
		{"/api/internal/writeback", "runner-test", 400},
	} {
		r := httptest.NewRequest("POST", tc.path, strings.NewReader("not-json"))
		r.Header.Set("X-Internal-Token", tc.token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%s token=%q got=%d want=%d", tc.path, tc.token, w.Code, tc.want)
		}
	}
}

func TestEmptyExpectedInternalTokenFailsClosed(t *testing.T) {
	called := false
	h := requireInternalToken("", func(http.ResponseWriter, *http.Request) { called = true })
	w := httptest.NewRecorder()
	h(w, httptest.NewRequest("POST", "/", nil))
	if called || w.Code != http.StatusForbidden {
		t.Fatal("empty credentials reached the handler")
	}
}

func TestEgressSecretNotInjectedIntoRunner(t *testing.T) {
	b, err := os.ReadFile("sandbox.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"EgressToken", "MRRIGHT_EGRESS_TOKEN", ".egress_token"} {
		if strings.Contains(string(b), forbidden) {
			t.Fatalf("runner launch contains traffic credential reference %q", forbidden)
		}
	}
	compose, err := os.ReadFile("../deploy/compose/docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(compose), "\n      MRRIGHT_EGRESS_TOKEN:") != 2 {
		t.Fatal("only server and egress must receive the traffic credential")
	}
}
