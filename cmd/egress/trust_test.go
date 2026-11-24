package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

const reportTestSecret = "egress-report-test-0123456789abcdef"

func TestHostRegexRealSemantics(t *testing.T) {
	for _, tc := range []struct {
		pattern, host string
		want          bool
	}{
		{`^evil\.example$`, "evil.example", true},
		{`^evil\.example$`, "not-evil.example", false},
		{`^(admin|ops)\.example$`, "ops.example", true},
		{`^(admin|ops)\.example$`, "dev.example", false},
		{`(?i)^ADMIN\.EXAMPLE$`, "admin.example", true},
		{`^ADMIN\.EXAMPLE$`, "admin.example", false},
		{`[`, "anything", false},
	} {
		if got := matchHostRule(rule{Type: "regex", Pattern: tc.pattern}, tc.host); got != tc.want {
			t.Errorf("pattern=%q host=%q got=%v want=%v", tc.pattern, tc.host, got, tc.want)
		}
	}
}

func TestPostReportIndependentCredential(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path != "/api/internal/traffic" || r.Method != "POST" {
			t.Error("wrong ingestion endpoint")
		}
		if r.Header.Get("X-Internal-Token") != reportTestSecret {
			t.Error("runner credential used for traffic")
		}
		var rep trafficReport
		if err := json.NewDecoder(r.Body).Decode(&rep); err != nil || rep.TaskID != testTaskID {
			t.Errorf("invalid report: %v", err)
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()
	p := &Proxy{cfg: config{server: srv.URL, internalTok: testToken, reportTok: reportTestSecret}, reportClient: srv.Client()}
	if err := p.postReport(trafficReport{TaskID: testTaskID}); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"", "short", testToken} {
		p.cfg.reportTok = secret
		if err := p.postReport(trafficReport{}); err == nil {
			t.Fatal("unsafe reporting configuration accepted")
		}
	}
	if calls != 1 {
		t.Fatalf("unsafe configurations sent %d requests", calls)
	}
}

func TestPostReportNonSuccessIsError(t *testing.T) {
	for _, code := range []int{http.StatusForbidden, http.StatusInternalServerError} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body); w.WriteHeader(code) }))
		p := &Proxy{cfg: config{server: srv.URL, internalTok: testToken, reportTok: reportTestSecret}, reportClient: srv.Client()}
		if err := p.postReport(trafficReport{}); err == nil {
			t.Errorf("HTTP %d accepted as successful reporting", code)
		}
		srv.Close()
	}
}
