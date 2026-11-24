package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/charliezhang0216/mr.right/core/scope"
)

func TestTrafficAttributionRequiresVerifiedIdentity(t *testing.T) {
	p := newTestProxy(nil, []string{"192.0.2.1"})
	for _, cred := range []proxyCred{{}, {taskID: testTaskID}, {taskID: "forged", ok: false}} {
		if got := p.attrTask(cred, "192.0.2.1"); got != "" {
			t.Fatalf("unverified traffic borrowed task %q", got)
		}
	}
	if got := p.attrTask(testCred(), "192.0.2.1"); got != testTaskID {
		t.Fatalf("verified attribution=%q want=%q", got, testTaskID)
	}
}

func TestUnauthenticatedDeniedReportIsUnattributed(t *testing.T) {
	p, reports := authContextTestReporter(t)
	p.taskScopes = []taskScope{{taskID: testTaskID, entries: scope.Parse([]string{"192.0.2.1"})}}
	// No target is contacted: missing credentials fail before DNS/dial.
	w := httptest.NewRecorder()
	p.ServeHTTP(w, httptest.NewRequest("GET", "http://192.0.2.1/", nil))
	if w.Code != http.StatusProxyAuthRequired {
		t.Fatalf("status=%d want 407", w.Code)
	}
	report := authContextTestReceive(t, reports)
	if !report.Denied || report.TaskID != "" {
		t.Fatal("unauthenticated denial borrowed the matching running task")
	}
}
