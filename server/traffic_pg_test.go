package server

import (
	"context"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestTrafficTrustPostgresOptional(t *testing.T) {
	if os.Getenv("MRR_AUTH_TEST_PG_DSN") == "" {
		t.Skip("requires an independent disposable PostgreSQL")
	}
	db, _ := newAuthTestPostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	marker := strings.Index(schemaSQL, "-- ============ 迁移: 独立 egress 留痕来源")
	if marker < 0 {
		t.Fatal("source migration missing")
	}
	if _, err := db.Exec(ctx, schemaSQL[:marker]); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO tasks(id,title,status) VALUES('trust-task','test','running');
		INSERT INTO findings(task_id,title,severity,verified,corroborated,contradicted,contradiction_note)
		VALUES('trust-task','old verdict','high',true,true,true,'old shared evidence');
		INSERT INTO traffic(task_id,host,method,url,status_code) VALUES('trust-task','example.test','POST','http://example.test/old',200)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, schemaSQL); err != nil {
		t.Fatal(err)
	}
	var source string
	var verified, contradicted bool
	var corroborated *bool
	var note string
	if err := db.QueryRow(ctx, `SELECT source FROM traffic`).Scan(&source); err != nil || source != "legacy" {
		t.Fatalf("legacy source=%q err=%v", source, err)
	}
	if err := db.QueryRow(ctx, `SELECT verified,corroborated,contradicted,contradiction_note FROM findings`).Scan(&verified, &corroborated, &contradicted, &note); err != nil || !verified || corroborated != nil || contradicted || note != "" {
		t.Fatalf("old traffic verdict retained or original self-check changed: %v", err)
	}
	s := &Server{pool: db, cfg: Config{InternalToken: "runner-test", EgressToken: testEgressSecret}, sseHub: NewSSEHub()}
	h := s.Routes()
	contextDigest := "hmac-sha256:" + strings.Repeat("ab", 32)
	payload := `{"task_id":"trust-task","host":"example.test","method":"POST","url":"http://example.test/new","status_code":200,"source":"legacy","auth_context":"` + contextDigest + `"}`
	for _, tc := range []struct {
		token string
		want  int
	}{{"runner-test", 403}, {testEgressSecret, 200}} {
		r := httptest.NewRequest("POST", "/api/internal/traffic", strings.NewReader(payload))
		r.Header.Set("X-Internal-Token", tc.token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("traffic ingestion got=%d want=%d body=%s", w.Code, tc.want, w.Body.String())
		}
	}
	var count int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM traffic WHERE source='egress'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("trusted rows=%d err=%v", count, err)
	}
	te := s.loadTrafficEvidence(ctx, "trust-task")
	if te.seenPaths["/old"] || !te.seenPaths["/new"] {
		t.Fatal("legacy row admitted to trusted evidence or new row excluded")
	}
	coverage, err := s.loadCoverageRequests(ctx, "trust-task")
	if err != nil || len(coverage) != 1 || strings.Contains(coverage[0].URL, "/old") {
		t.Fatalf("legacy row admitted to coverage: %v", err)
	}
	if coverage[0].AuthContext != contextDigest || coverage[0].Objective != "" {
		t.Fatal("digest not loaded or unattributed request borrowed a test objective")
	}
	var storedContext string
	if err := db.QueryRow(ctx, `SELECT auth_context FROM traffic WHERE source='egress'`).Scan(&storedContext); err != nil || storedContext != contextDigest {
		t.Fatalf("stored context=%q err=%v", storedContext, err)
	}
	r := httptest.NewRequest("POST", "/api/internal/traffic", strings.NewReader(`{"host":"example.test","method":"GET","url":"http://example.test/unattributed","status_code":200,"auth_context":"Bearer synthetic-secret-not-a-digest"}`))
	r.Header.Set("X-Internal-Token", testEgressSecret)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	var taskID string
	if err := db.QueryRow(ctx, `SELECT task_id FROM traffic WHERE url='http://example.test/unattributed'`).Scan(&taskID); err != nil || taskID != "" {
		t.Fatal("unattributed request borrowed the running task")
	}
	if err := db.QueryRow(ctx, `SELECT auth_context FROM traffic WHERE url='http://example.test/unattributed'`).Scan(&storedContext); err != nil || storedContext != "" {
		t.Fatal("invalid plaintext context retained instead of unknown")
	}
	if _, err := db.Exec(ctx, `UPDATE findings SET corroborated=true`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, schemaSQL); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `SELECT corroborated FROM findings`).Scan(&corroborated); err != nil || corroborated == nil || !*corroborated {
		t.Fatal("repeat migration reset new verdict")
	}
	t.Run("case-sensitive-evidence-path", func(t *testing.T) {
		if _, err := db.Exec(ctx, `INSERT INTO traffic(task_id,host,method,url,status_code,source) VALUES('trust-task','example.test','GET','http://example.test/orders/A',200,'egress')`); err != nil {
			t.Fatal(err)
		}
		observed := s.loadTrafficEvidence(ctx, "trust-task")
		if !observed.seenPaths["/orders/A"] || observed.seenPaths["/orders/a"] {
			t.Fatal("loader folded a case-sensitive object identifier")
		}
		if hit := s.evidenceHit(observed, "GET /orders/a -> 200"); hit == nil || *hit {
			t.Fatal("different case object borrowed real PostgreSQL evidence")
		}
	})
	t.Run("coverage-intent-attribution", func(t *testing.T) {
		if _, err := db.Exec(ctx, `INSERT INTO tasks(id,title,status) VALUES('other-trust-task','synthetic','running')`); err != nil {
			t.Fatal(err)
		}
		cases := []struct{ id, status, mode, task, want string }{
			{"done-test", "done", "attack", "trust-task", "authz done-test"},
			{"done-model", "done", "model", "trust-task", ""},
			{"failed-test", "failed", "attack", "trust-task", ""},
			{"running-test", "running", "attack", "trust-task", ""},
			{"other-task", "done", "attack", "other-trust-task", ""},
		}
		for _, tc := range cases {
			if _, err := db.Exec(ctx, `INSERT INTO intents(id,task_id,objective,status,mode) VALUES($1,$2,$3,$4,$5)`, tc.id, tc.task, "authz "+tc.id, tc.status, tc.mode); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(ctx, `INSERT INTO traffic(task_id,host,method,url,status_code,intent_id,source,auth_context) VALUES('trust-task','example.test','POST',$1,200,$2,'egress',$3)`, "http://example.test/coverage/"+tc.id, tc.id, contextDigest); err != nil {
				t.Fatal(err)
			}
		}
		requests, err := s.loadCoverageRequests(ctx, "trust-task")
		if err != nil {
			t.Fatal(err)
		}
		byURL := map[string]coverageRequest{}
		for _, request := range requests {
			byURL[request.URL] = request
		}
		for _, tc := range cases {
			request, ok := byURL["http://example.test/coverage/"+tc.id]
			if !ok || request.Objective != tc.want || request.AuthContext != contextDigest {
				t.Fatalf("intent attribution %s got=%+v want objective=%q", tc.id, request, tc.want)
			}
		}
	})
}
