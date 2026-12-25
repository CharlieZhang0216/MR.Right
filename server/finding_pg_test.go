package server

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestFindingObservationPostgresOptional(t *testing.T) {
	if os.Getenv("MRR_AUTH_TEST_PG_DSN") == "" {
		t.Skip("requires independent disposable PostgreSQL")
	}
	db, _ := newAuthTestPostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := db.Exec(ctx, schemaSQL); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO tasks(id,title) VALUES('finding-task','test')`); err != nil {
		t.Fatal(err)
	}
	title := "IDOR on /api/orders/{id}"
	key := findingDedupKey(title, "other users exposed", "GET /api/orders/1 -> 200")
	if _, err := db.Exec(ctx, findingWritebackSQL, "finding-task", "intent-old", title, "critical", "old lengthy detail", "GET /api/orders/1 -> 200", key, true, "", 0.0, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `UPDATE findings SET corroborated=true,contradicted=true,contradiction_note='old audit'`); err != nil {
		t.Fatal(err)
	}
	newTitle := "IDOR read on /api/orders/2"
	if findingDedupKey(newTitle, "new detail", "GET /api/orders/2 -> 200") != key {
		t.Fatal("positive control key unexpectedly different")
	}
	if _, err := db.Exec(ctx, findingWritebackSQL, "finding-task", "intent-new", newTitle, "medium", "new detail", "GET /api/orders/2 -> 200", key, false, "", 0.0, ""); err != nil {
		t.Fatal(err)
	}
	var gotTitle, intent, severity, detail, evidence, note string
	var verified, contradicted bool
	var corroborated *bool
	if err := db.QueryRow(ctx, `SELECT title,intent_id,severity,detail,evidence,verified,corroborated,contradicted,contradiction_note FROM findings`).Scan(&gotTitle, &intent, &severity, &detail, &evidence, &verified, &corroborated, &contradicted, &note); err != nil {
		t.Fatal(err)
	}
	if gotTitle != newTitle || intent != "intent-new" || severity != "medium" || detail != "new detail" || evidence != "GET /api/orders/2 -> 200" || verified || corroborated != nil || contradicted || note != "" {
		t.Fatal("upsert mixed old and new observations")
	}
	negativeKey := findingDedupKey(title, "negative result: not exploitable", "GET /api/orders/1 -> 403")
	if _, err := db.Exec(ctx, findingWritebackSQL, "finding-task", "intent-negative", title, "info", "negative result: not exploitable", "GET /api/orders/1 -> 403", negativeKey, true, "", 0.0, ""); err != nil {
		t.Fatal(err)
	}
	for _, module := range []string{"IDOR in payments", "IDOR in holdings"} {
		k := findingDedupKey(module, "private data exposed", "synthetic evidence")
		if _, err := db.Exec(ctx, findingWritebackSQL, "finding-task", "intent-module", module, "high", "private data exposed", "synthetic evidence", k, true, "", 0.0, ""); err != nil {
			t.Fatal(err)
		}
	}
	var count int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM findings WHERE task_id='finding-task'`).Scan(&count); err != nil || count != 4 {
		t.Fatalf("polarity or modules swallowed: count=%d err=%v", count, err)
	}
}
