package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// ★ 哈希链审计账本 handler/落库契约(隔离 PG)。
//
// 锁死:
//  1. 裁决类事件(人工状态/证据绑定/skeptic 裁决/审批决定)自动入链;
//  2. 链完整时 verify 通过; 篡改/抽条/截断必须检出并定位;
//  3. 签名头钉住链尾与长度, 公钥可公开核验;
//  4. API 走 JWT; 并发写入不破坏链(advisory lock 串行化);
//  5. 链只追加, 不提供任何修改/删除接口。

func auditFixture(t *testing.T) (*Server, context.Context) {
	t.Helper()
	s, ctx := llmPoolFixture(t)
	s.cfg.DataDir = t.TempDir()
	if _, err := s.pool.Exec(ctx, `INSERT INTO tasks(id,title,status) VALUES('au-task','synthetic','done')`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO findings(id,task_id,title,severity) VALUES('au-f1','au-task','x','high')`); err != nil {
		t.Fatal(err)
	}
	return s, ctx
}

// 人工裁决 finding 状态 → 必须入链(判定权留人, 但人的决定也要可审计)。
func TestAuditFindingStatusChainedPostgresOptional(t *testing.T) {
	s, ctx := auditFixture(t)
	req := httptest.NewRequest("PATCH", "/api/findings/au-f1", strings.NewReader(`{"status":"confirmed"}`))
	req.SetPathValue("id", "au-f1")
	rec := httptest.NewRecorder()
	s.patchFinding(rec, req)
	if rec.Code != 200 {
		t.Fatalf("patch must work, got %d", rec.Code)
	}
	var n int
	_ = s.pool.QueryRow(ctx, `SELECT count(*) FROM audit_chain WHERE kind='finding_status' AND payload::text LIKE '%au-f1%'`).Scan(&n)
	if n != 1 {
		t.Fatalf("human adjudication must be chained, got %d rows", n)
	}
}

// skeptic 裁决入链且带证据内容摘要(裁决与证据绑定, 不只记结论)。
func TestAuditSkepticVerdictChainedPostgresOptional(t *testing.T) {
	s, ctx, _ := skepticFixture(t)
	s.cfg.DataDir = t.TempDir()
	if code, _ := postSkeptic(t, s, "sk-f1", `{}`); code != 200 {
		t.Fatal("skeptic run failed")
	}
	var payload string
	if err := s.pool.QueryRow(ctx,
		`SELECT payload::text FROM audit_chain WHERE kind='skeptic_verdict' ORDER BY seq DESC LIMIT 1`).Scan(&payload); err != nil {
		t.Fatal("skeptic verdict must be chained:", err)
	}
	if !strings.Contains(payload, "sk-f1") || !strings.Contains(payload, "evidence_digest") {
		t.Errorf("verdict entry must pin the finding and an evidence digest, got %s", payload)
	}
}

// verify API: 完整链通过; 篡改单条 payload 必须检出并定位 seq。
func TestAuditVerifyDetectsTamperPostgresOptional(t *testing.T) {
	s, ctx := auditFixture(t)
	for i := 0; i < 3; i++ {
		s.appendAudit(ctx, "au-task", "finding_status", map[string]any{"finding_id": "au-f1", "n": i})
	}
	code, out := getAuditVerify(t, s)
	if code != 200 || out["ok"] != true {
		t.Fatalf("intact chain must verify, got %d %v", code, out)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE audit_chain SET payload='{"finding_id":"au-f1","n":999}' WHERE seq=2`); err != nil {
		t.Fatal(err)
	}
	code, out = getAuditVerify(t, s)
	if code != 200 || out["ok"] != false {
		t.Fatalf("tampered chain must fail verification, got %d %v", code, out)
	}
	if at, _ := out["broken_at"].(float64); at != 2 {
		t.Errorf("verification must locate the broken seq, got %v", out["broken_at"])
	}
}

// 末尾截断: 删掉链尾 → 签名头验不过(头钉住长度与链尾 hash)。
func TestAuditVerifyDetectsTruncationPostgresOptional(t *testing.T) {
	s, ctx := auditFixture(t)
	for i := 0; i < 3; i++ {
		s.appendAudit(ctx, "au-task", "finding_status", map[string]any{"n": i})
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM audit_chain WHERE seq=3`); err != nil {
		t.Fatal(err)
	}
	_, out := getAuditVerify(t, s)
	if out["ok"] != false {
		t.Fatalf("end-truncation must be detected via the signed head, got %v", out)
	}
	if !strings.Contains(str(out["reason"]), "head") {
		t.Errorf("reason must point at the head mismatch, got %v", out["reason"])
	}
}

// 并发追加: advisory lock 串行化, 链不断。
func TestAuditConcurrentAppendPostgresOptional(t *testing.T) {
	s, ctx := auditFixture(t)
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			s.appendAudit(ctx, "au-task", "finding_status", map[string]any{"n": n})
		}(i)
	}
	wg.Wait()
	var n int
	_ = s.pool.QueryRow(ctx, `SELECT count(*) FROM audit_chain`).Scan(&n)
	if n != 12 {
		t.Fatalf("all concurrent appends must land, got %d", n)
	}
	code, out := getAuditVerify(t, s)
	if code != 200 || out["ok"] != true {
		t.Fatalf("concurrent chain must stay intact, got %d %v", code, out)
	}
}

// 路由鉴权: 匿名 verify/head 一律 401。
func TestAuditRoutesRequireAuthPostgresOptional(t *testing.T) {
	s, _ := auditFixture(t)
	s.jwtKey = bytes.Repeat([]byte("k"), 32)
	h := s.Routes()
	for _, p := range []string{"/api/audit/verify", "/api/audit/head"} {
		req := httptest.NewRequest("GET", p, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 401 {
			t.Errorf("%s anonymous must be 401, got %d", p, rec.Code)
		}
	}
}

// head API: 回传签名头与公钥(公开核验材料), 不含私钥。
func TestAuditHeadEndpointPostgresOptional(t *testing.T) {
	s, ctx := auditFixture(t)
	s.appendAudit(ctx, "au-task", "finding_status", map[string]any{"n": 1})
	req := httptest.NewRequest("GET", "/api/audit/head", nil)
	rec := httptest.NewRecorder()
	s.auditHead(rec, req)
	if rec.Code != 200 {
		t.Fatalf("head endpoint must work, got %d", rec.Code)
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["public_key"] == "" || out["signature"] == "" {
		t.Errorf("head must expose public verification material, got %v", out)
	}
	if strings.Contains(rec.Body.String(), "private") {
		t.Error("head must never expose private key material")
	}
}

func getAuditVerify(t *testing.T, s *Server) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/audit/verify", nil)
	rec := httptest.NewRecorder()
	s.auditVerify(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

var _ = http.MethodGet
