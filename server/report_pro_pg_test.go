package server

// report_pro_pg_test.go —— 专业化报告字段全链路 PG 契约(2026-12-25)。
// writeback 入口清洗 → findings 落库 → taskFindings API 回传 → buildReport
// 渲染 CWE/CVSS/worker 修复建议。零 skip 门禁: 命名 *PostgresOptional。

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func proFixture(t *testing.T) (*Server, context.Context) {
	t.Helper()
	s, ctx := llmPoolFixture(t)
	if _, err := s.pool.Exec(ctx, `INSERT INTO tasks(id,title,status,scope) VALUES('pro-task','synthetic','done','["t.test"]')`); err != nil {
		t.Fatal(err)
	}
	return s, ctx
}

// worker 合法字段整套落库; 垃圾 CWE/越界 CVSS 入口即清洗为零值。
func TestWritebackProFieldsSanitizedPostgresOptional(t *testing.T) {
	s, ctx := proFixture(t)
	out := wbPost(t, s, `{"task_id":"pro-task","intent_id":"pro-i1","findings":[
		{"title":"IDOR on /api/orders/{id}","severity":"high","detail":"Other users' orders exposed","evidence":"GET /api/orders/2 -> 200 victim data","verified":true,
		 "cwe":"cwe-639","cvss":7.5,"remediation":"Enforce owner check on GET /api/orders/{id}."},
		{"title":"SQL injection in /api/search","severity":"critical","detail":"union select works","evidence":"GET /api/search?q=' UNION SELECT -> 200","verified":true,
		 "cwe":"banana","cvss":42,"remediation":"Bind parameters."}
	]}`)
	if out["findings"] != float64(2) {
		t.Fatalf("both findings must persist: %v", out)
	}
	var cwe, rem string
	var cvss float64
	if err := s.pool.QueryRow(ctx, `SELECT cwe,cvss,remediation FROM findings WHERE title LIKE 'IDOR%'`).Scan(&cwe, &cvss, &rem); err != nil {
		t.Fatal(err)
	}
	if cwe != "CWE-639" || cvss != 7.5 || !strings.Contains(rem, "owner check") {
		t.Errorf("valid worker fields must persist normalized: %q %v %q", cwe, cvss, rem)
	}
	if err := s.pool.QueryRow(ctx, `SELECT cwe,cvss FROM findings WHERE title LIKE 'SQL injection%'`).Scan(&cwe, &cvss); err != nil {
		t.Fatal(err)
	}
	if cwe != "" || cvss != 0 {
		t.Errorf("garbage CWE / out-of-range CVSS must be sanitized to zero values, got %q %v", cwe, cvss)
	}
}

// taskFindings API 必须回传三个新字段(前端抽屉消费)。
func TestTaskFindingsReturnsProFieldsPostgresOptional(t *testing.T) {
	s, ctx := proFixture(t)
	if _, err := s.pool.Exec(ctx, `INSERT INTO findings(id,task_id,title,severity,cwe,cvss,remediation)
		VALUES('pro-f1','pro-task','x','high','CWE-89',9.8,'Bind parameters.')`); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/api/tasks/pro-task/findings", nil)
	req.SetPathValue("id", "pro-task")
	rec := httptest.NewRecorder()
	s.taskFindings(rec, req)
	if rec.Code != 200 {
		t.Fatalf("taskFindings: %d %s", rec.Code, rec.Body.String())
	}
	var items []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &items); err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0]["cwe"] != "CWE-89" || items[0]["cvss"] != 9.8 || items[0]["remediation"] != "Bind parameters." {
		t.Errorf("pro fields missing from API: %v", items)
	}
}

// buildReport → 渲染: worker 修复建议进正文, CWE/CVSS 标注存在;
// worker 未提供的发现由平台推导渲染(不留空白)。
func TestBuildReportRendersProFieldsPostgresOptional(t *testing.T) {
	s, ctx := proFixture(t)
	if _, err := s.pool.Exec(ctx, `INSERT INTO findings(id,task_id,title,severity,detail,evidence,verified,cwe,cvss,remediation) VALUES
		('pro-f1','pro-task','IDOR on /api/orders/{id}','high','Other users'' orders exposed','GET /api/orders/2 -> 200',true,'CWE-639',7.5,'Enforce owner check on GET /api/orders/{id}.'),
		('pro-f2','pro-task','Race condition double-credits redemption','critical','parallel redeem both 200','POST /redeem x2 -> 200',true,'',0,'')`); err != nil {
		t.Fatal(err)
	}
	rd, err := s.buildReport(ctx, "pro-task", false)
	if err != nil {
		t.Fatal(err)
	}
	md := renderMarkdown(rd, labelsZH, "zh")
	for _, want := range []string{"CWE-639", "7.5", "Enforce owner check", "CWE-362", "8.1", "优先处置"} {
		if !strings.Contains(md, want) {
			t.Errorf("rendered report missing %q", want)
		}
	}
	// worker 修复建议优先于关键词库(不得被通用 IDOR 文案顶掉)。
	if strings.Contains(md, "对象级授权") && strings.Count(md, "Enforce owner check") == 0 {
		t.Error("worker remediation must win over keyword library")
	}
}