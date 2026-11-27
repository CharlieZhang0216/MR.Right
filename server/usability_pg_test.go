package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

// ★ 全应用可用性走查(P2-10)锁死的三条诚实性契约:
//
//  1. 待决策的审批绝不能被历史窗截断 —— 线上曾出现 2460 条审批中 2260 条
//     落在 LIMIT 200 窗口外; pending 若混在时间序里被挤出窗口, worker 挂起
//     而用户看不到任何待办。listApprovals 必须保证: 窗口内 pending 数 ==
//     全库 pending 数(在 limit 容量内), 且响应携带全量 total/pending。
//  2. 列表窗口必须自报口径 —— findings 固定 LIMIT 200、tasks LIMIT 100,
//     响应不带 total 时前端把窗口行数当全量, 「没有匹配」会被误读成
//     「不存在」。响应统一 {items,total,...}, total 为全库计数。
//  3. 流量翻页边界必须带内容筛选 —— before_id 曾以裸 SQL 追加在筛选子句
//     之后却不受筛选约束口径保护; has_more 必须用与明细一致的筛选子句,
//     否则筛后一页仍显示「加载更早」。

func usabilityFixture(t *testing.T) (*Server, context.Context) {
	t.Helper()
	if os.Getenv("MRR_AUTH_TEST_PG_DSN") == "" {
		t.Skip("requires an independent disposable PostgreSQL")
	}
	db, _ := newAuthTestPostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	if _, err := db.Exec(ctx, schemaSQL); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO tasks(id,title,status) VALUES('u-task','usability','done')`); err != nil {
		t.Fatal(err)
	}
	return &Server{pool: db}, ctx
}

// ---------- 1. pending 审批不被历史窗截断 ----------

func TestApprovalsPendingNeverTruncatedByHistoryWindow(t *testing.T) {
	s, ctx := usabilityFixture(t)
	// 250 条已决策的历史 + 3 条 pending(时间上早于大部分历史 —— 最恶劣情形:
	// 按 created_at DESC 排, pending 全部落在 LIMIT 200 窗口之外)。
	base := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 3; i++ {
		if _, err := s.pool.Exec(ctx, `
			INSERT INTO approvals(id,task_id,command,status,created_at)
			VALUES($1,'u-task','pending cmd','pending',$2)`,
			fmt.Sprintf("u-pend-%d", i), base.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 250; i++ {
		if _, err := s.pool.Exec(ctx, `
			INSERT INTO approvals(id,task_id,command,status,decided_by,created_at,decided_at)
			VALUES($1,'u-task','history cmd','approved','admin',$2,$2)`,
			fmt.Sprintf("u-hist-%03d", i), base.Add(time.Duration(60+i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest("GET", "/api/approvals", nil)
	rec := httptest.NewRecorder()
	s.listApprovals(rec, req)
	if rec.Code != 200 {
		t.Fatalf("listApprovals: %d %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("response must be an object with items/total/pending: %v", err)
	}
	items, _ := out["items"].([]any)
	pend := 0
	for _, it := range items {
		if it.(map[string]any)["status"] == "pending" {
			pend++
		}
	}
	if pend != 3 {
		t.Fatalf("all 3 pending approvals must survive the history window, got %d (items=%d)", pend, len(items))
	}
	if total := out["total"]; total != float64(253) {
		t.Fatalf("total must be the full count 253, got %v", total)
	}
	if p := out["pending"]; p != float64(3) {
		t.Fatalf("pending must be the full pending count 3, got %v", p)
	}
	// 显式 status=pending 时命中数与 items 一致
	req2 := httptest.NewRequest("GET", "/api/approvals?status=pending", nil)
	rec2 := httptest.NewRecorder()
	s.listApprovals(rec2, req2)
	var out2 map[string]any
	if err := json.Unmarshal(rec2.Body.Bytes(), &out2); err != nil {
		t.Fatal(err)
	}
	if items2, _ := out2["items"].([]any); len(items2) != 3 {
		t.Fatalf("status=pending must return exactly the 3 pending, got %d", len(items2))
	}
	if out2["matched"] != float64(3) {
		t.Fatalf("matched must report 3, got %v", out2["matched"])
	}
}

// ---------- 2. 列表窗口自报全量口径 ----------

func TestFindingsListReportsFullTotalBeyondWindow(t *testing.T) {
	s, ctx := usabilityFixture(t)
	for i := 0; i < 205; i++ {
		if _, err := s.pool.Exec(ctx, `
			INSERT INTO findings(id,task_id,title,severity,created_at)
			VALUES($1,'u-task',$2,'high',$3)`,
			fmt.Sprintf("u-f-%03d", i), fmt.Sprintf("finding %d", i),
			time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC).Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest("GET", "/api/findings", nil)
	rec := httptest.NewRecorder()
	s.listFindings(rec, req)
	if rec.Code != 200 {
		t.Fatalf("listFindings: %d %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("response must be an object with items/total: %v", err)
	}
	items, _ := out["items"].([]any)
	if len(items) != 200 {
		t.Fatalf("window must stay at 200, got %d", len(items))
	}
	if out["total"] != float64(205) {
		t.Fatalf("total must be the full count 205, got %v", out["total"])
	}
	// 严重度分布必须是全量口径(不是窗口内的 200)
	sev, _ := out["severity"].(map[string]any)
	if sev == nil || sev["high"] != float64(205) {
		t.Fatalf("severity breakdown must cover all 205 rows, got %#v", out["severity"])
	}
}

func TestTasksListReportsFullTotalBeyondWindow(t *testing.T) {
	s, ctx := usabilityFixture(t)
	for i := 0; i < 105; i++ {
		if _, err := s.pool.Exec(ctx, `
			INSERT INTO tasks(id,title,status,created_at) VALUES($1,$2,'done',$3)`,
			fmt.Sprintf("u-t-%03d", i), fmt.Sprintf("task %d", i),
			time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC).Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest("GET", "/api/tasks", nil)
	rec := httptest.NewRecorder()
	s.listTasks(rec, req)
	if rec.Code != 200 {
		t.Fatalf("listTasks: %d %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("response must be an object with items/total: %v", err)
	}
	items, _ := out["items"].([]any)
	if len(items) != 100 {
		t.Fatalf("window must stay at 100, got %d", len(items))
	}
	// total 含夹具任务 u-task 共 106
	if out["total"] != float64(106) {
		t.Fatalf("total must be the full count 106, got %v", out["total"])
	}
}

// ---------- 3. 流量翻页边界与筛选口径一致 ----------

func TestTrafficHasMoreRespectsContentFilter(t *testing.T) {
	s, ctx := usabilityFixture(t)
	// 40 条含 needle 的记录(id 1..40) + 300 条不含 needle 的更新记录。
	// limit=10 时窗口全是无 needle 的新记录 —— 若 has_more 不带筛选子句,
	// 「加载更早」会一直可点却永远翻不到命中。
	for i := 11; i <= 50; i++ {
		if _, err := s.pool.Exec(ctx, `
			INSERT INTO traffic(id,task_id,host,method,url,resp_body)
			VALUES($1,'u-task','t.test','GET','http://t.test/api/x','needle payload')`, i); err != nil {
			t.Fatal(err)
		}
	}
	for i := 51; i <= 350; i++ {
		if _, err := s.pool.Exec(ctx, `
			INSERT INTO traffic(id,task_id,host,method,url,resp_body)
			VALUES($1,'u-task','t.test','GET','http://t.test/api/y','plain')`, i); err != nil {
			t.Fatal(err)
		}
	}
	// id 比全部 needle 命中更小的非命中记录: 末页之后若 has_more 用全表
	// 口径(不带筛选子句), 会把这些行误算成「还有更早命中」, 按钮永远点不完。
	for i := 1; i <= 10; i++ {
		if _, err := s.pool.Exec(ctx, `
			INSERT INTO traffic(id,task_id,host,method,url,resp_body,created_at)
			VALUES($1,'u-task','t.test','GET','http://t.test/api/z','plain',
			       now() - interval '1 day')`, i); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest("GET", "/api/traffic?q=needle&limit=10", nil)
	rec := httptest.NewRecorder()
	s.listTraffic(rec, req)
	if rec.Code != 200 {
		t.Fatalf("listTraffic: %d %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["matched"] != float64(40) {
		t.Fatalf("matched must be 40, got %v", out["matched"])
	}
	items, _ := out["items"].([]any)
	if len(items) != 10 {
		t.Fatalf("window must be 10 filtered rows, got %d", len(items))
	}
	if out["has_more"] != true {
		t.Fatalf("has_more must be true: 30 filtered rows remain older")
	}
	if out["oldest_id"] == nil || out["oldest_id"] == float64(0) {
		t.Fatalf("oldest_id must be present for cursor pagination, got %v", out["oldest_id"])
	}
	// 翻到最旧一页后 has_more 必须收敛为 false(筛选口径一致)
	req2 := httptest.NewRequest("GET", "/api/traffic?q=needle&limit=10&before_id=21", nil)
	rec2 := httptest.NewRecorder()
	s.listTraffic(rec2, req2)
	var out2 map[string]any
	if err := json.Unmarshal(rec2.Body.Bytes(), &out2); err != nil {
		t.Fatal(err)
	}
	if out2["has_more"] != false {
		t.Fatalf("has_more must be false after the last filtered page, got %v", out2["has_more"])
	}
	if out2["matched"] != float64(40) {
		t.Fatalf("matched must not shrink while paginating, got %v", out2["matched"])
	}
}

// ---------- 4. 删除任务必须级联清理无外键表(P2-12) ----------
//
// traffic/activity/approvals/llm_usage/notify_events 的 task_id 无外键
// (egress 直写/历史原因), DELETE tasks 只级联有外键的表 —— UI 承诺
// 「永久删除该任务及其全部…活动与流量记录」但实际留下孤儿行:
// 流量页/统计里永远混着已删任务的数据。契约: 删任务后这些表零残留。

func TestDeleteTaskCascadesUnfkTables(t *testing.T) {
	s, ctx := usabilityFixture(t)
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO traffic(id,task_id,host,method,url) VALUES(9001,'u-task','t.test','GET','http://t.test/x');
		INSERT INTO activity(task_id,kind,payload) VALUES('u-task','system','{}');
		INSERT INTO approvals(id,task_id,command,status) VALUES('u-ap','u-task','cmd','approved');
		INSERT INTO llm_usage(task_id,role,model,prompt_tokens,completion_tokens) VALUES('u-task','worker','m',1,1);
		INSERT INTO notify_events(task_id,kind,payload) VALUES('u-task','finding','{}');
		INSERT INTO findings(id,task_id,title) VALUES('u-fk','u-task','fk cascade probe')`); err != nil {
		t.Fatal(err)
	}
	// 别的任务的数据必须原样保留
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO tasks(id,title,status) VALUES('u-keep','keep','done');
		INSERT INTO traffic(id,task_id,host,method,url) VALUES(9002,'u-keep','t.test','GET','http://t.test/y');
		INSERT INTO activity(task_id,kind,payload) VALUES('u-keep','system','{}')`); err != nil {
		t.Fatal(err)
	}
	s.sseHub = NewSSEHub() // stopPlanner 会 logActivity → publish, 夹具须补
	req := httptest.NewRequest("DELETE", "/api/tasks/u-task", nil)
	req.SetPathValue("id", "u-task")
	rec := httptest.NewRecorder()
	s.deleteTask(rec, req)
	if rec.Code != 200 {
		t.Fatalf("deleteTask: %d %s", rec.Code, rec.Body.String())
	}
	for _, tbl := range []string{"traffic", "activity", "approvals", "llm_usage", "notify_events", "findings"} {
		var n int
		if err := s.pool.QueryRow(ctx,
			`SELECT count(*) FROM `+tbl+` WHERE task_id='u-task'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Errorf("%s must be cascaded on task delete, %d orphan rows remain", tbl, n)
		}
	}
	var keep int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM traffic WHERE task_id='u-keep'`).Scan(&keep); err != nil {
		t.Fatal(err)
	}
	if keep != 1 {
		t.Errorf("other task's traffic must survive, got %d", keep)
	}
}
