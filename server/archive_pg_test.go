package server

// archive_pg_test.go —— 任务归档 PG 契约 (#201 演示数据隔离)。
// 客户控制台第一屏不应混入 [e2e]/[eval] 测试任务:
//   1. 归档是软标记(archived_at), 不删数据 —— 审计链完整保留;
//   2. 列表默认过滤已归档; include_archived=1 显式可见(审计口径);
//   3. running/paused 任务不可归档(在飞执行必须先停, 不静默切断);
//   4. 归档/取消归档幂等且留痕; 总数口径与过滤一致(不拿全量冒充窗口)。

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func archiveFixture(t *testing.T) (*Server, context.Context) {
	t.Helper()
	s, ctx := llmPoolFixture(t)
	for _, q := range []string{
		`INSERT INTO tasks(id,title,status,scope) VALUES('a-live','正式评估','stopped','["shop.test"]')`,
		`INSERT INTO tasks(id,title,status,scope) VALUES('a-e2e','[e2e] 测试任务','stopped','["shop.test"]')`,
		`INSERT INTO tasks(id,title,status,scope) VALUES('a-run','在飞任务','running','["shop.test"]')`,
	} {
		if _, err := s.pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	return s, ctx
}

func archiveReq(t *testing.T, s *Server, taskID string, archived bool) (int, map[string]any) {
	t.Helper()
	body := `{"archived":false}`
	if archived {
		body = `{"archived":true}`
	}
	req := httptest.NewRequest("POST", "/api/tasks/"+taskID+"/archive", strings.NewReader(body))
	req.SetPathValue("id", taskID)
	rec := httptest.NewRecorder()
	s.archiveTask(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func listTaskIDs(t *testing.T, s *Server, query string) ([]string, int) {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/tasks"+query, nil)
	rec := httptest.NewRecorder()
	s.listTasks(rec, req)
	if rec.Code != 200 {
		t.Fatalf("list must be 200, got %d", rec.Code)
	}
	var out struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
		Total int `json:"total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, len(out.Items))
	for _, it := range out.Items {
		ids = append(ids, it.ID)
	}
	return ids, out.Total
}

// AR-01: 归档后默认列表不可见; include_archived=1 可见; 数据仍在。
func TestArchiveHidesFromDefaultListPostgresOptional(t *testing.T) {
	s, ctx := archiveFixture(t)
	if code, _ := archiveReq(t, s, "a-e2e", true); code != 200 {
		t.Fatalf("archive stopped task must be 200, got %d", code)
	}
	ids, total := listTaskIDs(t, s, "")
	for _, id := range ids {
		if id == "a-e2e" {
			t.Fatal("archived task must not appear in default list")
		}
	}
	if total != 2 {
		t.Fatalf("total must match filtered scope (2), got %d", total)
	}
	ids2, total2 := listTaskIDs(t, s, "?include_archived=1")
	found := false
	for _, id := range ids2 {
		if id == "a-e2e" {
			found = true
		}
	}
	if !found || total2 != 3 {
		t.Fatalf("include_archived must reveal all 3, got %v total=%d", ids2, total2)
	}
	// 软标记: 行仍在, 时间戳已设。
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM tasks WHERE id='a-e2e' AND archived_at IS NOT NULL`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("archive must be a soft mark, n=%d err=%v", n, err)
	}
}

// AR-02: running 任务不可归档(409); 停下后可归档。
func TestArchiveRunningRejectedPostgresOptional(t *testing.T) {
	s, ctx := archiveFixture(t)
	if code, _ := archiveReq(t, s, "a-run", true); code != 409 {
		t.Fatalf("archiving running task must be 409, got %d", code)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE tasks SET status='stopped' WHERE id='a-run'`); err != nil {
		t.Fatal(err)
	}
	if code, _ := archiveReq(t, s, "a-run", true); code != 200 {
		t.Fatalf("stopped task must archive, got %d", code)
	}
}

// AR-04: 归档任务不可直接 start(409, 先取消归档); 取消后可 start。
// 纵深: startPlannerFrom 自身也拒绝归档任务(挡未来新增启动路径)。
func TestArchivedTaskCannotStartPostgresOptional(t *testing.T) {
	s, ctx := archiveFixture(t)
	if code, _ := archiveReq(t, s, "a-e2e", true); code != 200 {
		t.Fatalf("archive: %d", code)
	}
	req := httptest.NewRequest("POST", "/api/tasks/a-e2e/control", strings.NewReader(`{"action":"start"}`))
	req.SetPathValue("id", "a-e2e")
	rec := httptest.NewRecorder()
	s.controlTask(rec, req)
	if rec.Code != 409 {
		t.Fatalf("start on archived task must be 409, got %d %s", rec.Code, rec.Body.String())
	}
	if st := func() string {
		var v string
		_ = s.pool.QueryRow(ctx, `SELECT status FROM tasks WHERE id='a-e2e'`).Scan(&v)
		return v
	}(); st != "stopped" {
		t.Fatalf("blocked start must not mutate status, got %s", st)
	}
	// 直接调 startPlannerFrom 也不得把归档任务置 running。
	s.startPlannerFrom("a-e2e", 1)
	var st2 string
	_ = s.pool.QueryRow(ctx, `SELECT status FROM tasks WHERE id='a-e2e'`).Scan(&st2)
	if st2 == "running" {
		t.Fatal("startPlannerFrom must refuse archived task (defense in depth)")
	}
	s.stopPlanner("a-e2e")
	// 取消归档后可 start(planner 因无 LLM 配置会 failed —— 只断言离开 stopped)。
	if code, _ := archiveReq(t, s, "a-e2e", false); code != 200 {
		t.Fatalf("unarchive: %d", code)
	}
	req2 := httptest.NewRequest("POST", "/api/tasks/a-e2e/control", strings.NewReader(`{"action":"start"}`))
	req2.SetPathValue("id", "a-e2e")
	rec2 := httptest.NewRecorder()
	s.controlTask(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("start after unarchive must be 200, got %d %s", rec2.Code, rec2.Body.String())
	}
	s.stopPlanner("a-e2e")
}

// AR-05: 归档任务的遗留 pending 意图不可被 runner 领取(执行面闸,
// 与 paused 同层) —— 重测排队等遗留意图不得让归档任务悄悄复活出网。
func TestArchivedTaskBlocksClaimPostgresOptional(t *testing.T) {
	s, ctx := archiveFixture(t)
	if _, err := s.pool.Exec(ctx, `INSERT INTO intents(id,task_id,objective,target,status) VALUES('a-i1','a-e2e','retest leftover','shop.test','pending')`); err != nil {
		t.Fatal(err)
	}
	if code, _ := archiveReq(t, s, "a-e2e", true); code != 200 {
		t.Fatalf("archive: %d", code)
	}
	req := httptest.NewRequest("POST", "/api/internal/claim", strings.NewReader(`{"intent_id":"a-i1"}`))
	rec := httptest.NewRecorder()
	s.internalClaim(rec, req)
	if rec.Code != 409 {
		t.Fatalf("claim on archived task must be 409, got %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "archived") {
		t.Fatalf("409 must explain archived state, got %s", rec.Body.String())
	}
	var st string
	_ = s.pool.QueryRow(ctx, `SELECT status FROM intents WHERE id='a-i1'`).Scan(&st)
	if st != "pending" {
		t.Fatalf("blocked claim must not mutate intent, got %s", st)
	}
	// 取消归档后同一意图可领取(冻结可逆, 不是删除)。
	if code, _ := archiveReq(t, s, "a-e2e", false); code != 200 {
		t.Fatalf("unarchive: %d", code)
	}
	rec2 := httptest.NewRecorder()
	s.internalClaim(rec2, httptest.NewRequest("POST", "/api/internal/claim", strings.NewReader(`{"intent_id":"a-i1"}`)))
	if rec2.Code != 200 {
		t.Fatalf("claim after unarchive must be 200, got %d %s", rec2.Code, rec2.Body.String())
	}
}

// AR-03: 取消归档恢复可见; 幂等; 未知任务 404; 留痕。
func TestUnarchiveAndAuditPostgresOptional(t *testing.T) {
	s, ctx := archiveFixture(t)
	if code, _ := archiveReq(t, s, "a-e2e", true); code != 200 {
		t.Fatalf("archive: %d", code)
	}
	if code, _ := archiveReq(t, s, "a-e2e", true); code != 200 {
		t.Fatalf("repeat archive must be idempotent 200, got %d", code)
	}
	if code, _ := archiveReq(t, s, "a-e2e", false); code != 200 {
		t.Fatalf("unarchive: %d", code)
	}
	ids, _ := listTaskIDs(t, s, "")
	found := false
	for _, id := range ids {
		if id == "a-e2e" {
			found = true
		}
	}
	if !found {
		t.Fatal("unarchived task must return to default list")
	}
	if code, _ := archiveReq(t, s, "no-such", true); code != 404 {
		t.Fatalf("unknown task must be 404, got %d", code)
	}
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM activity WHERE task_id='a-e2e' AND kind='archive'`).Scan(&n); err != nil || n < 2 {
		t.Fatalf("archive/unarchive must be audited, n=%d err=%v", n, err)
	}
}

// AR-06: JSON 报告导出携带展示层派生字段(#199 三格式一致的 API 面)。
func TestReportJSONCarriesDisplayFieldsPostgresOptional(t *testing.T) {
	s, ctx := archiveFixture(t)
	if _, err := s.pool.Exec(ctx, `UPDATE tasks SET result='partial coverage: planner returned done/no executable directions; unresolved gaps: payment-state' WHERE id='a-live'`); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/api/tasks/a-live/report?format=json&lang=zh", nil)
	req.SetPathValue("id", "a-live")
	rec := httptest.NewRecorder()
	s.exportReport(rec, req)
	if rec.Code != 200 {
		t.Fatalf("export: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Summary string `json:"summary_narrative"`
		Result  string `json:"result"`
		Raw     string `json:"result_raw"`
		Number  string `json:"report_number"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Summary == "" || out.Number == "" {
		t.Fatalf("json must carry narrative and report number, got %+v", out)
	}
	if strings.Contains(out.Result, "partial coverage") || !strings.Contains(out.Result, "部分覆盖") {
		t.Fatalf("zh json result must be localized, got %q", out.Result)
	}
	if !strings.Contains(out.Raw, "partial coverage") {
		t.Fatalf("raw machine result must be preserved, got %q", out.Raw)
	}
}

// AR-07: 汇总报告默认排除已归档任务 —— 客户交付的汇总不能混入测试任务。
func TestOverviewExcludesArchivedPostgresOptional(t *testing.T) {
	s, ctx := archiveFixture(t)
	if code, _ := archiveReq(t, s, "a-e2e", true); code != 200 {
		t.Fatalf("archive: %d", code)
	}
	od, err := s.buildOverview(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range od.Rows {
		if row.TaskID == "a-e2e" {
			t.Fatal("overview must exclude archived tasks")
		}
	}
	if od.Tasks != 2 {
		t.Fatalf("overview task count must match visible scope (2), got %d", od.Tasks)
	}
}

// AR-08 (#204): 人工裁决 API 白名单 + 404 + 审计留痕 + 报告分区联动。
func TestFindingVerdictWhitelistPostgresOptional(t *testing.T) {
	s, ctx := archiveFixture(t)
	if _, err := s.pool.Exec(ctx, `INSERT INTO findings(id,task_id,title,severity,verified) VALUES('a-f1','a-live','claim','medium',true)`); err != nil {
		t.Fatal(err)
	}
	patch := func(body string) int {
		req := httptest.NewRequest("PATCH", "/api/findings/a-f1", strings.NewReader(body))
		req.SetPathValue("id", "a-f1")
		rec := httptest.NewRecorder()
		s.patchFinding(rec, req)
		return rec.Code
	}
	if code := patch(`{"status":"comfirmed"}`); code != 400 {
		t.Fatalf("typo status must be 400, got %d", code)
	}
	if code := patch(`{"status":"false_positive"}`); code != 200 {
		t.Fatalf("dismiss must be 200, got %d", code)
	}
	// 报告分区联动: 驳回后不进确认区, 进独立驳回区。
	rd, err := s.buildReport(ctx, "a-live", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(rd.Confirmed) != 0 || len(rd.Dismissed) != 1 {
		t.Fatalf("dismissed finding must leave confirmed and enter dismissed, conf=%d dis=%d", len(rd.Confirmed), len(rd.Dismissed))
	}
	// 恢复待处理 → 回确认区(机器 verified=true)。
	if code := patch(`{"status":"open"}`); code != 200 {
		t.Fatalf("reopen: %d", code)
	}
	rd2, _ := s.buildReport(ctx, "a-live", false)
	if len(rd2.Confirmed) != 1 || len(rd2.Dismissed) != 0 {
		t.Fatalf("reopened finding must return to confirmed, conf=%d dis=%d", len(rd2.Confirmed), len(rd2.Dismissed))
	}
	// 未知 finding → 404(不静默成功)。
	req := httptest.NewRequest("PATCH", "/api/findings/no-such", strings.NewReader(`{"status":"open"}`))
	req.SetPathValue("id", "no-such")
	rec := httptest.NewRecorder()
	s.patchFinding(rec, req)
	if rec.Code != 404 {
		t.Fatalf("unknown finding must be 404, got %d", rec.Code)
	}
}

// AR-09 (#204): 跨任务汇总的轻量聚合必须与单任务报告同口径反映人工裁决 ——
// buildReportLite 此前不装载 status, 导致驳回/人工确认在汇总里 invisible,
// 客户拿到的汇总与单任务报告分区对不上。
func TestOverviewReflectsHumanVerdictPostgresOptional(t *testing.T) {
	s, ctx := archiveFixture(t)
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO findings(id,task_id,title,severity,verified,status) VALUES
		('ov-f1','a-live','real RCE','critical',true,'open'),
		('ov-f2','a-live','bogus claim','medium',true,'false_positive'),
		('ov-f3','a-live','human confirmed SQLi','high',false,'confirmed')`); err != nil {
		t.Fatal(err)
	}
	od, err := s.buildOverview(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	var row *overviewRow
	for i := range od.Rows {
		if od.Rows[i].TaskID == "a-live" {
			row = &od.Rows[i]
		}
	}
	if row == nil {
		t.Fatal("a-live must appear in overview")
	}
	// verified open → confirmed; 人工 confirmed(机器未验证) → confirmed; 驳回 → dismissed。
	if row.Confirmed != 2 {
		t.Errorf("overview confirmed must honor human verdict (want 2), got %d", row.Confirmed)
	}
	if row.Dismissed != 1 {
		t.Errorf("overview must count dismissed finding (want 1), got %d", row.Dismissed)
	}
	if od.Dismissed != 1 {
		t.Errorf("overview total dismissed must aggregate (want 1), got %d", od.Dismissed)
	}
	// 渲染层呈现驳回列(可审计, 不静默丢弃)。
	md := renderOverviewMarkdown(od, labelsZH, "zh")
	if !strings.Contains(md, "已驳回") {
		t.Error("overview markdown must show dismissed column")
	}
	h := renderOverviewHTML(od, labelsZH, "zh")
	if !strings.Contains(h, "已驳回") {
		t.Error("overview html must show dismissed column")
	}
}

// AR-10 (#201): 全局聚合(stats / findings 库 / metrics)必须与任务列表同口径
// 排除已归档任务 —— 否则仪表盘 KPI 仍混入测试任务的漏洞/流量, 演示隔离形同虚设。
func TestGlobalAggregatesExcludeArchivedPostgresOptional(t *testing.T) {
	s, ctx := archiveFixture(t)
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO findings(id,task_id,title,severity,verified,status) VALUES
		('ag-live','a-live','live finding','high',true,'open'),
		('ag-e2e','a-e2e','e2e finding','critical',true,'open')`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO traffic(task_id,host,denied) VALUES ('a-live','shop.test',false),('a-e2e','shop.test',true)`); err != nil {
		t.Fatal(err)
	}
	if code, _ := archiveReq(t, s, "a-e2e", true); code != 200 {
		t.Fatalf("archive: %d", code)
	}
	// stats: 任务/发现/流量都只计未归档。
	req := httptest.NewRequest("GET", "/api/stats", nil)
	rec := httptest.NewRecorder()
	s.stats(rec, req)
	var st map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st["tasks"] != float64(2) {
		t.Errorf("stats.tasks must exclude archived (want 2: a-live+a-run), got %v", st["tasks"])
	}
	if st["findings"] != float64(1) {
		t.Errorf("stats.findings must exclude archived (want 1), got %v", st["findings"])
	}
	if st["traffic"] != float64(1) {
		t.Errorf("stats.traffic must exclude archived (want 1), got %v", st["traffic"])
	}
	// findings 库: total/severity/items 都排除归档。
	req2 := httptest.NewRequest("GET", "/api/findings", nil)
	rec2 := httptest.NewRecorder()
	s.listFindings(rec2, req2)
	var fl map[string]any
	if err := json.Unmarshal(rec2.Body.Bytes(), &fl); err != nil {
		t.Fatal(err)
	}
	if fl["total"] != float64(1) {
		t.Errorf("findings total must exclude archived (want 1), got %v", fl["total"])
	}
	sev, _ := fl["severity"].(map[string]any)
	if sev["critical"] != float64(0) || sev["high"] != float64(1) {
		t.Errorf("findings severity must exclude archived, got %#v", sev)
	}
	for _, it := range fl["items"].([]any) {
		m := it.(map[string]any)
		if m["task_id"] == "a-e2e" {
			t.Error("findings items must not include archived task")
		}
	}
	// metrics: findings_total 排除归档。
	req3 := httptest.NewRequest("GET", "/api/metrics", nil)
	rec3 := httptest.NewRecorder()
	s.metrics(rec3, req3)
	var mt map[string]any
	if err := json.Unmarshal(rec3.Body.Bytes(), &mt); err != nil {
		t.Fatal(err)
	}
	if mt["findings_total"] != float64(1) {
		t.Errorf("metrics.findings_total must exclude archived (want 1), got %v", mt["findings_total"])
	}
}
