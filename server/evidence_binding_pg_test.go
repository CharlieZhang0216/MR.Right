package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// ★ P1-4: 证据角色化绑定 + 重测跟踪。
//
// 旧实现里 findings.evidence 是一段自由文本, 与 traffic 表没有结构化关联。
// 用户看到「已佐证」但无法回答: 哪条请求是基线? 哪条是攻击证明? 哪条是修复后
// 的验证? 复核只能靠人肉在几万条流量里翻。
//
// 契约:
//   - finding_traffic_bindings 表: role ∈ baseline|proof|verification|supporting,
//     带 note / 顺序, 同一 (finding, traffic) 唯一;
//   - 绑定/解绑在事务内递增 findings.evidence_version(乐观并发, 不丢更新);
//   - 绑定必须同任务: 跨任务绑定拒绝(否则证据可以张冠李戴);
//   - 非法 role 拒绝, 不静默落库;
//   - 重测 = 创建跟踪意图 + 状态生命周期, **不做三值裁决**:
//     平台不宣称「已修复/仍存在」, 只如实记录重测请求与结果, 由人判定。
func evidenceFixture(t *testing.T) (*Server, context.Context) {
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
	if _, err := db.Exec(ctx, `
		INSERT INTO tasks(id,title,status,scope) VALUES
		  ('ev-task','synthetic','done','["t.test"]'),
		  ('ev-other','synthetic','done','["o.test"]')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `
		INSERT INTO findings(id,task_id,title,severity) VALUES
		  ('ev-f1','ev-task','idor on orders','high'),
		  ('ev-f2','ev-task','second finding','low')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `
		INSERT INTO traffic(id,task_id,host,method,url,status_code,source) VALUES
		  (101,'ev-task','t.test','GET','http://t.test/api/orders/1',200,'egress'),
		  (102,'ev-task','t.test','GET','http://t.test/api/orders/2',200,'egress'),
		  (103,'ev-task','t.test','GET','http://t.test/api/orders/2',403,'egress'),
		  (104,'ev-task','t.test','GET','http://t.test/api/orders/2?raw=1',200,'egress'),
		  (901,'ev-other','o.test','GET','http://o.test/api/orders/1',200,'egress')`); err != nil {
		t.Fatal(err)
	}
	return &Server{pool: db, sseHub: NewSSEHub()}, ctx
}

func bindEvidence(t *testing.T, s *Server, fid string, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("POST", "/api/findings/"+fid+"/evidence", strings.NewReader(body))
	req.SetPathValue("id", fid)
	rec := httptest.NewRecorder()
	s.bindFindingEvidence(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func evidenceVersion(t *testing.T, s *Server, ctx context.Context, fid string) int {
	t.Helper()
	var v int
	if err := s.pool.QueryRow(ctx, `SELECT evidence_version FROM findings WHERE id=$1`, fid).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// 四种角色都能绑定, 且带 note 与顺序。
func TestEvidenceBindingRolesAndOrder(t *testing.T) {
	s, ctx := evidenceFixture(t)
	for i, role := range []string{"baseline", "proof", "verification", "supporting"} {
		code, _ := bindEvidence(t, s, "ev-f1",
			`{"traffic_id":`+itoa64(int64(101+i))+`,"role":"`+role+`","note":"step `+role+`"}`)
		if code != 200 {
			t.Fatalf("role %s must be accepted, got %d", role, code)
		}
	}
	rows, err := s.pool.Query(ctx, `
		SELECT role, note, position FROM finding_traffic_bindings
		WHERE finding_id='ev-f1' ORDER BY position`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var roles []string
	prev := 0
	for rows.Next() {
		var role, note string
		var pos int
		if err := rows.Scan(&role, &note, &pos); err != nil {
			t.Fatal(err)
		}
		roles = append(roles, role)
		if pos <= prev {
			t.Errorf("position must increase monotonically: %d after %d", pos, prev)
		}
		prev = pos
		if !strings.HasPrefix(note, "step ") {
			t.Errorf("note not persisted: %q", note)
		}
	}
	if len(roles) != 4 {
		t.Fatalf("expected 4 bindings, got %v", roles)
	}
}

// 每次绑定/解绑都递增 evidence_version(乐观并发基础)。
func TestEvidenceVersionIncrementsOnEveryMutation(t *testing.T) {
	s, ctx := evidenceFixture(t)
	v0 := evidenceVersion(t, s, ctx, "ev-f1")
	if code, _ := bindEvidence(t, s, "ev-f1", `{"traffic_id":101,"role":"baseline"}`); code != 200 {
		t.Fatalf("bind failed: %d", code)
	}
	v1 := evidenceVersion(t, s, ctx, "ev-f1")
	if v1 != v0+1 {
		t.Fatalf("version must increment on bind: %d -> %d", v0, v1)
	}
	// 重复绑定同一 (finding, traffic) 不得产生第二行, 也不得凭空抬版本。
	if code, _ := bindEvidence(t, s, "ev-f1", `{"traffic_id":101,"role":"proof"}`); code != 200 {
		t.Fatalf("rebind failed: %d", code)
	}
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM finding_traffic_bindings WHERE finding_id='ev-f1'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("UNIQUE(finding,traffic) violated: %d rows", n)
	}
	// 角色变了属于真实变更 → 必须抬版本; 以重绑后的版本为基准。
	v1b := evidenceVersion(t, s, ctx, "ev-f1")
	if v1b != v1+1 {
		t.Fatalf("role change is a real mutation and must bump the version: %d -> %d", v1, v1b)
	}
	// ★ 完全相同的重复绑定是幂等操作, 不得凭空抬版本(否则前端重试会误伤乐观并发)。
	if code, _ := bindEvidence(t, s, "ev-f1", `{"traffic_id":101,"role":"proof"}`); code != 200 {
		t.Fatalf("idempotent rebind failed: %d", code)
	}
	if v := evidenceVersion(t, s, ctx, "ev-f1"); v != v1b {
		t.Fatalf("idempotent rebind must not bump the version: %d -> %d", v1b, v)
	}
	// 解绑同样抬版本。
	req := httptest.NewRequest("DELETE", "/api/findings/ev-f1/evidence/101", nil)
	req.SetPathValue("id", "ev-f1")
	req.SetPathValue("traffic_id", "101")
	rec := httptest.NewRecorder()
	s.unbindFindingEvidence(rec, req)
	if rec.Code != 200 {
		t.Fatalf("unbind failed: %d %s", rec.Code, rec.Body.String())
	}
	v2 := evidenceVersion(t, s, ctx, "ev-f1")
	if v2 != v1b+1 {
		t.Fatalf("version must increment on unbind: %d -> %d", v1b, v2)
	}
	// 解绑不存在的绑定必须 404, 且不得抬版本。
	req2 := httptest.NewRequest("DELETE", "/api/findings/ev-f1/evidence/101", nil)
	req2.SetPathValue("id", "ev-f1")
	req2.SetPathValue("traffic_id", "101")
	rec2 := httptest.NewRecorder()
	s.unbindFindingEvidence(rec2, req2)
	if rec2.Code != 404 {
		t.Errorf("unbinding a missing binding must be 404, got %d", rec2.Code)
	}
	if v := evidenceVersion(t, s, ctx, "ev-f1"); v != v2 {
		t.Errorf("failed unbind must not bump the version: %d -> %d", v2, v)
	}
	// 不影响别的发现。
	if v := evidenceVersion(t, s, ctx, "ev-f2"); v != v0 {
		t.Errorf("other finding version changed: %d", v)
	}
}

// 跨任务绑定必须拒绝 —— 否则证据可以张冠李戴。
func TestEvidenceBindingRejectsCrossTask(t *testing.T) {
	s, _ := evidenceFixture(t)
	code, out := bindEvidence(t, s, "ev-f1", `{"traffic_id":901,"role":"proof"}`)
	if code == 200 {
		t.Fatal("cross-task binding must be rejected")
	}
	if code != 400 && code != 409 {
		t.Errorf("expected 400/409, got %d", code)
	}
	if out["error"] == nil {
		t.Error("rejection must explain why")
	}
}

// 非法 role / 不存在的 traffic / 不存在的 finding 一律拒绝。
func TestEvidenceBindingValidatesInput(t *testing.T) {
	s, _ := evidenceFixture(t)
	for _, body := range []string{
		`{"traffic_id":101,"role":"bogus"}`,
		`{"traffic_id":101}`,
		`{"traffic_id":99999,"role":"proof"}`,
		`{"role":"proof"}`,
		`not json`,
	} {
		if code, _ := bindEvidence(t, s, "ev-f1", body); code == 200 {
			t.Errorf("invalid body must be rejected: %s", body)
		}
	}
	if code, _ := bindEvidence(t, s, "no-such-finding", `{"traffic_id":101,"role":"proof"}`); code != 404 {
		t.Errorf("missing finding must be 404, got %d", code)
	}
}

// 任务发现接口必须回传结构化绑定, 供抽屉按角色分组展示。
func TestTaskFindingsExposeEvidenceBindings(t *testing.T) {
	s, _ := evidenceFixture(t)
	for _, b := range []string{
		`{"traffic_id":101,"role":"baseline","note":"victim session"}`,
		`{"traffic_id":102,"role":"proof","note":"cross-account read"}`,
		`{"traffic_id":103,"role":"verification","note":"after fix"}`,
	} {
		if code, _ := bindEvidence(t, s, "ev-f1", b); code != 200 {
			t.Fatalf("bind failed: %d", code)
		}
	}
	req := httptest.NewRequest("GET", "/api/tasks/ev-task/findings", nil)
	req.SetPathValue("id", "ev-task")
	rec := httptest.NewRecorder()
	s.taskFindings(rec, req)
	if rec.Code != 200 {
		t.Fatalf("taskFindings: %d", rec.Code)
	}
	var list []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	var f1 map[string]any
	for _, f := range list {
		if f["id"] == "ev-f1" {
			f1 = f
		}
	}
	if f1 == nil {
		t.Fatal("ev-f1 missing")
	}
	// 前端绑定证据要按同任务拉流量, 发现必须自带 task_id。
	if f1["task_id"] != "ev-task" {
		t.Errorf("finding must expose task_id, got %#v", f1["task_id"])
	}
	if v, ok := f1["evidence_version"].(float64); !ok || int(v) != 3 {
		t.Errorf("evidence_version must be exposed, got %#v", f1["evidence_version"])
	}
	binds, ok := f1["evidence_bindings"].([]any)
	if !ok || len(binds) != 3 {
		t.Fatalf("evidence_bindings missing or wrong count: %#v", f1["evidence_bindings"])
	}
	roles := map[string]bool{}
	for _, b := range binds {
		m := b.(map[string]any)
		roles[m["role"].(string)] = true
		for _, k := range []string{"traffic_id", "note", "position", "url", "method", "status_code"} {
			if _, ok := m[k]; !ok {
				t.Errorf("binding missing %s: %#v", k, m)
			}
		}
	}
	for _, r := range []string{"baseline", "proof", "verification"} {
		if !roles[r] {
			t.Errorf("role %s missing", r)
		}
	}
	// 未绑定的发现回传空数组而不是 null(前端不必写兜底)。
	for _, f := range list {
		if f["id"] == "ev-f2" {
			if arr, ok := f["evidence_bindings"].([]any); !ok || len(arr) != 0 {
				t.Errorf("unbound finding must expose an empty array, got %#v", f["evidence_bindings"])
			}
		}
	}
}

// ★ 重测诚实性: 只创建跟踪意图 + 记录状态, 绝不自动裁决「已修复/仍存在」。
func TestRetestCreatesTrackedIntentWithoutVerdict(t *testing.T) {
	s, ctx := evidenceFixture(t)
	if code, _ := bindEvidence(t, s, "ev-f1", `{"traffic_id":102,"role":"proof"}`); code != 200 {
		t.Fatalf("bind failed: %d", code)
	}
	req := httptest.NewRequest("POST", "/api/findings/ev-f1/retest", strings.NewReader(`{"note":"re-check after patch"}`))
	req.SetPathValue("id", "ev-f1")
	rec := httptest.NewRecorder()
	s.retestFinding(rec, req)
	if rec.Code != 200 {
		t.Fatalf("retest failed: %d %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["intent_id"] == nil || out["intent_id"] == "" {
		t.Fatal("retest must create a tracked intent")
	}
	// 不得回传任何裁决字段。
	for _, forbidden := range []string{"verdict", "fixed", "still_vulnerable", "resolved"} {
		if _, ok := out[forbidden]; ok {
			t.Errorf("retest must not produce a verdict field %q", forbidden)
		}
	}
	// findings.status 不得被自动改成 fixed/rejected。
	var status string
	if err := s.pool.QueryRow(ctx, `SELECT status FROM findings WHERE id='ev-f1'`).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "open" {
		t.Errorf("retest must not auto-adjudicate the finding, status=%s", status)
	}
	// 意图目标必须落在原任务 scope 内, 且目标文本含原证据路径(可复用, 不硬编码靶机)。
	var objective, target, taskID string
	if err := s.pool.QueryRow(ctx, `SELECT objective, target, task_id FROM intents WHERE id=$1`,
		out["intent_id"]).Scan(&objective, &target, &taskID); err != nil {
		t.Fatal(err)
	}
	if taskID != "ev-task" {
		t.Errorf("retest intent must stay in the original task, got %s", taskID)
	}
	if !strings.Contains(objective, "/api/orders/2") {
		t.Errorf("retest objective must reference the bound evidence path, got %q", objective)
	}
	if target != "t.test" {
		t.Errorf("retest target must come from the evidence host, got %q", target)
	}
	// 重测请求必须留痕在活动流。
	var n int
	if err := s.pool.QueryRow(ctx, `
		SELECT count(*) FROM activity WHERE task_id='ev-task' AND payload::text LIKE '%retest requested%'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Error("retest must be auditable in the activity stream")
	}
}

// 没有绑定证据时重测必须拒绝 —— 无证据的重测无法复现, 只是浪费预算。
func TestRetestRequiresBoundEvidence(t *testing.T) {
	s, _ := evidenceFixture(t)
	req := httptest.NewRequest("POST", "/api/findings/ev-f2/retest", strings.NewReader(`{}`))
	req.SetPathValue("id", "ev-f2")
	rec := httptest.NewRecorder()
	s.retestFinding(rec, req)
	if rec.Code == 200 {
		t.Fatal("retest without bound evidence must be rejected")
	}
}

// 流量详情必须回传真实请求/响应体, 且截断显式标注 —— 半截响应被当成完整
// 响应会制造错误的安全结论。
func TestTrafficDetailExposesBodiesAndTruncation(t *testing.T) {
	s, ctx := evidenceFixture(t)
	if _, err := s.pool.Exec(ctx, `
		UPDATE traffic SET req_body='{"actor":"victim"}', resp_body='{"owner":"other"}' WHERE id=102`); err != nil {
		t.Fatal(err)
	}
	get := func(id string) (int, map[string]any) {
		req := httptest.NewRequest("GET", "/api/traffic/"+id, nil)
		req.SetPathValue("id", id)
		rec := httptest.NewRecorder()
		s.trafficDetail(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	code, out := get("102")
	if code != 200 {
		t.Fatalf("traffic detail: %d %v", code, out)
	}
	if out["req_body"] != `{"actor":"victim"}` || out["resp_body"] != `{"owner":"other"}` {
		t.Errorf("bodies must be returned verbatim: %#v", out)
	}
	if out["resp_truncated"] != false || out["req_truncated"] != false {
		t.Errorf("small bodies must not be flagged truncated: %#v", out)
	}
	if out["resp_len"].(float64) != 17 {
		t.Errorf("resp_len must be the FULL length, got %#v", out["resp_len"])
	}
	// 超大响应体: 截断且显式标注, 长度仍是全量。
	big := strings.Repeat("A", 70<<10)
	if _, err := s.pool.Exec(ctx, `UPDATE traffic SET resp_body=$1 WHERE id=103`, big); err != nil {
		t.Fatal(err)
	}
	_, out = get("103")
	if out["resp_truncated"] != true {
		t.Error("oversized body must be flagged truncated")
	}
	if int(out["resp_len"].(float64)) != len(big) {
		t.Errorf("resp_len must stay the full length: %#v", out["resp_len"])
	}
	if len(out["resp_body"].(string)) >= len(big) {
		t.Error("oversized body must actually be capped")
	}
	if c, _ := get("99999"); c != 404 {
		t.Errorf("missing record must be 404, got %d", c)
	}
	if c, _ := get("abc"); c != 400 {
		t.Errorf("invalid id must be 400, got %d", c)
	}
}

// 迁移可重复执行。
func TestEvidenceBindingMigrationIsIdempotent(t *testing.T) {
	s, ctx := evidenceFixture(t)
	if code, _ := bindEvidence(t, s, "ev-f1", `{"traffic_id":101,"role":"proof"}`); code != 200 {
		t.Fatalf("bind failed: %d", code)
	}
	for i := 0; i < 2; i++ {
		if _, err := s.pool.Exec(ctx, schemaSQL); err != nil {
			t.Fatalf("re-applying schema #%d: %v", i, err)
		}
	}
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM finding_traffic_bindings WHERE finding_id='ev-f1'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("migration must not drop bindings, got %d", n)
	}
}

func itoa64(n int64) string { return strconv.FormatInt(n, 10) }
