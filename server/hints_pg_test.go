package server

// hints_pg_test.go —— Chat steering(操作员引导)PG 契约(2026-12-25)。
// 借鉴 ARTEX MainAgent chat steering: 操作员随时给任务下达自然语言引导,
// planner 每轮决策前消费未处理引导, worker claim 时同样带上。
// 信任边界: hint 是「建议」不是「授权」——
//   1. 绝不改变任务 scope(派单预检 targetInScope 不变);
//   2. 不绕过审批/guard/deny;
//   3. 消费即标记 consumed_round, 不重复注入烧上下文;
//   4. 下达留痕(activity + 审计链), 谁在何时说了什么可审。

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func hintsFixture(t *testing.T) (*Server, context.Context) {
	t.Helper()
	s, ctx := llmPoolFixture(t)
	if _, err := s.pool.Exec(ctx, `INSERT INTO tasks(id,title,status,scope) VALUES('h-task','synthetic','running','["shop.test"]')`); err != nil {
		t.Fatal(err)
	}
	return s, ctx
}

func postHint(t *testing.T, s *Server, taskID, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("POST", "/api/tasks/"+taskID+"/hints", strings.NewReader(body))
	req.SetPathValue("id", taskID)
	rec := httptest.NewRecorder()
	s.createHint(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// 创建: 空文本 400; 合法落库 pending; 超长截断不 500。
func TestHintCreateValidationPostgresOptional(t *testing.T) {
	s, _ := hintsFixture(t)
	if code, _ := postHint(t, s, "h-task", `{"text":"  "}`); code != 400 {
		t.Fatalf("empty hint must be 400, got %d", code)
	}
	if code, _ := postHint(t, s, "h-none", `{"text":"x"}`); code != 404 {
		t.Fatalf("unknown task must be 404, got %d", code)
	}
	code, out := postHint(t, s, "h-task", `{"text":"优先测支付回调的验签逻辑"}`)
	if code != 200 || out["id"] == nil {
		t.Fatalf("valid hint must persist: %d %v", code, out)
	}
	code, _ = postHint(t, s, "h-task", `{"text":"`+strings.Repeat("长", 9000)+`"}`)
	if code != 200 {
		t.Fatalf("overlong hint must be truncated not rejected: %d", code)
	}
}

// 消费: buildSituation 注入未消费 hint 且带「不扩权」边界声明;
// 消费后标记 consumed_round, 下一轮不再重复注入。
func TestHintConsumedBySituationPostgresOptional(t *testing.T) {
	s, ctx := hintsFixture(t)
	code, out := postHint(t, s, "h-task", `{"text":"focus on payment callback signature"}`)
	if code != 200 {
		t.Fatalf("create: %d", code)
	}
	hid := out["id"].(string)
	sit := s.buildSituation(ctx, "h-task", []string{"shop.test"}, 2)
	if !strings.Contains(sit, "focus on payment callback signature") {
		t.Fatal("unconsumed hint must be injected into planner situation")
	}
	if !strings.Contains(sit, "do NOT expand scope") {
		t.Fatal("hint injection must carry the no-scope-expansion boundary")
	}
	var consumedRound int
	if err := s.pool.QueryRow(ctx, `SELECT coalesce(consumed_round,0) FROM operator_hints WHERE id=$1`, hid).Scan(&consumedRound); err != nil {
		t.Fatal(err)
	}
	if consumedRound != 2 {
		t.Fatalf("hint must be marked consumed at round 2, got %d", consumedRound)
	}
	sit2 := s.buildSituation(ctx, "h-task", []string{"shop.test"}, 3)
	if strings.Contains(sit2, "focus on payment callback signature") {
		t.Fatal("consumed hint must not be re-injected next round")
	}
}

// worker claim 同样带上未消费 hint(执行面也能听到操作员引导)。
func TestHintDeliveredViaClaimPostgresOptional(t *testing.T) {
	s, ctx := hintsFixture(t)
	if _, err := s.pool.Exec(ctx, `INSERT INTO intents(id,task_id,objective,target,status) VALUES('h-i1','h-task','probe checkout','shop.test','pending')`); err != nil {
		t.Fatal(err)
	}
	if code, _ := postHint(t, s, "h-task", `{"text":"try gift-card scene on checkout"}`); code != 200 {
		t.Fatal("create hint failed")
	}
	req := httptest.NewRequest("POST", "/api/internal/claim", strings.NewReader(`{"intent_id":"h-i1"}`))
	rec := httptest.NewRecorder()
	s.internalClaim(rec, req)
	if rec.Code != 200 {
		t.Fatalf("claim: %d %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	hints, _ := out["operator_hints"].([]any)
	if len(hints) != 1 || !strings.Contains(hints[0].(string), "gift-card") {
		t.Fatalf("claim must deliver pending hints, got %v", out["operator_hints"])
	}
}

// API 列表: 按任务过滤, 新→旧, 带 consumed_round。
func TestHintListPostgresOptional(t *testing.T) {
	s, _ := hintsFixture(t)
	postHint(t, s, "h-task", `{"text":"first"}`)
	postHint(t, s, "h-task", `{"text":"second"}`)
	req := httptest.NewRequest("GET", "/api/tasks/h-task/hints", nil)
	req.SetPathValue("id", "h-task")
	rec := httptest.NewRecorder()
	s.listHints(rec, req)
	if rec.Code != 200 {
		t.Fatalf("list: %d", rec.Code)
	}
	var out struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Items) != 2 || out.Items[0]["text"] != "second" {
		t.Fatalf("list must be newest-first with both hints: %v", out.Items)
	}
	if _, ok := out.Items[0]["consumed_round"]; !ok {
		t.Fatal("list must expose consumed_round for auditability")
	}
}

// 删除任务级联清理 hints(不留孤儿行混进别的任务)。
func TestHintCascadeOnTaskDeletePostgresOptional(t *testing.T) {
	s, ctx := hintsFixture(t)
	postHint(t, s, "h-task", `{"text":"x"}`)
	req := httptest.NewRequest("DELETE", "/api/tasks/h-task", nil)
	req.SetPathValue("id", "h-task")
	rec := httptest.NewRecorder()
	s.sseHub = NewSSEHub()
	s.deleteTask(rec, req)
	if rec.Code != 200 {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
	}
	var n int
	_ = s.pool.QueryRow(ctx, `SELECT count(*) FROM operator_hints WHERE task_id='h-task'`).Scan(&n)
	if n != 0 {
		t.Fatalf("hints must cascade on task delete, %d orphans", n)
	}
}