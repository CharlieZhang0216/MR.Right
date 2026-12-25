package server

// token_budget_test.go —— token 预算硬顶(#194, 借鉴 ARTEX token budget)契约。
// 语义: budget.max_input_tokens / max_output_tokens 是任务级累计硬顶,
// 0=不限(默认, 零回归)。数据源 llm_usage 累计记账(与成本归因同源),
// 命中即拒绝新的 LLM 调用 —— planner 按预算耗尽口径收尾(保留已有发现),
// worker 收到 429 后如实降级 salvage。
// 通用性: 判定只看记账数字, 与靶机类型/角色无关。

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/charliezhang0216/mr.right/core/llm"
)

// TB-01: 纯判定函数 —— 0=不限; 达界/越界=拒; 未达=放行。
func TestTokenBudgetGatePure(t *testing.T) {
	cases := []struct {
		name           string
		cap, used      int64
		wantOK         bool
		wantCap, wantU int64
	}{
		{"zero cap unlimited", 0, 999999, true, 0, 999999},
		{"under cap passes", 1000, 999, true, 1000, 999},
		{"at cap blocks", 1000, 1000, false, 1000, 1000},
		{"over cap blocks", 1000, 1200, false, 1000, 1200},
		{"negative cap treated unlimited", -5, 10, true, -5, 10},
	}
	for _, c := range cases {
		ok, cap, used := tokenBudgetGate(c.cap, c.used)
		if ok != c.wantOK || cap != c.wantCap || used != c.wantU {
			t.Errorf("%s: got (%v,%d,%d) want (%v,%d,%d)", c.name, ok, cap, used, c.wantOK, c.wantCap, c.wantU)
		}
	}
}

// TB-02: 哨兵错误可被 errors.Is 识别(与 errTaskPaused 同范式)。
func TestTokenBudgetSentinel(t *testing.T) {
	err := tokenBudgetError("input", 1000, 1000)
	if !strings.Contains(err.Error(), "token budget exhausted") {
		t.Fatalf("message must be explicit, got %q", err.Error())
	}
	if !strings.Contains(err.Error(), "input") {
		t.Fatalf("message must name the exhausted dimension, got %q", err.Error())
	}
}

// TB-03: PG —— tokenTotals 按任务累计输入/输出; checkTokenBudget 读任务
// budget JSON 判定; 0/缺省=不限(零回归)。
func TestTokenBudgetTotalsAndCheckPostgresOptional(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	if _, err := s.pool.Exec(ctx, `INSERT INTO tasks(id,title,status,scope,budget)
		VALUES('tb-task','t','running','["x.test"]','{"max_input_tokens":1000,"max_output_tokens":500}')`); err != nil {
		t.Fatal(err)
	}
	s.recordLLMUsage(ctx, "tb-task", "planner", "m", llm.Usage{PromptTokens: 600, CompletionTokens: 100})
	s.recordLLMUsage(ctx, "tb-task", "worker", "m", llm.Usage{PromptTokens: 300, CompletionTokens: 300})
	// 其他任务的用量绝不串账
	s.recordLLMUsage(ctx, "tb-other", "worker", "m", llm.Usage{PromptTokens: 99999, CompletionTokens: 99999})

	in, out := s.tokenTotals(ctx, "tb-task")
	if in != 900 || out != 400 {
		t.Fatalf("totals wrong: in=%d out=%d", in, out)
	}
	// 输入 900<1000, 输出 400<500 → 放行
	if err := s.checkTokenBudget(ctx, "tb-task"); err != nil {
		t.Fatalf("under budget must pass: %v", err)
	}
	// 再记 200 输出 → 输出 600>500 → 拒
	s.recordLLMUsage(ctx, "tb-task", "worker", "m", llm.Usage{PromptTokens: 1, CompletionTokens: 200})
	err := s.checkTokenBudget(ctx, "tb-task")
	if err == nil || !strings.Contains(err.Error(), "output") {
		t.Fatalf("output cap must block, got %v", err)
	}
	// 无 budget 字段的任务 → 不限(零回归)
	if _, err := s.pool.Exec(ctx, `INSERT INTO tasks(id,title,status,scope) VALUES('tb-free','t','running','["x.test"]')`); err != nil {
		t.Fatal(err)
	}
	s.recordLLMUsage(ctx, "tb-free", "worker", "m", llm.Usage{PromptTokens: 9999999, CompletionTokens: 9999999})
	if err := s.checkTokenBudget(ctx, "tb-free"); err != nil {
		t.Fatalf("absent caps must mean unlimited: %v", err)
	}
	// 不存在的任务 → 不限(不虚构预算失败)
	if err := s.checkTokenBudget(ctx, "tb-nonexistent"); err != nil {
		t.Fatalf("missing task must not fabricate budget error: %v", err)
	}
}

// TB-04: 轮次循环 —— token 硬顶命中按预算耗尽口径收尾(stopped + 缺口清单),
// 不打 failed、不静默; 未配置(gate nil)行为与引入前完全一致。
func TestPlannerRoundsTokenGatePostgresOptional(t *testing.T) {
	ops := plannerRoundOps{
		refresh: func() int { return 3 },
		gaps:    func() []string { return []string{"authz"} },
		decide: func(round, limit int, notice string) (*plannerDecision, error) {
			return nil, tokenBudgetError("input", 1000, 1200)
		},
		execute: func(round int, d *plannerDecision) error { return nil },
	}
	status, result := runPlannerRounds(context.Background(), 1, 3, 0, 3, ops)
	if status != "stopped" {
		t.Fatalf("token exhaustion must close as stopped (budget-exhausted semantics), got %q", status)
	}
	if !strings.Contains(result, "token budget exhausted") || !strings.Contains(result, "authz") {
		t.Fatalf("result must state token exhaustion and unresolved gaps, got %q", result)
	}
}

// TB-05: API —— createTask 透传 token 硬顶字段; internalLLM 达界 429
// (在 provider 调用之前拒绝, 不烧钱), 未达界/未配置不受影响。
func TestTokenBudgetAPIGatePostgresOptional(t *testing.T) {
	s, _ := llmPoolFixture(t)
	b := createTaskForBudgetTest(t, s,
		`{"title":"tb-api","scope":["mr-range"],"budget":{"max_input_tokens":1000,"max_output_tokens":500}}`)
	if b["max_input_tokens"] != float64(1000) || b["max_output_tokens"] != float64(500) {
		t.Fatalf("token caps must round-trip verbatim, got %v", b)
	}
	// 找到刚建的任务 id 并灌入超限用量
	var id string
	bg := context.Background()
	if err := s.pool.QueryRow(bg, `SELECT id FROM tasks WHERE title='tb-api'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	s.recordLLMUsage(bg, id, "worker", "m", llm.Usage{PromptTokens: 1000, CompletionTokens: 10})
	req := httptest.NewRequest("POST", "/api/internal/llm",
		strings.NewReader(`{"task_id":"`+id+`","role":"worker","system":"s","messages":[{"role":"user","content":"hi"}]}`))
	rec := httptest.NewRecorder()
	s.internalLLM(rec, req)
	if rec.Code != 429 {
		t.Fatalf("exhausted input cap must 429 before provider call, got %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "token budget exhausted") {
		t.Fatalf("429 body must be explicit, got %s", rec.Body.String())
	}
	// 未配置硬顶的任务: 闸门放行(走到 provider 缺失的 503, 而非 429)
	if _, err := s.pool.Exec(bg, `INSERT INTO tasks(id,title,status,scope) VALUES('tb-nocap','t','running','["x.test"]')`); err != nil {
		t.Fatal(err)
	}
	s.recordLLMUsage(bg, "tb-nocap", "worker", "m", llm.Usage{PromptTokens: 9999999, CompletionTokens: 9999999})
	req2 := httptest.NewRequest("POST", "/api/internal/llm",
		strings.NewReader(`{"task_id":"tb-nocap","role":"worker","system":"s","messages":[]}`))
	rec2 := httptest.NewRecorder()
	s.internalLLM(rec2, req2)
	if rec2.Code == 429 {
		t.Fatalf("absent caps must not gate: %s", rec2.Body.String())
	}
}