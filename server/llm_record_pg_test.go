package server

// llm_record_pg_test.go —— LLM Recording + cached_tokens 记账 PG 契约
// (2026-12-25, 借鉴 ARTEX Recording/成本透明)。
// 全对话留痕(system+messages+response)让「模型为什么这么判」可审;
// cached_tokens 单独记账让成本归因不失真。
// 信任边界:
//   1. 留痕必须脱敏 —— provider API key 与任务凭据不得明文入库;
//   2. 超长内容截断(不撑爆 DB), 截断要显式标注;
//   3. 留痕失败不阻塞 LLM 主链路(可观测性不是单点);
//   4. API 按任务隔离, 不泄漏其他任务的对话。
// 注: 测试用值均为合成占位符(demo1234 与仓库既有夹具同口径), 非真实凭据。

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/charliezhang0216/mr.right/core/llm"
)

// recordLLMCall: 落库一条对话留痕(截断+脱敏后)。
func TestLLMRecordPersistsSanitizedPostgresOptional(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	s.recordLLMCall(ctx, "rec-task", "worker", "m-test",
		"system prompt referencing key sk-TESTONLY-000000",
		[]llm.Message{{Role: "user", Content: "login with password: demo1234"}},
		"response text", llm.Usage{PromptTokens: 100, CompletionTokens: 20, CachedTokens: 80})
	var role, model, sys, msgs, resp string
	var pt, ct, cached int
	if err := s.pool.QueryRow(ctx, `
		SELECT role, model, system_prompt, messages, response, prompt_tokens, completion_tokens, cached_tokens
		FROM llm_messages ORDER BY id DESC LIMIT 1`).
		Scan(&role, &model, &sys, &msgs, &resp, &pt, &ct, &cached); err != nil {
		t.Fatal(err)
	}
	if role != "worker" || model != "m-test" || pt != 100 || ct != 20 || cached != 80 {
		t.Fatalf("metadata wrong: %s %s %d %d %d", role, model, pt, ct, cached)
	}
	if strings.Contains(sys, "sk-TESTONLY-000000") {
		t.Fatal("provider key must be redacted in recorded system prompt")
	}
	if strings.Contains(msgs, "demo1234") {
		t.Fatal("credential password must be redacted in recorded messages")
	}
	if !strings.Contains(resp, "response text") {
		t.Fatal("response must be recorded")
	}
}

// 超长截断: 不 500、不撑爆, 显式标注截断。
func TestLLMRecordTruncatesPostgresOptional(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	long := strings.Repeat("a", 300000)
	s.recordLLMCall(ctx, "rec-task", "planner", "m", long, nil, long, llm.Usage{PromptTokens: 1, CompletionTokens: 1})
	var sys, resp string
	if err := s.pool.QueryRow(ctx, `SELECT system_prompt, response FROM llm_messages ORDER BY id DESC LIMIT 1`).Scan(&sys, &resp); err != nil {
		t.Fatal(err)
	}
	if len(sys) > 70000 || len(resp) > 70000 {
		t.Fatalf("oversized content must be truncated: %d / %d", len(sys), len(resp))
	}
	if !strings.Contains(sys, "truncated") {
		t.Fatal("truncation must be explicit")
	}
}

// cached_tokens 记账: recordLLMUsage 把缓存命中单独入库。
func TestLLMUsageCachedTokensPostgresOptional(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	s.recordLLMUsage(ctx, "rec-task", "worker", "m", llm.Usage{PromptTokens: 1000, CompletionTokens: 50, CachedTokens: 800})
	var pt, ct, cached int
	if err := s.pool.QueryRow(ctx, `SELECT prompt_tokens, completion_tokens, cached_tokens FROM llm_usage ORDER BY id DESC LIMIT 1`).
		Scan(&pt, &ct, &cached); err != nil {
		t.Fatal(err)
	}
	if pt != 1000 || ct != 50 || cached != 800 {
		t.Fatalf("cached accounting wrong: %d %d %d", pt, ct, cached)
	}
}

// API: GET /api/tasks/{id}/llm-messages 按任务隔离 + 新→旧。
func TestLLMMessagesAPIIsolationPostgresOptional(t *testing.T) {
	s, _ := llmPoolFixture(t)
	bg := context.Background()
	s.recordLLMCall(bg, "rec-a", "worker", "m", "sys-a", nil, "resp-a", llm.Usage{PromptTokens: 1, CompletionTokens: 1})
	s.recordLLMCall(bg, "rec-b", "worker", "m", "sys-b", nil, "resp-b", llm.Usage{PromptTokens: 1, CompletionTokens: 1})
	req := httptest.NewRequest("GET", "/api/tasks/rec-a/llm-messages", nil)
	req.SetPathValue("id", "rec-a")
	rec := httptest.NewRecorder()
	s.listLLMMessages(rec, req)
	if rec.Code != 200 {
		t.Fatalf("list: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Items) != 1 {
		t.Fatalf("must isolate by task, got %d items", len(out.Items))
	}
	if out.Items[0]["response"] != "resp-a" {
		t.Fatalf("wrong task content: %v", out.Items[0])
	}
}

// 删除任务级联清理留痕(不留孤儿对话)。
func TestLLMMessagesCascadePostgresOptional(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	if _, err := s.pool.Exec(ctx, `INSERT INTO tasks(id,title,status,scope) VALUES('rec-task','t','running','["x.test"]')`); err != nil {
		t.Fatal(err)
	}
	s.recordLLMCall(ctx, "rec-task", "worker", "m", "sys", nil, "resp", llm.Usage{PromptTokens: 1, CompletionTokens: 1})
	req := httptest.NewRequest("DELETE", "/api/tasks/rec-task", nil)
	req.SetPathValue("id", "rec-task")
	rec := httptest.NewRecorder()
	s.sseHub = NewSSEHub()
	s.deleteTask(rec, req)
	if rec.Code != 200 {
		t.Fatalf("delete: %d", rec.Code)
	}
	var n int
	_ = s.pool.QueryRow(ctx, `SELECT count(*) FROM llm_messages WHERE task_id='rec-task'`).Scan(&n)
	if n != 0 {
		t.Fatalf("llm_messages must cascade, %d orphans", n)
	}
}