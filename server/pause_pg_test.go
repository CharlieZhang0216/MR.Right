package server

// pause_pg_test.go —— pause/drain/resume 任务控制 PG 契约(2026-12-25)。
// 借鉴 ARTEX pause/resume: stop 是硬停(杀沙箱), pause 是软停 ——
// 在飞意图跑完写回(drain), 不再派新意图; resume 从轮次水位续跑。
// 信任边界:
//   1. pause 不丢数据: 在飞 worker 的写回/审计全部落库后才挂起;
//   2. paused 任务不可被 claim(执行面第二道闸, 与 requires 闸同层);
//   3. resume 复用 startPlannerFrom 水位续接, 预算不翻倍(ADR-015b);
//   4. 状态机白名单: 只有 running 可 pause, 只有 paused 可 resume。

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func pauseFixture(t *testing.T) (*Server, context.Context) {
	t.Helper()
	s, ctx := llmPoolFixture(t)
	if _, err := s.pool.Exec(ctx, `INSERT INTO tasks(id,title,status,scope) VALUES('p-task','synthetic','running','["shop.test"]')`); err != nil {
		t.Fatal(err)
	}
	return s, ctx
}

func controlTaskReq(t *testing.T, s *Server, taskID, action string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("POST", "/api/tasks/"+taskID+"/control", strings.NewReader(`{"action":"`+action+`"}`))
	req.SetPathValue("id", taskID)
	rec := httptest.NewRecorder()
	s.controlTask(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func taskStatus(t *testing.T, s *Server, ctx context.Context, id string) string {
	t.Helper()
	var st string
	if err := s.pool.QueryRow(ctx, `SELECT status FROM tasks WHERE id=$1`, id).Scan(&st); err != nil {
		t.Fatal(err)
	}
	return st
}

// 状态机: running→pause→paused; paused→resume→running; 非法转移 409。
func TestPauseResumeStateMachinePostgresOptional(t *testing.T) {
	s, ctx := pauseFixture(t)
	if code, _ := controlTaskReq(t, s, "p-task", "pause"); code != 200 {
		t.Fatalf("pause running task must be 200, got %d", code)
	}
	if st := taskStatus(t, s, ctx, "p-task"); st != "paused" {
		t.Fatalf("task must be paused, got %s", st)
	}
	// paused 再 pause → 409(幂等拒绝, 不静默)
	if code, _ := controlTaskReq(t, s, "p-task", "pause"); code != 409 {
		t.Fatalf("double pause must be 409, got %d", code)
	}
	// created 任务不可 pause
	if _, err := s.pool.Exec(ctx, `INSERT INTO tasks(id,title,status,scope) VALUES('p-created','c','created','["shop.test"]')`); err != nil {
		t.Fatal(err)
	}
	if code, _ := controlTaskReq(t, s, "p-created", "pause"); code != 409 {
		t.Fatalf("pause created task must be 409, got %d", code)
	}
	// resume 非 paused → 409
	if code, _ := controlTaskReq(t, s, "p-created", "resume"); code != 409 {
		t.Fatalf("resume created task must be 409, got %d", code)
	}
	// resume paused → 200 + running(planner 协程会因无 LLM 配置 failed,
	// 状态断言只看控制面转移本身: startPlannerFrom 先置 running)
	if code, _ := controlTaskReq(t, s, "p-task", "resume"); code != 200 {
		t.Fatalf("resume paused task must be 200, got %d", code)
	}
	if st := taskStatus(t, s, ctx, "p-task"); st == "paused" {
		t.Fatal("resume must leave paused state")
	}
	s.stopPlanner("p-task")
}

// paused 任务不可被 claim —— 执行面第二道闸。
func TestPausedTaskBlocksClaimPostgresOptional(t *testing.T) {
	s, ctx := pauseFixture(t)
	if _, err := s.pool.Exec(ctx, `INSERT INTO intents(id,task_id,objective,target,status) VALUES('p-i1','p-task','probe','shop.test','pending')`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE tasks SET status='paused' WHERE id='p-task'`); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/internal/claim", strings.NewReader(`{"intent_id":"p-i1"}`))
	rec := httptest.NewRecorder()
	s.internalClaim(rec, req)
	if rec.Code != 409 {
		t.Fatalf("claim on paused task must be 409, got %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "paused") {
		t.Fatalf("409 must explain paused state, got %s", rec.Body.String())
	}
	// 意图状态不得被改动(仍 pending, resume 后可续)
	var st string
	_ = s.pool.QueryRow(ctx, `SELECT status FROM intents WHERE id='p-i1'`).Scan(&st)
	if st != "pending" {
		t.Fatalf("blocked claim must not mutate intent, got %s", st)
	}
}

// pause 的 drain 语义: pauseTask 只取消 planner 派单, 不杀沙箱;
// 在飞意图写回照常落库。用 sandboxRunner 注入点模拟在飞执行。
func TestPauseDrainsInflightWritebackPostgresOptional(t *testing.T) {
	s, ctx := pauseFixture(t)
	if _, err := s.pool.Exec(ctx, `INSERT INTO intents(id,task_id,objective,target,status) VALUES('p-i2','p-task','probe','shop.test','running')`); err != nil {
		t.Fatal(err)
	}
	s.pauseTask("p-task")
	if st := taskStatus(t, s, ctx, "p-task"); st != "paused" {
		t.Fatalf("pauseTask must set paused, got %s", st)
	}
	// drain: 在飞意图的 finish 写回不受 pause 影响(与 stop 的硬杀区分)
	req := httptest.NewRequest("POST", "/api/internal/finish", strings.NewReader(
		`{"intent_id":"p-i2","status":"done","summary":"drained writeback"}`))
	rec := httptest.NewRecorder()
	s.internalFinish(rec, req)
	if rec.Code != 200 {
		t.Fatalf("inflight finish during pause must succeed: %d %s", rec.Code, rec.Body.String())
	}
	var st, summary string
	_ = s.pool.QueryRow(ctx, `SELECT status, summary FROM intents WHERE id='p-i2'`).Scan(&st, &summary)
	if st != "done" || summary != "drained writeback" {
		t.Fatalf("drain must persist writeback, got %s / %s", st, summary)
	}
	// pause 不得把在飞意图打成 failed(stop 才这么做)
	if st == "failed" {
		t.Fatal("pause must not fail inflight intents")
	}
}

// 重启恢复: paused 任务保持 paused(不是孤儿 running, 不自动续跑)。
func TestPausedSurvivesRestartRecoveryPostgresOptional(t *testing.T) {
	s, ctx := pauseFixture(t)
	if _, err := s.pool.Exec(ctx, `UPDATE tasks SET status='paused' WHERE id='p-task'`); err != nil {
		t.Fatal(err)
	}
	s.recoverOnStartup()
	if st := taskStatus(t, s, ctx, "p-task"); st != "paused" {
		t.Fatalf("paused must survive restart recovery, got %s", st)
	}
}