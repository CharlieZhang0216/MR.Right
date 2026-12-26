package server

// pause_race_pg_test.go —— pause/resume 生命周期竞态契约(2026-12-26)。
//
// 背景(4K 商业演示录制实测): 对已完成任务点 Start 续跑, planner 在首个
// LLM 调用前就按预算耗尽收尾; 用户随后点 Pause→Resume, 画面却闪回
// stopped/Start —— 客户看到「暂停/续跑」按钮状态乱跳。根因是两条通用竞态:
//
//  1. finishTask 无条件 UPDATE 覆盖用户控制状态: planner 收尾与用户
//     stop/pause 并发时, 后者的 stopped/paused 被前者改写成 done/failed。
//     用户意图必须优先 —— 终态落库只允许从 running 转移(CAS)。
//  2. plannerLoop 的 defer 无条件 delete(s.planners, taskID): 旧协程退出
//     晚于 resume 注册新协程时, 会把新协程的 cancel 句柄删掉 —— 之后
//     pause/stop 找不到句柄, 新协程失控(继续派单/烧预算)。
//     defer 只允许清理**自己的**注册(身份比对)。
//
// 信任边界: 与靶机类型/模型/轮数无关, 任何任务的控制面语义都必须稳定。

import (
	"context"
	"testing"
	"time"
)

// PR-01: 用户 stop 先落库, planner 随后收尾 —— stopped 不得被覆盖。
// 收尾的活动留痕/沙箱回收照常(诚实呈现 planner 的结论), 但状态归用户。
func TestFinishTaskDoesNotOverrideUserStopPostgresOptional(t *testing.T) {
	s, ctx := pauseFixture(t)
	s.stopPlanner("p-task") // 用户硬停: running → stopped
	if st := taskStatus(t, s, ctx, "p-task"); st != "stopped" {
		t.Fatalf("stop must set stopped, got %s", st)
	}
	// planner 协程此刻才跑完(预算耗尽/覆盖闭合), 尝试落终态。
	s.finishTask("p-task", "done", "coverage frontier closed")
	if st := taskStatus(t, s, ctx, "p-task"); st != "stopped" {
		t.Fatalf("user stop must win over late planner finish, got %s", st)
	}
	// failed 同样不得覆盖(panic/LLM 错误路径与 done 同一闸门)。
	s.finishTask("p-task", "failed", "planner llm error: synthetic")
	if st := taskStatus(t, s, ctx, "p-task"); st != "stopped" {
		t.Fatalf("user stop must win over late planner failure, got %s", st)
	}
}

// PR-02: 用户 pause 先落库, planner 随后收尾 —— paused 不得被覆盖。
// paused 不是终态: 覆盖它会让 resume 409(只有 paused 可 resume), 断点续跑失效。
func TestFinishTaskDoesNotOverrideUserPausePostgresOptional(t *testing.T) {
	s, ctx := pauseFixture(t)
	if code, _ := controlTaskReq(t, s, "p-task", "pause"); code != 200 {
		t.Fatalf("pause: %d", code)
	}
	s.finishTask("p-task", "done", "coverage frontier closed")
	if st := taskStatus(t, s, ctx, "p-task"); st != "paused" {
		t.Fatalf("user pause must win over late planner finish, got %s", st)
	}
	// paused 保持可续跑(控制面契约不被收尾破坏)。
	if code, _ := controlTaskReq(t, s, "p-task", "resume"); code != 200 {
		t.Fatalf("resume after late finish must still work, got %d", code)
	}
	s.stopPlanner("p-task")
}

// PR-03: 正常路径零回归 —— running 任务的 planner 终态照常落库。
func TestFinishTaskFromRunningStillWorksPostgresOptional(t *testing.T) {
	s, ctx := pauseFixture(t)
	s.finishTask("p-task", "done", "coverage frontier closed")
	if st := taskStatus(t, s, ctx, "p-task"); st != "done" {
		t.Fatalf("running task must finish normally, got %s", st)
	}
	var result string
	_ = s.pool.QueryRow(ctx, `SELECT result FROM tasks WHERE id='p-task'`).Scan(&result)
	if result != "coverage frontier closed" {
		t.Fatalf("result must persist, got %q", result)
	}
}

// PR-04: 旧协程退出不得删掉新协程的注册句柄。
// 时序: start(旧) → pause(旧被取消) → resume(新注册) → 旧协程此刻才退出。
// 旧 defer 若无条件 delete, 新句柄丢失 → 后续 pause 找不到 cancel, 新协程失控。
func TestPlannerExitDoesNotDeleteNewerRegistrationPostgresOptional(t *testing.T) {
	s, _ := pauseFixture(t)
	// 无 LLM 配置: plannerLoop 在 plannerContext 即失败退出, 不烧任何预算。
	// 用句柄身份而不是状态断言 —— 状态会被失败收尾改写, 句柄不会。
	s.startPlannerFrom("p-task", 1)
	s.mu.Lock()
	oldReg, ok := s.planners["p-task"]
	s.mu.Unlock()
	if !ok {
		t.Fatal("start must register planner handle")
	}
	// 模拟 resume: 旧句柄被 pause 移除后, 新协程注册(独立指针身份)。
	s.mu.Lock()
	delete(s.planners, "p-task")
	newCtx, newCancel := context.WithCancel(context.Background())
	newReg := &plannerReg{cancel: newCancel}
	s.planners["p-task"] = newReg
	s.mu.Unlock()
	// 旧协程此刻退出, 执行与 plannerLoop defer 相同的清理路径。
	s.forgetPlannerIfSelf("p-task", oldReg)
	s.mu.Lock()
	cur, ok := s.planners["p-task"]
	s.mu.Unlock()
	if !ok {
		t.Fatal("old planner exit must not delete newer registration")
	}
	if cur != newReg {
		t.Fatal("newer registration identity must be preserved")
	}
	// 新句柄必须仍可取消(身份未被替换)。
	cur.cancel()
	select {
	case <-newCtx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("newer registration must remain cancellable")
	}
	// 自己的注册仍可正常清理(幂等)。
	s.forgetPlannerIfSelf("p-task", newReg)
	s.mu.Lock()
	_, ok = s.planners["p-task"]
	s.mu.Unlock()
	if ok {
		t.Fatal("self cleanup must remove own registration")
	}
	// 再清一次(协程已退出后的重复 defer)不得 panic、不得误删他人。
	s.forgetPlannerIfSelf("p-task", newReg)
}
