package server

// token_budget.go —— token 预算硬顶(#194, 借鉴 ARTEX token budget)。
// budget.max_input_tokens / max_output_tokens: 任务级累计硬顶, 0=不限
// (默认零回归)。数据源 llm_usage 累计记账 —— 与成本归因同一事实来源,
// 不另造计数器。命中即拒绝新的 LLM 调用:
//   - planner: 哨兵错误 → 轮次循环按预算耗尽口径收尾(保留已有发现);
//   - worker(internalLLM): 429 → runner 如实降级 salvage, 不伪造发现。
// 通用性: 判定只看记账数字, 与靶机类型/角色/模型无关。

import (
	"context"
	"encoding/json"
	"fmt"
)

// tokenBudgetGate: 纯判定。cap<=0 视为不限(缺省/负数都不虚构限制)。
func tokenBudgetGate(cap, used int64) (ok bool, c, u int64) {
	if cap <= 0 {
		return true, cap, used
	}
	return used < cap, cap, used
}

// tokenBudgetError: 显式哨兵消息(维度+上限+已用), 可 errors.Is 判别。
func tokenBudgetError(dim string, cap, used int64) error {
	return fmt.Errorf("%w: %s tokens %d/%d", errTokenBudgetExhausted, dim, used, cap)
}

// errTokenBudgetExhausted: 与 errTaskPaused 同范式 —— 轮次循环据此走
// 预算耗尽收尾(stopped + 缺口), 不打 failed、不静默退出。
var errTokenBudgetExhausted = fmt.Errorf("token budget exhausted")

// tokenTotals: 任务累计输入/输出 token(llm_usage 同源, 按任务隔离)。
func (s *Server) tokenTotals(ctx context.Context, taskID string) (int64, int64) {
	var in, out int64
	_ = s.pool.QueryRow(ctx, `
		SELECT coalesce(sum(prompt_tokens),0), coalesce(sum(completion_tokens),0)
		FROM llm_usage WHERE task_id=$1`, taskID).Scan(&in, &out)
	return in, out
}

// checkTokenBudget: 读任务 budget JSON 的两个硬顶并对照累计用量。
// 任务不存在/无 budget/字段缺省 → 放行(不虚构预算失败, 零回归)。
func (s *Server) checkTokenBudget(ctx context.Context, taskID string) error {
	var budgetB []byte
	if err := s.pool.QueryRow(ctx, `SELECT budget FROM tasks WHERE id=$1`, taskID).Scan(&budgetB); err != nil {
		return nil
	}
	var b struct {
		MaxInputTokens  int64 `json:"max_input_tokens"`
		MaxOutputTokens int64 `json:"max_output_tokens"`
	}
	if json.Unmarshal(budgetB, &b) != nil {
		return nil
	}
	if b.MaxInputTokens <= 0 && b.MaxOutputTokens <= 0 {
		return nil // 未配置硬顶: 不查库, 零开销零回归
	}
	in, out := s.tokenTotals(ctx, taskID)
	if ok, c, u := tokenBudgetGate(b.MaxInputTokens, in); !ok {
		return tokenBudgetError("input", c, u)
	}
	if ok, c, u := tokenBudgetGate(b.MaxOutputTokens, out); !ok {
		return tokenBudgetError("output", c, u)
	}
	return nil
}