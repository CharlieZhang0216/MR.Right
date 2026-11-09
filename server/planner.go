package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/charlie/mrright/core/llm"
)

// Planner: 每任务一个循环(事件驱动简化版: 轮次驱动)。
// 每轮: 读态势(scope/资产/意图/发现) → LLM 决策(派意图或宣告完成) → 等待本轮 worker 全部结束 → 下一轮。
// Phase 0 不做 debounce 唤醒与共享 todolist(Phase 1 按架构版 §3.1 补)。

type budget struct {
	MaxRounds int `json:"max_rounds"`
	Workers   int `json:"workers"`
	MaxTurns  int `json:"max_turns"`
}

func (s *Server) startPlanner(taskID string) {
	s.mu.Lock()
	if _, ok := s.planners[taskID]; ok {
		s.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.planners[taskID] = cancel
	s.mu.Unlock()

	_, _ = s.pool.Exec(ctx, `UPDATE tasks SET status='running', updated_at=now() WHERE id=$1`, taskID)
	s.logActivity(ctx, taskID, "", "system", map[string]any{"msg": "planner started"})
	go s.plannerLoop(ctx, taskID)
}

func (s *Server) stopPlanner(taskID string) {
	s.mu.Lock()
	cancel, ok := s.planners[taskID]
	delete(s.planners, taskID)
	s.mu.Unlock()
	if ok {
		cancel()
	}
	s.stopSandbox(taskID)
	ctx, c := context.WithTimeout(context.Background(), 5*time.Second)
	defer c()
	_, _ = s.pool.Exec(ctx, `UPDATE tasks SET status='stopped', updated_at=now() WHERE id=$1 AND status='running'`, taskID)
	s.logActivity(ctx, taskID, "", "system", map[string]any{"msg": "task stopped by user"})
}

func (s *Server) finishTask(taskID, status, result string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, _ = s.pool.Exec(ctx, `UPDATE tasks SET status=$2, result=$3, updated_at=now() WHERE id=$1`, taskID, status, result)
	s.logActivity(ctx, taskID, "", "system", map[string]any{"msg": "task " + status, "result": result})
	s.stopSandbox(taskID)
	s.mu.Lock()
	delete(s.planners, taskID)
	s.mu.Unlock()
}

func (s *Server) plannerLoop(ctx context.Context, taskID string) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[planner %s] panic: %v", taskID, r)
			s.finishTask(taskID, "failed", fmt.Sprintf("planner panic: %v", r))
		}
		s.mu.Lock()
		delete(s.planners, taskID)
		s.mu.Unlock()
	}()

	prov, b, scope, goal, title, err := s.plannerContext(ctx, taskID)
	if err != nil {
		s.finishTask(taskID, "failed", err.Error())
		return
	}

	for round := 1; round <= b.MaxRounds; round++ {
		select {
		case <-ctx.Done():
			return
		default:
		}

		situation := s.buildSituation(ctx, taskID, scope, round)
		decision, err := s.askPlanner(ctx, prov, title, goal, scope, situation, round, b.MaxRounds)
		if err != nil {
			s.finishTask(taskID, "failed", "planner llm error: "+err.Error())
			return
		}
		s.recordLLMUsage(ctx, taskID, "planner", prov, decision.usage)

		if decision.done {
			s.finishTask(taskID, "done", decision.summary)
			return
		}
		if len(decision.intents) == 0 {
			// 无新方向 = 收敛
			s.finishTask(taskID, "done", decision.summaryOr("no new directions; exploration converged"))
			return
		}

		s.logActivity(ctx, taskID, "", "plan", map[string]any{
			"round": round, "reasoning": decision.reasoning, "intents": decision.intents,
		})

		// 落库意图
		var ids []string
		for i, in := range decision.intents {
			if i >= b.Workers {
				break // 每轮最多并发 workers 条
			}
			var id string
			err := s.pool.QueryRow(ctx, `
				INSERT INTO intents(task_id, round, seq, objective, target)
				VALUES($1,$2,$3,$4,$5) RETURNING id`,
				taskID, round, i+1, in.Objective, in.Target).Scan(&id)
			if err != nil {
				log.Printf("[planner %s] insert intent: %v", taskID, err)
				continue
			}
			ids = append(ids, id)
			s.logActivity(ctx, taskID, id, "system", map[string]any{"msg": "intent created", "objective": in.Objective, "target": in.Target})
		}
		if len(ids) == 0 {
			s.finishTask(taskID, "failed", "could not persist intents")
			return
		}

		// 起沙箱 runner 执行本轮意图
		if err := s.runSandbox(ctx, taskID, ids, b.MaxTurns); err != nil {
			s.logActivity(ctx, taskID, "", "system", map[string]any{"msg": "sandbox round failed: " + err.Error()})
			// 单轮失败不终止任务, 下一轮 planner 会看到失败状态
			for _, id := range ids {
				_, _ = s.pool.Exec(ctx, `UPDATE intents SET status='failed', updated_at=now() WHERE id=$1 AND status IN ('pending','claimed','running')`, id)
			}
		}
	}
	s.finishTask(taskID, "done", fmt.Sprintf("budget exhausted after %d rounds", b.MaxRounds))
}

func (s *Server) plannerContext(ctx context.Context, taskID string) (*llm.Provider, budget, []string, string, string, error) {
	apiKey := s.setting(ctx, "llm.api_key", "")
	if apiKey == "" {
		return nil, budget{}, nil, "", "", fmt.Errorf("LLM not configured: set api_key in /api/llm or env at startup")
	}
	prov := llm.New(llm.Config{
		BaseURL: s.setting(ctx, "llm.base_url", "https://api.deepseek.com/v1"),
		APIKey:  apiKey,
		Model:   s.setting(ctx, "llm.model", "deepseek-chat"),
	})
	var scopeB, budgetB []byte
	var goal, title string
	err := s.pool.QueryRow(ctx, `SELECT title, goal, scope, budget FROM tasks WHERE id=$1`, taskID).
		Scan(&title, &goal, &scopeB, &budgetB)
	if err != nil {
		return nil, budget{}, nil, "", "", err
	}
	var scope []string
	_ = json.Unmarshal(scopeB, &scope)
	var b budget
	_ = json.Unmarshal(budgetB, &b)
	return prov, b, scope, goal, title, nil
}

type plannerDecision struct {
	intents   []plannerIntent
	done      bool
	reasoning string
	summary   string
	usage     llm.Usage
}

func (d plannerDecision) summaryOr(def string) string {
	if d.summary != "" {
		return d.summary
	}
	return def
}

type plannerIntent struct {
	Objective string `json:"objective"`
	Target    string `json:"target"`
}

const plannerSystem = `You are the planner of MR.Right, an autonomous penetration-testing platform operating ONLY against explicitly authorized targets.
Your job: read the situation and dispatch a small number of exploration intents for workers, OR declare the goal achieved.

Rules:
- Only dispatch intents whose target is within the authorized scope list.
- Prefer 1-2 focused intents per round over many vague ones.
- Do not repeat intents that already ran with the same objective+target (check history).
- Think in attack-chain order: reconnaissance -> service/app discovery -> vulnerability probing -> verification with evidence.
- Each intent must be independently executable by a worker with shell access to standard tools (curl, nmap may require approval, python3, etc).
- When the goal is proven or no new promising direction exists, respond done=true with a summary.

Respond with ONLY a JSON object:
{"done": false, "reasoning": "<short>", "intents": [{"objective": "<what to find out or verify>", "target": "<host or URL from scope>"}], "summary": ""}
or when finished:
{"done": true, "reasoning": "<short>", "intents": [], "summary": "<what was achieved, key findings>"}`

func (s *Server) askPlanner(ctx context.Context, prov *llm.Provider, title, goal string, scope []string, situation string, round, maxRounds int) (*plannerDecision, error) {
	user := fmt.Sprintf(`Task: %s
Goal: %s
Authorized scope (ONLY these may be targeted): %s
Round: %d/%d

%s`, title, goal, strings.Join(scope, ", "), round, maxRounds, situation)

	resp, err := prov.Complete(ctx, plannerSystem, []llm.Message{{Role: "user", Content: user}}, 1500)
	if err != nil {
		return nil, err
	}
	raw := llm.ExtractJSON(resp.Text)
	if raw == "" {
		return nil, fmt.Errorf("planner returned no JSON: %s", truncateStr(resp.Text, 200))
	}
	var out struct {
		Done      bool            `json:"done"`
		Reasoning string          `json:"reasoning"`
		Intents   []plannerIntent `json:"intents"`
		Summary   string          `json:"summary"`
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("planner JSON invalid: %w (raw=%.200s)", err, raw)
	}
	// 范围硬校验: 意图 target 必须命中 scope(planner 越界意图直接丢弃 —— 不信任 LLM 输出)
	valid := out.Intents[:0]
	for _, in := range out.Intents {
		if s.targetInScope(in.Target, scope) {
			valid = append(valid, in)
		} else {
			log.Printf("[planner] dropped out-of-scope intent: target=%q", in.Target)
		}
	}
	out.Intents = valid
	return &plannerDecision{intents: out.Intents, done: out.Done, reasoning: out.Reasoning, summary: out.Summary, usage: resp.Usage}, nil
}

// targetInScope: 目标必须等于 scope 项、是其子域、或包含 scope 主机名。
func (s *Server) targetInScope(target string, scope []string) bool {
	t := strings.ToLower(strings.TrimSpace(target))
	if t == "" {
		return false
	}
	// 提取 host(去 scheme/port/path)
	t = strings.TrimPrefix(strings.TrimPrefix(t, "http://"), "https://")
	if i := strings.IndexAny(t, "/?#"); i >= 0 {
		t = t[:i]
	}
	if i := strings.LastIndex(t, ":"); i > 0 {
		t = t[:i]
	}
	for _, sc := range scope {
		sc = strings.ToLower(strings.TrimSpace(sc))
		if t == sc || strings.HasSuffix(t, "."+sc) || strings.Contains(sc, t) {
			return true
		}
	}
	return false
}

func (s *Server) buildSituation(ctx context.Context, taskID string, scope []string, round int) string {
	var sb strings.Builder
	sb.WriteString("== Current situation ==\n")

	// 资产
	rows, err := s.pool.Query(ctx, `SELECT kind, value, meta FROM assets WHERE task_id=$1 ORDER BY created_at LIMIT 40`, taskID)
	if err == nil {
		sb.WriteString("Assets discovered:\n")
		n := 0
		for rows.Next() {
			var kind, value, meta string
			if rows.Scan(&kind, &value, &meta) == nil {
				sb.WriteString(fmt.Sprintf("- [%s] %s %s\n", kind, value, meta))
				n++
			}
		}
		rows.Close()
		if n == 0 {
			sb.WriteString("(none yet)\n")
		}
	}

	// 已完成意图与结果
	rows, err = s.pool.Query(ctx, `SELECT round, objective, target, status, summary FROM intents WHERE task_id=$1 ORDER BY created_at LIMIT 40`, taskID)
	if err == nil {
		sb.WriteString("Intent history:\n")
		n := 0
		for rows.Next() {
			var r2 int
			var objective, target, st, summary string
			if rows.Scan(&r2, &objective, &target, &st, &summary) == nil {
				sb.WriteString(fmt.Sprintf("- (r%d) [%s] %s @%s -> %s\n", r2, st, objective, target, truncateStr(summary, 160)))
				n++
			}
		}
		rows.Close()
		if n == 0 {
			sb.WriteString("(none yet)\n")
		}
	}

	// 漏洞
	rows, err = s.pool.Query(ctx, `SELECT title, severity, status FROM findings WHERE task_id=$1 ORDER BY created_at LIMIT 20`, taskID)
	if err == nil {
		sb.WriteString("Findings:\n")
		n := 0
		for rows.Next() {
			var title, sev, st string
			if rows.Scan(&title, &sev, &st) == nil {
				sb.WriteString(fmt.Sprintf("- [%s/%s] %s\n", sev, st, title))
				n++
			}
		}
		rows.Close()
		if n == 0 {
			sb.WriteString("(none yet)\n")
		}
	}

	sb.WriteString(fmt.Sprintf("Scope: %s\n", strings.Join(scope, ", ")))
	return sb.String()
}

func (s *Server) recordLLMUsage(ctx context.Context, taskID, role string, prov *llm.Provider, u llm.Usage) {
	if u.PromptTokens == 0 && u.CompletionTokens == 0 {
		return
	}
	model := s.setting(ctx, "llm.model", "unknown")
	_, _ = s.pool.Exec(ctx,
		`INSERT INTO llm_usage(task_id, role, model, prompt_tokens, completion_tokens) VALUES($1,$2,$3,$4,$5)`,
		taskID, role, model, u.PromptTokens, u.CompletionTokens)
}

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
