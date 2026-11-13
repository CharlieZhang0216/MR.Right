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
	// ★ Phase 2 动态预算: 基础轮次用完时, 若覆盖 frontier 仍有空白维度,
	// 自动追加最多 ExtendRounds 轮(未设置默认 2, 传负数禁用)。
	// 背景: Phase 1 demo-store V3/V5/V8 漏检均为"预算深度"问题——planner 已
	// 派了 session/business-logic 意图但轮次耗尽, 深链验证没机会执行。
	ExtendRounds int `json:"extend_rounds"`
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
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, _ = s.pool.Exec(ctx, `UPDATE tasks SET status=$2, result=$3, updated_at=now() WHERE id=$1`, taskID, status, result)
	s.logActivity(ctx, taskID, "", "system", map[string]any{"msg": "task " + status, "result": result})
	// ★ Phase 2-B: 终态后用 egress 流量留痕对高危发现做服务端佐证(独立于执行面)
	if status == "done" {
		s.corroborateFindings(ctx, taskID)
	}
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

	// ★ Phase 2 动态预算: 基础轮次用完后, 覆盖 frontier 仍有空白 → 自动追加扩展轮。
	extend := b.ExtendRounds
	if extend == 0 {
		extend = 2 // 未配置默认追加 2 轮
	}
	if extend < 0 {
		extend = 0 // 负数显式禁用
	}
	maxAllowed := b.MaxRounds + extend

	for round := 1; round <= maxAllowed; round++ {
		select {
		case <-ctx.Done():
			return
		default:
		}

		// 扩展轮准入检查: 覆盖已闭合就不再烧预算
		if round > b.MaxRounds {
			gaps := s.coverageGaps(ctx, taskID)
			if len(gaps) == 0 {
				s.finishTask(taskID, "done", fmt.Sprintf("coverage frontier closed after %d rounds; no unexplored attack surface remains", round-1))
				return
			}
			s.logActivity(ctx, taskID, "", "system", map[string]any{
				"msg": "extension round granted (coverage gaps remain)", "round": round, "gaps": gaps,
			})
		}

		situation := s.buildSituation(ctx, taskID, scope, round)
		decision, err := s.askPlanner(ctx, prov, title, goal, scope, situation, round, maxAllowed)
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

		// 落库意图(含 mode)
		var ids []string
		hasDeep := false
		for i, in := range decision.intents {
			if i >= b.Workers {
				break // 每轮最多并发 workers 条
			}
			mode := "normal"
			if in.Mode == "deep" && !hasDeep {
				mode = "deep"
				hasDeep = true // 每轮最多一条 deep(提示词已约定, 这里硬限制兜底)
			}
			var id string
			err := s.pool.QueryRow(ctx, `
				INSERT INTO intents(task_id, round, seq, objective, target, mode)
				VALUES($1,$2,$3,$4,$5,$6) RETURNING id`,
				taskID, round, i+1, in.Objective, in.Target, mode).Scan(&id)
			if err != nil {
				log.Printf("[planner %s] insert intent: %v", taskID, err)
				continue
			}
			ids = append(ids, id)
			s.logActivity(ctx, taskID, id, "system", map[string]any{"msg": "intent created", "objective": in.Objective, "target": in.Target, "mode": mode})
		}
		if len(ids) == 0 {
			s.finishTask(taskID, "failed", "could not persist intents")
			return
		}

		// 起沙箱 runner 执行本轮意图。
		// turn 预算按意图粒度由 runner 处理(claim 下发 mode, deep 翻倍),
		// 沙箱环境变量保持基础值 —— 避免"轮级×意图级"双重翻倍。
		if err := s.runSandbox(ctx, taskID, ids, b.MaxTurns); err != nil {
			s.logActivity(ctx, taskID, "", "system", map[string]any{"msg": "sandbox round failed: " + err.Error()})
			// 单轮失败不终止任务, 下一轮 planner 会看到失败状态
			for _, id := range ids {
				_, _ = s.pool.Exec(ctx, `UPDATE intents SET status='failed', updated_at=now() WHERE id=$1 AND status IN ('pending','claimed','running')`, id)
			}
		}
	}
	s.finishTask(taskID, "done", fmt.Sprintf("budget exhausted after %d rounds (incl. extension)", maxAllowed))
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
	Mode      string `json:"mode"` // normal|deep —— deep 用于多步业务逻辑验证, turn 预算翻倍
}

const plannerSystem = `You are the planner of MR.Right, an autonomous penetration-testing platform operating ONLY against explicitly authorized targets.
Your job: read the situation and dispatch a small number of exploration intents for workers, OR declare the goal achieved.

Rules:
- Only dispatch intents whose target is within the authorized scope list.
- Prefer 1-2 focused intents per round over many vague ones.
- Do not repeat intents that already ran with the same objective+target (check history).
- ★ COVERAGE: the situation may include a "Coverage frontier" listing attack-surface dimensions NOT yet explored. Prioritize intents that cover these gaps (authentication, write/tamper ops, privilege escalation, file access, info disclosure, injection, session security, business-logic) over re-testing what is already confirmed. Do NOT declare done while significant unexplored dimensions remain and budget (rounds) is left.
- ★ MODE: set "mode":"deep" for objectives that inherently need a multi-step chain inside one worker run (e.g. login -> enumerate endpoints from frontend HTML/JS AND with the built-in enum-endpoints wordlist tool -> locate the feature -> tamper -> verify cross-account). Deep intents get a doubled turn budget; use at most ONE deep intent per round. Simple probes stay "normal".
- Workers have a built-in endpoint-enumeration tool (generic wordlist, GET+POST cross-scan) for discovering hidden routes; objectives about attack-surface discovery should mention using it with authenticated credentials.
- Think in attack-chain order: reconnaissance -> service/app discovery -> vulnerability probing -> verification with evidence.
- Each intent must be independently executable by a worker with shell access to standard tools (curl, nmap may require approval, python3, etc).
- When the goal is proven AND coverage frontier is largely closed (or no rounds remain), respond done=true with a summary.

Respond with ONLY a JSON object:
{"done": false, "reasoning": "<short>", "intents": [{"objective": "<what to find out or verify>", "target": "<host or URL from scope>", "mode": "normal|deep"}], "summary": ""}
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
	rows, err = s.pool.Query(ctx, `SELECT title, severity, status, verified FROM findings WHERE task_id=$1 ORDER BY created_at LIMIT 20`, taskID)
	if err == nil {
		sb.WriteString("Findings (⚠UNVERIFIED = evidence failed auto cross-check, treat as unconfirmed):\n")
		n := 0
		for rows.Next() {
			var title, sev, st string
			var verified bool
			if rows.Scan(&title, &sev, &st, &verified) == nil {
				vmark := ""
				if !verified {
					vmark = " ⚠UNVERIFIED"
				}
				sb.WriteString(fmt.Sprintf("- [%s/%s]%s %s\n", sev, st, vmark, title))
				n++
			}
		}
		rows.Close()
		if n == 0 {
			sb.WriteString("(none yet)\n")
		}
	}

	sb.WriteString(fmt.Sprintf("Scope: %s\n", strings.Join(scope, ", ")))

	// ★ Phase 1 frontier 覆盖驱动: 对照标准 Web 攻击面清单, 标出"尚未被任何意图触及"的维度。
	// 背景: Phase 0 planner 连测 3 轮同一 IDOR 后判定 converged, 写操作/文件/会话等维度全空白。
	// 这里用意图历史+资产关键词做粗粒度覆盖判断, 把空白面显式推给 planner 收敛方向。
	if cov := s.coverageFrontier(ctx, taskID); cov != "" {
		sb.WriteString(cov)
	}
	return sb.String()
}

// attackSurface: 标准 Web 业务攻击面维度 → 命中关键词(出现在意图 objective / 资产 / 漏洞里即视为已覆盖)。
var attackSurface = []struct {
	Dim  string
	Hint string
	Kws  []string
}{
	{"authentication", "login/brute-force/default-cred/session-token issuance", []string{"login", "auth", "credential", "password", "token", "jwt", "session"}},
	{"idor-read", "read other tenants' objects by id tampering", []string{"idor", "cross-tenant", "cross-store", "other store", "/stores/", "read other"}},
	{"write-tamper", "PUT/POST/DELETE to modify data you shouldn't own", []string{"put", "post", "delete", "patch", "write", "modify", "tamper", "update", "create store"}},
	{"privilege-escalation", "role/mass-assignment escalation to admin", []string{"privilege", "escalat", "mass assign", "role", "admin", "promote"}},
	{"file-access", "path traversal / arbitrary file read / export", []string{"path travers", "traversal", "file read", "export", "download", "../", "lfi"}},
	{"info-disclosure", "debug/env/backup endpoints leaking secrets", []string{"debug", "env", "disclos", "backup", ".git", "config leak", "server-status"}},
	{"injection", "SQLi / command injection / XSS / template injection", []string{"inject", "sqli", "sql injection", "xss", "command inj", "rce", "template"}},
	{"session-security", "session fixation / regeneration / cookie flags", []string{"session fixation", "regenerat", "fixation", "cookie flag", "httponly"}},
	{"business-logic", "workflow abuse: transfers/orders/reset-token predictability", []string{"transfer", "reset", "reset-password", "predictable", "workflow", "schedule", "warehouse", "order"}},
}

// coverageFrontier: 返回未覆盖攻击面的提示文本(全覆盖则返回空)。
func (s *Server) coverageFrontier(ctx context.Context, taskID string) string {
	gaps, covered := s.coverageSplit(ctx, taskID)
	if len(gaps) == 0 {
		return "Coverage: all standard attack-surface dimensions have been touched. Consider depth (chaining findings) or declare done.\n"
	}
	var sb strings.Builder
	sb.WriteString("== Coverage frontier ==\n")
	sb.WriteString("Touched so far: " + strings.Join(covered, ", ") + "\n")
	sb.WriteString("★ NOT YET EXPLORED (prioritize these in next intents before declaring done):\n")
	for _, g := range gaps {
		sb.WriteString("  - " + g + "\n")
	}
	return sb.String()
}

// coverageGaps: 仅返回未覆盖维度名(扩展轮准入检查用)。
func (s *Server) coverageGaps(ctx context.Context, taskID string) []string {
	gapsFull, _ := s.coverageSplit(ctx, taskID)
	var names []string
	for _, g := range gapsFull {
		if i := strings.Index(g, " ("); i > 0 {
			names = append(names, g[:i])
		} else {
			names = append(names, g)
		}
	}
	return names
}

// coverageSplit: 覆盖判定核心 —— 返回(未覆盖维度带提示, 已覆盖维度名)。
func (s *Server) coverageSplit(ctx context.Context, taskID string) (gaps, covered []string) {
	// 汇总该任务所有意图目标 + 资产 value + 漏洞标题为一段可搜索语料
	var corpus strings.Builder
	if rows, err := s.pool.Query(ctx,
		`SELECT objective FROM intents WHERE task_id=$1`, taskID); err == nil {
		for rows.Next() {
			var o string
			if rows.Scan(&o) == nil {
				corpus.WriteString(strings.ToLower(o))
				corpus.WriteString(" ")
			}
		}
		rows.Close()
	}
	if rows, err := s.pool.Query(ctx,
		`SELECT value FROM assets WHERE task_id=$1`, taskID); err == nil {
		for rows.Next() {
			var v string
			if rows.Scan(&v) == nil {
				corpus.WriteString(strings.ToLower(v))
				corpus.WriteString(" ")
			}
		}
		rows.Close()
	}
	if rows, err := s.pool.Query(ctx,
		`SELECT title FROM findings WHERE task_id=$1`, taskID); err == nil {
		for rows.Next() {
			var t string
			if rows.Scan(&t) == nil {
				corpus.WriteString(strings.ToLower(t))
				corpus.WriteString(" ")
			}
		}
		rows.Close()
	}
	text := corpus.String()

	for _, a := range attackSurface {
		hit := false
		for _, kw := range a.Kws {
			if strings.Contains(text, kw) {
				hit = true
				break
			}
		}
		if hit {
			covered = append(covered, a.Dim)
		} else {
			gaps = append(gaps, a.Dim+" ("+a.Hint+")")
		}
	}
	return gaps, covered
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
