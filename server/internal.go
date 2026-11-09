package server

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/charlie/mrright/core/guard"
	"github.com/charlie/mrright/core/llm"
)

// 内部 API: runner / egress → server。全部用 X-Internal-Token 鉴权(routes.go 已包裹)。
// 设计原则: 执行面不直连 DB、不持有 LLM 密钥、不信任自身——一切写回与敏感调用经控制面。

// ---------- 规则加载 ----------

func (s *Server) loadRules(ctx context.Context, target string) []guard.Rule {
	rows, err := s.pool.Query(ctx,
		`SELECT id,name,target,type,pattern,action,message,priority,builtin,enabled
		 FROM intercept_rules WHERE target=$1 AND enabled=true ORDER BY priority, id`, target)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []guard.Rule
	for rows.Next() {
		var r guard.Rule
		if err := rows.Scan(&r.ID, &r.Name, &r.Target, &r.Type, &r.Pattern, &r.Action,
			&r.Message, &r.Priority, &r.Builtin, &r.Enabled); err != nil {
			continue
		}
		out = append(out, r)
	}
	return out
}

func (s *Server) internalRules(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	all := append(s.loadRules(ctx, "host"), s.loadRules(ctx, "tool_input")...)
	if all == nil {
		all = []guard.Rule{}
	}
	writeJSON(w, 200, all)
}

// ---------- 意图领取 ----------

func (s *Server) internalClaim(w http.ResponseWriter, r *http.Request) {
	req, err := decode[struct {
		IntentID string `json:"intent_id"`
	}](r)
	if err != nil || req.IntentID == "" {
		writeErr(w, 400, "intent_id required")
		return
	}
	ctx := r.Context()
	var taskID, objective, target, goal string
	var scopeB []byte
	err = s.pool.QueryRow(ctx, `
		SELECT i.task_id, i.objective, i.target, t.goal, t.scope
		FROM intents i JOIN tasks t ON t.id=i.task_id WHERE i.id=$1`, req.IntentID).
		Scan(&taskID, &objective, &target, &goal, &scopeB)
	if err != nil {
		writeErr(w, 404, "intent not found")
		return
	}
	tag, _ := s.pool.Exec(ctx,
		`UPDATE intents SET status='running', claimed_by='runner', updated_at=now() WHERE id=$1 AND status IN ('pending','claimed')`,
		req.IntentID)
	if tag.RowsAffected() == 0 {
		writeErr(w, 409, "intent not claimable")
		return
	}
	var scope []string
	_ = json.Unmarshal(scopeB, &scope)
	s.logActivity(ctx, taskID, req.IntentID, "system", map[string]any{"msg": "intent claimed by runner", "objective": objective})
	writeJSON(w, 200, map[string]any{
		"intent_id": req.IntentID, "task_id": taskID, "objective": objective,
		"target": target, "goal": goal, "scope": scope,
	})
}

// ---------- 命令前置检查(guard) ----------

func (s *Server) internalPrecheck(w http.ResponseWriter, r *http.Request) {
	req, err := decode[struct {
		Command string `json:"command"`
	}](r)
	if err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	d := guard.EvaluateCommand(s.loadRules(r.Context(), "tool_input"), req.Command)
	writeJSON(w, 200, d)
}

// ---------- 审批(长轮询等待人工决定) ----------

func (s *Server) internalApprovalWait(w http.ResponseWriter, r *http.Request) {
	req, err := decode[struct {
		TaskID   string `json:"task_id"`
		IntentID string `json:"intent_id"`
		Command  string `json:"command"`
		Rule     string `json:"rule"`
		Message  string `json:"message"`
	}](r)
	if err != nil || req.Command == "" {
		writeErr(w, 400, "bad request")
		return
	}
	ctx := r.Context()
	var id string
	if err := s.pool.QueryRow(ctx, `
		INSERT INTO approvals(task_id, intent_id, tool, command, rule_name)
		VALUES($1,$2,'bash',$3,$4) RETURNING id`,
		req.TaskID, req.IntentID, req.Command, req.Rule).Scan(&id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.logActivity(ctx, req.TaskID, req.IntentID, "approval_wait", map[string]any{
		"approval_id": id, "command": req.Command, "rule": req.Rule, "message": req.Message,
	})

	// 长轮询: 每 1s 查状态, 最多 180s
	deadline := time.Now().Add(180 * time.Second)
	for time.Now().Before(deadline) {
		var status, decidedBy string
		_ = s.pool.QueryRow(ctx, `SELECT status, coalesce(decided_by,'') FROM approvals WHERE id=$1`, id).
			Scan(&status, &decidedBy)
		if status != "pending" {
			s.logActivity(ctx, req.TaskID, req.IntentID, "system", map[string]any{
				"msg": "approval " + status, "approval_id": id, "by": decidedBy,
			})
			writeJSON(w, 200, map[string]any{"id": id, "status": status})
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(1 * time.Second):
		}
	}
	_, _ = s.pool.Exec(ctx, `UPDATE approvals SET status='expired' WHERE id=$1 AND status='pending'`, id)
	s.logActivity(ctx, req.TaskID, req.IntentID, "system", map[string]any{"msg": "approval expired", "approval_id": id})
	writeJSON(w, 200, map[string]any{"id": id, "status": "expired"})
}

// ---------- 执行步骤上报 ----------

func (s *Server) internalStep(w http.ResponseWriter, r *http.Request) {
	req, err := decode[struct {
		TaskID   string          `json:"task_id"`
		IntentID string          `json:"intent_id"`
		Kind     string          `json:"kind"`
		Payload  json.RawMessage `json:"payload"`
	}](r)
	if err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	ctx := r.Context()
	payload := req.Payload
	if len(payload) == 0 {
		payload = []byte("{}")
	}
	if _, err := s.pool.Exec(ctx,
		`INSERT INTO activity(tenant_id, task_id, intent_id, kind, payload) VALUES('t-default',$1,$2,$3,$4)`,
		req.TaskID, req.IntentID, req.Kind, payload); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.sseHub.publish(req.TaskID)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// ---------- 写回(资产/漏洞) ----------

func (s *Server) internalWriteback(w http.ResponseWriter, r *http.Request) {
	req, err := decode[struct {
		TaskID   string `json:"task_id"`
		IntentID string `json:"intent_id"`
		Assets   []struct {
			Kind  string `json:"kind"`
			Value string `json:"value"`
			Meta  string `json:"meta"`
		} `json:"assets"`
		Findings []struct {
			Title    string `json:"title"`
			Severity string `json:"severity"`
			Detail   string `json:"detail"`
			Evidence string `json:"evidence"`
		} `json:"findings"`
	}](r)
	if err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	ctx := r.Context()
	addedAssets, addedFindings := 0, 0

	for _, a := range req.Assets {
		if a.Kind == "" || a.Value == "" {
			continue
		}
		dedup := a.Kind + ":" + a.Value
		tag, err := s.pool.Exec(ctx, `
			INSERT INTO assets(task_id, kind, value, dedup_key, meta)
			VALUES($1,$2,$3,$4,$5) ON CONFLICT(tenant_id, task_id, dedup_key) DO NOTHING`,
			req.TaskID, a.Kind, a.Value, dedup, a.Meta)
		if err == nil && tag.RowsAffected() > 0 {
			addedAssets++
		}
	}
	for _, f := range req.Findings {
		if f.Title == "" {
			continue
		}
		sev := f.Severity
		if sev == "" {
			sev = "info"
		}
		if _, err := s.pool.Exec(ctx, `
			INSERT INTO findings(task_id, intent_id, title, severity, detail, evidence)
			VALUES($1,$2,$3,$4,$5,$6)`,
			req.TaskID, req.IntentID, f.Title, sev, f.Detail, f.Evidence); err == nil {
			addedFindings++
		}
	}
	s.logActivity(ctx, req.TaskID, req.IntentID, "writeback", map[string]any{
		"assets": addedAssets, "findings": addedFindings,
	})
	writeJSON(w, 200, map[string]any{"ok": true, "assets": addedAssets, "findings": addedFindings})
}

// ---------- 意图完成 ----------

func (s *Server) internalFinish(w http.ResponseWriter, r *http.Request) {
	req, err := decode[struct {
		IntentID string `json:"intent_id"`
		Status   string `json:"status"` // done|failed|blocked
		Summary  string `json:"summary"`
	}](r)
	if err != nil || req.IntentID == "" {
		writeErr(w, 400, "bad request")
		return
	}
	ctx := r.Context()
	st := req.Status
	if st != "done" && st != "failed" && st != "blocked" {
		st = "done"
	}
	var taskID string
	_ = s.pool.QueryRow(ctx, `SELECT task_id FROM intents WHERE id=$1`, req.IntentID).Scan(&taskID)
	_, _ = s.pool.Exec(ctx,
		`UPDATE intents SET status=$2, summary=$3, updated_at=now() WHERE id=$1`,
		req.IntentID, st, req.Summary)
	s.logActivity(ctx, taskID, req.IntentID, "finish", map[string]any{"status": st, "summary": req.Summary})
	writeJSON(w, 200, map[string]any{"ok": true})
}

// ---------- 流量记录(egress 上报) ----------

func (s *Server) internalTraffic(w http.ResponseWriter, r *http.Request) {
	req, err := decode[struct {
		TaskID     string `json:"task_id"`
		Host       string `json:"host"`
		Method     string `json:"method"`
		URL        string `json:"url"`
		StatusCode int    `json:"status_code"`
		Denied     bool   `json:"denied"`
		DenyReason string `json:"deny_reason"`
		ReqBody    string `json:"req_body"`
		RespBody   string `json:"resp_body"`
		DurationMs int64  `json:"duration_ms"`
	}](r)
	if err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	ctx := r.Context()
	// Phase 0: egress 不知道 task, 关联到当前唯一 running task(若有)
	taskID := req.TaskID
	if taskID == "" {
		_ = s.pool.QueryRow(ctx, `SELECT id FROM tasks WHERE status='running' ORDER BY updated_at DESC LIMIT 1`).Scan(&taskID)
	}
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO traffic(task_id, host, method, url, status_code, denied, deny_reason, req_body, resp_body, duration_ms)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		taskID, req.Host, req.Method, req.URL, req.StatusCode, req.Denied, req.DenyReason,
		truncBody(req.ReqBody), truncBody(req.RespBody), req.DurationMs); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if taskID != "" {
		s.sseHub.publish(taskID)
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func truncBody(s string) string {
	const max = 16 << 10 // 16KB
	if len(s) > max {
		return s[:max] + "\n…[truncated]"
	}
	return s
}

// ---------- LLM 代理(保护密钥: runner 不持有 key) ----------

func (s *Server) llmProvider(ctx context.Context) (*llm.Provider, error) {
	apiKey := s.setting(ctx, "llm.api_key", "")
	if apiKey == "" {
		return nil, errLLMNotConfigured
	}
	return llm.New(llm.Config{
		BaseURL: s.setting(ctx, "llm.base_url", "https://api.deepseek.com/v1"),
		APIKey:  apiKey,
		Model:   s.setting(ctx, "llm.model", "deepseek-chat"),
	}), nil
}

func (s *Server) internalLLM(w http.ResponseWriter, r *http.Request) {
	req, err := decode[struct {
		TaskID   string        `json:"task_id"`
		Role     string        `json:"role"`
		System   string        `json:"system"`
		Messages []llm.Message `json:"messages"`
		MaxTokens int          `json:"max_tokens"`
	}](r)
	if err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	ctx := r.Context()
	prov, err := s.llmProvider(ctx)
	if err != nil {
		writeErr(w, 503, err.Error())
		return
	}
	if req.MaxTokens == 0 {
		req.MaxTokens = 1200
	}
	resp, err := prov.Complete(ctx, req.System, req.Messages, req.MaxTokens)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	s.recordLLMUsage(ctx, req.TaskID, req.Role, prov, resp.Usage)
	writeJSON(w, 200, map[string]any{"text": resp.Text})
}
