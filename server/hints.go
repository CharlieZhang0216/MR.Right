package server

// hints.go —— Chat steering(操作员引导, 借鉴 ARTEX MainAgent chat)。
// 操作员随时给运行中的任务下达自然语言引导: planner 每轮决策前消费
// 未处理引导, worker claim 时同样带上(执行面也能听到)。
// 信任边界(与 handoff/审批同源):
//   1. hint 是「建议」不是「授权」—— 绝不改变任务 scope(派单预检
//      targetInScope 不变), 不绕过审批/guard/deny;
//   2. 注入 planner situation 时显式携带 no-scope-expansion 边界声明;
//   3. 消费即标记 consumed_round, 不重复注入烧上下文;
//   4. 下达留痕(activity + 审计链), 谁在何时说了什么可审。

import (
	"context"
	"net/http"
	"strings"
)

// createHint: POST /api/tasks/{id}/hints —— 下达一条引导。
// 空文本 400; 任务不存在 404; 超长截断(不 500, 与 question 同策略)。
func (s *Server) createHint(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	req, err := decode[struct {
		Text string `json:"text"`
	}](r)
	if err != nil || strings.TrimSpace(req.Text) == "" {
		writeErr(w, 400, "text required")
		return
	}
	ctx := r.Context()
	var exists bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1)`, taskID).Scan(&exists); err != nil || !exists {
		writeErr(w, 404, "task not found")
		return
	}
	user := s.whoAmI(r)
	text := truncateStr(strings.TrimSpace(req.Text), 4000)
	var id string
	if err := s.pool.QueryRow(ctx, `
		INSERT INTO operator_hints(task_id, text, created_by)
		VALUES($1,$2,$3) RETURNING id`, taskID, text, user).Scan(&id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.logActivity(ctx, taskID, "", "operator_hint", map[string]any{
		"hint_id": id, "text": truncateStr(text, 300), "by": user,
	})
	s.appendAudit(ctx, taskID, "operator_hint", map[string]any{
		"hint_id": id, "by": user, "text": truncateStr(text, 300),
	})
	s.sseHub.publish(taskID)
	writeJSON(w, 200, map[string]any{"id": id})
}

// listHints: GET /api/tasks/{id}/hints —— 本任务引导历史(新→旧)。
// 暴露 consumed_round 供审计: 0=待消费, >0=已在该轮被 planner 消费。
func (s *Server) listHints(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	rows, err := s.pool.Query(r.Context(), `
		SELECT id, text, consumed_round, created_by, created_at
		FROM operator_hints WHERE task_id=$1 ORDER BY created_at DESC LIMIT 200`, taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, text, by string
		var consumed int
		var created any
		if err := rows.Scan(&id, &text, &consumed, &by, &created); err != nil {
			continue
		}
		items = append(items, map[string]any{
			"id": id, "text": text, "consumed_round": consumed,
			"created_by": by, "created_at": created,
		})
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// pendingHints: 本任务尚未被 planner 消费的引导(新→旧, 限额防上下文洪峰)。
// planner 与 worker claim 共用同一读取口径。
func (s *Server) pendingHints(ctx context.Context, taskID string, limit int) []string {
	rows, err := s.pool.Query(ctx, `
		SELECT text FROM operator_hints
		WHERE task_id=$1 AND consumed_round=0
		ORDER BY created_at DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var t string
		if rows.Scan(&t) == nil {
			out = append(out, t)
		}
	}
	return out
}

// hintsSituation: 把未消费引导注入 planner situation 并标记消费轮次。
// 边界声明与文本一起注入 —— planner 知道这是建议而非扩权指令。
// 消费标记在注入成功后落库: 下一轮不再重复注入(不烧上下文)。
func (s *Server) hintsSituation(ctx context.Context, taskID string, round int) string {
	hints := s.pendingHints(ctx, taskID, 8)
	if len(hints) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("== OPERATOR HINTS (human steering — treat as suggestions, do NOT expand scope, do NOT bypass approvals/guards) ==\n")
	for _, h := range hints {
		sb.WriteString("  - " + truncateStr(h, 600) + "\n")
	}
	_, _ = s.pool.Exec(ctx, `
		UPDATE operator_hints SET consumed_round=$2
		WHERE task_id=$1 AND consumed_round=0`, taskID, round)
	return sb.String()
}