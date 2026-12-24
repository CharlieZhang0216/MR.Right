package server

// handoff.go —— Operator Handoff(借鉴 ARTEX ask_operator)。
// worker 遇到无法自主决定的问题(凭据/验证码/MFA/scope 决策)时提问挂起,
// 操作员在控制台回答后 worker 续跑。与审批的区别: 审批是"批/拒一个动作",
// handoff 是自由文本问答。超时 expired 诚实降级 —— worker 把该面标注
// 未覆盖, 不伪造答案。回答入审计链(人工输入是授权凭据的一部分)。

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// handoffWaitCap: 单次长轮询上限(runner 循环重发)。总等待窗口 handoffTTL
// 从提问时刻起算, 超窗 expired —— 无人值守任务不会无限挂起。
const (
	handoffWaitCap = 30 * time.Second
	handoffTTL     = 30 * time.Minute
)

// internalAsk: POST /api/internal/ask —— 提问立即返回 pending+id,
// 不阻塞 HTTP(runner 用 /ask/wait 单独长轮询, 避免占用连接池)。
func (s *Server) internalAsk(w http.ResponseWriter, r *http.Request) {
	req, err := decode[struct {
		TaskID   string `json:"task_id"`
		IntentID string `json:"intent_id"`
		Question string `json:"question"`
		Context  string `json:"context"`
	}](r)
	if err != nil || strings.TrimSpace(req.Question) == "" {
		writeErr(w, 400, "question required")
		return
	}
	ctx := r.Context()
	var exists bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1)`, req.TaskID).Scan(&exists); err != nil || !exists {
		writeErr(w, 404, "task not found")
		return
	}
	var id string
	if err := s.pool.QueryRow(ctx, `
		INSERT INTO operator_questions(task_id, intent_id, question, context)
		VALUES($1,$2,$3,$4) RETURNING id`,
		req.TaskID, req.IntentID, truncateStr(strings.TrimSpace(req.Question), 2000), truncateStr(req.Context, 4000)).Scan(&id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.logActivity(ctx, req.TaskID, req.IntentID, "operator_question", map[string]any{
		"question_id": id, "question": truncateStr(req.Question, 300),
	})
	s.sseHub.publish(req.TaskID)
	writeJSON(w, 200, map[string]any{"id": id, "status": "pending"})
}

// internalAskWait: POST /api/internal/ask/wait —— runner 长轮询。
// 每 1s 查状态; answered/skipped 立即返回; 超 handoffTTL → expired。
// wait_ms 是单次等待上限(截断到 handoffWaitCap), runner 循环重发。
func (s *Server) internalAskWait(w http.ResponseWriter, r *http.Request) {
	req, err := decode[struct {
		ID     string `json:"id"`
		WaitMs int    `json:"wait_ms"`
	}](r)
	if err != nil || req.ID == "" {
		writeErr(w, 400, "id required")
		return
	}
	ctx := r.Context()
	var taskID, intentID, status, answer string
	var created time.Time
	if err := s.pool.QueryRow(ctx, `
		SELECT task_id, intent_id, status, answer, created_at FROM operator_questions WHERE id=$1`, req.ID).
		Scan(&taskID, &intentID, &status, &answer, &created); err != nil {
		writeErr(w, 404, "question not found")
		return
	}
	wait := time.Duration(req.WaitMs) * time.Millisecond
	if wait <= 0 || wait > handoffWaitCap {
		wait = handoffWaitCap
	}
	deadline := time.Now().Add(wait)
	for {
		if status != "pending" {
			writeJSON(w, 200, map[string]any{"id": req.ID, "status": status, "answer": answer})
			return
		}
		if time.Since(created) > handoffTTL {
			_, _ = s.pool.Exec(ctx, `UPDATE operator_questions SET status='expired' WHERE id=$1 AND status='pending'`, req.ID)
			s.logActivity(ctx, taskID, intentID, "system", map[string]any{
				"msg": "operator question expired (no answer within window)", "question_id": req.ID,
			})
			writeJSON(w, 200, map[string]any{"id": req.ID, "status": "expired"})
			return
		}
		if time.Now().After(deadline) {
			writeJSON(w, 200, map[string]any{"id": req.ID, "status": "pending"})
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(1 * time.Second):
		}
		_ = s.pool.QueryRow(ctx, `SELECT status, answer FROM operator_questions WHERE id=$1`, req.ID).Scan(&status, &answer)
	}
}

// listQuestions: GET /api/questions —— 控制台问答队列(pending 优先)。
func (s *Server) listQuestions(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	where := "WHERE 1=1"
	var args []any
	if st := q.Get("status"); st != "" {
		args = append(args, st)
		where += " AND status=$" + strconv.Itoa(len(args))
	}
	if tid := q.Get("task_id"); tid != "" {
		args = append(args, tid)
		where += " AND task_id=$" + strconv.Itoa(len(args))
	}
	var total, pending int
	_ = s.pool.QueryRow(r.Context(),
		`SELECT count(*), count(*) FILTER (WHERE status='pending') FROM operator_questions`).Scan(&total, &pending)
	args = append(args, 200)
	rows, err := s.pool.Query(r.Context(), `
		SELECT id, task_id, intent_id, question, context, status, answer, answered_by, created_at, answered_at
		FROM operator_questions `+where+` ORDER BY (status='pending') DESC, created_at DESC LIMIT $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, tid, iid, question, qctx, st, ans, by string
		var created time.Time
		var answered *time.Time
		if err := rows.Scan(&id, &tid, &iid, &question, &qctx, &st, &ans, &by, &created, &answered); err != nil {
			continue
		}
		out = append(out, map[string]any{
			"id": id, "task_id": tid, "intent_id": iid, "question": question, "context": qctx,
			"status": st, "answer": ans, "answered_by": by, "created_at": created, "answered_at": answered,
		})
	}
	writeJSON(w, 200, map[string]any{"items": out, "total": total, "pending": pending})
}

// answerQuestion: POST /api/questions/{id}/answer —— 回答或跳过。
// 终局不可改写(409); 空答案拒绝(400); skip 是明确指示不是答案。
func (s *Server) answerQuestion(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	req, err := decode[struct {
		Answer string `json:"answer"`
		Skip   bool   `json:"skip"`
	}](r)
	if err != nil || (!req.Skip && strings.TrimSpace(req.Answer) == "") {
		writeErr(w, 400, "answer required (or skip:true)")
		return
	}
	user := s.whoAmI(r)
	status, answer := "answered", truncateStr(strings.TrimSpace(req.Answer), 4000)
	if req.Skip {
		status, answer = "skipped", ""
	}
	tag, err := s.pool.Exec(r.Context(), `
		UPDATE operator_questions SET status=$2, answer=$3, answered_by=$4, answered_at=now()
		WHERE id=$1 AND status='pending'`, id, status, answer, user)
	if err != nil || tag.RowsAffected() == 0 {
		writeErr(w, 409, "question not pending")
		return
	}
	var taskID, intentID string
	_ = s.pool.QueryRow(r.Context(), `SELECT task_id, intent_id FROM operator_questions WHERE id=$1`, id).Scan(&taskID, &intentID)
	s.appendAudit(r.Context(), taskID, "operator_answer", map[string]any{
		"question_id": id, "status": status, "by": user,
	})
	s.logActivity(r.Context(), taskID, intentID, "system", map[string]any{
		"msg": "operator question " + status, "question_id": id, "by": user,
	})
	s.sseHub.publish(taskID)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// expireStaleQuestions: 启动恢复时把超窗 pending 置 expired(与审批同策略)。
func (s *Server) expireStaleQuestions(ctx context.Context) {
	tag, _ := s.pool.Exec(ctx, `
		UPDATE operator_questions SET status='expired'
		WHERE status='pending' AND created_at < now()-interval '30 minutes'`)
	if tag.RowsAffected() > 0 {
		// 与 recoverOnStartup 的日志口径一致(调用方汇总)
		_ = tag
	}
}