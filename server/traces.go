package server

// traces.go —— P1 worker 过程级 trace 共享。
//
// 为什么需要: assets/findings 是「结论级」共享内存, 但 worker 真正踩出来的
// 很多关键信息永远不会成为 finding —— 报错里泄露的隐藏参数、某条路径 404 的
// 真实原因、哪个请求形状被服务端接受。这些过程观察全在 activity 表里, 此前
// 只有人能在控制台看, 同伴 worker 看不到 → 每个 worker 重复踩同一个坑。
//
// 边界(与既有并行语义完全一致, 不放宽任何隔离):
//   - 只读: 检索不改变任何意图/发现/审批状态, 各 worker 仍只做自己的意图;
//   - 同任务: 内部检索的 task 由**意图**推导, 不信 runner 传来的 task_id ——
//     跨任务读 trace 等于跨授权目标泄露信息, 必须挡死;
//   - 全量检索: 复用 activity_query 的参数化筛选范式(payload::text ILIKE),
//     不在窗口里做子串过滤(否则搜不到会被误读成"同伴没试过");
//   - 输出有界: 单条 payload 截断 + 条数上限, 防把 worker 上下文挤爆。

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
)

// traceItem: 一条过程观察(带归属意图与其 objective, 便于 worker 判断相关性)。
type traceItem struct {
	ID        int64  `json:"id"`
	IntentID  string `json:"intent_id"`
	Objective string `json:"objective,omitempty"`
	Kind      string `json:"kind"`
	Payload   string `json:"payload"`
	CreatedAt string `json:"created_at"`
}

// traceFilter: trace 检索条件。Limit 默认 20(worker 上下文预算), 上限 100;
// 控制台可显式要更多(上限 500), 但内部执行面永远受 workerLimit 约束。
type traceFilter struct {
	TaskID        string
	Q             string
	Kind          string
	ExcludeIntent string // 排除自己: 自己的过程自己已有, 不浪费上下文
	Limit         int
}

// parseTraceFilter: 参数校验。非法显式报错(不静默忽略), 与 activity 同哲学。
func parseTraceFilter(get func(string) string, maxLimit, defLimit int) (traceFilter, error) {
	f := traceFilter{
		TaskID:        strings.TrimSpace(get("task_id")),
		Q:             strings.TrimSpace(get("q")),
		Kind:          strings.TrimSpace(get("kind")),
		ExcludeIntent: strings.TrimSpace(get("exclude_intent")),
		Limit:         defLimit,
	}
	if len(f.Q) > 200 {
		return f, errTrace("q must be at most 200 characters")
	}
	if f.Kind != "" && !validActivityKind(f.Kind) {
		return f, errTrace("kind must contain only letters, digits, underscore or hyphen")
	}
	if v := get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return f, errTrace("limit must be a positive integer")
		}
		if n > maxLimit {
			n = maxLimit
		}
		f.Limit = n
	}
	return f, nil
}

type traceError string

func (e traceError) Error() string { return string(e) }
func errTrace(s string) error      { return traceError(s) }

// buildTraceWhere: 全参数化绑定($n), 绝不拼接用户输入。
// n0 = 已占用参数个数(task_id 占 $1)。
func buildTraceWhere(f traceFilter, n0 int) (string, []any) {
	var sb strings.Builder
	var args []any
	next := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(n0+len(args))
	}
	if f.Kind != "" {
		sb.WriteString(" AND a.kind = " + next(f.Kind))
	}
	if f.Q != "" {
		sb.WriteString(" AND a.payload::text ILIKE '%' || " + next(f.Q) + " || '%'")
	}
	if f.ExcludeIntent != "" {
		sb.WriteString(" AND a.intent_id <> " + next(f.ExcludeIntent))
	}
	return sb.String(), args
}

// clipTracePayload: 单条 payload 截断。过程输出动辄几十 KB,
// 全量塞进 worker 上下文会挤掉它自己的推理空间。
func clipTracePayload(raw string, max int) string {
	raw = strings.TrimSpace(raw)
	if max <= 0 {
		max = 1200
	}
	if len(raw) <= max {
		return raw
	}
	return raw[:max] + "…[truncated]"
}

// searchTraces: 全量检索任务内 worker 过程观察(时间倒序取最近命中)。
// workerOnly=true(执行面): 只取 worker 真正产生的过程 kind ——
// system 留痕里含检索自身的审计行(payload 带 q), 不排除会自我命中、
// 把"查过什么"误当"同伴观察到什么"喂回 worker。控制台面取全量(排查视角)。
func (s *Server) searchTraces(ctx context.Context, f traceFilter, workerOnly bool) ([]traceItem, int, error) {
	where, args := buildTraceWhere(f, 1)
	if workerOnly {
		where += " AND a.kind IN ('observation','tool_call','finish','writeback')"
	}
	base := `FROM activity a LEFT JOIN intents i ON i.id=a.intent_id AND i.task_id=a.task_id
	         WHERE a.task_id=$1` + where
	var matched int
	// count 与取窗共用同一组过滤参数($1=task + 过滤条件), LIMIT 单独追加。
	countArgs := append([]any{f.TaskID}, args...)
	if err := s.pool.QueryRow(ctx, `SELECT count(*) `+base, countArgs...).Scan(&matched); err != nil {
		return nil, 0, err
	}
	q := `SELECT a.id, coalesce(a.intent_id,''), coalesce(i.objective,''), a.kind,
	             a.payload::text, to_char(a.created_at,'YYYY-MM-DD"T"HH24:MI:SS"Z"') ` + base +
		` ORDER BY a.id DESC LIMIT $` + strconv.Itoa(len(countArgs)+1)
	rows, err := s.pool.Query(ctx, q, append(countArgs, f.Limit)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []traceItem
	for rows.Next() {
		var it traceItem
		var payload string
		if rows.Scan(&it.ID, &it.IntentID, &it.Objective, &it.Kind, &payload, &it.CreatedAt) != nil {
			continue
		}
		it.Payload = clipTracePayload(payload, 1200)
		it.Objective = truncateStr(it.Objective, 160)
		out = append(out, it)
	}
	return out, matched, nil
}

// internalTraces: POST /api/internal/traces —— runner 的 search_traces 工具。
//
// ★ task 由 intent 推导(不信客户端 task_id): worker 只能读自己任务的过程。
// intent_id 缺失/不存在 → 404, 不回退到"全平台最近 trace"。
func (s *Server) internalTraces(w http.ResponseWriter, r *http.Request) {
	req, err := decode[struct {
		IntentID string `json:"intent_id"`
		TaskID   string `json:"task_id"`
		Q        string `json:"q"`
		Kind     string `json:"kind"`
		Limit    int    `json:"limit"`
	}](r)
	if err != nil || req.IntentID == "" {
		writeErr(w, 400, "intent_id required")
		return
	}
	ctx := r.Context()
	var taskID string
	if err := s.pool.QueryRow(ctx, `SELECT task_id FROM intents WHERE id=$1`, req.IntentID).Scan(&taskID); err != nil {
		writeErr(w, 404, "intent not found")
		return
	}
	get := func(k string) string {
		switch k {
		case "q":
			return req.Q
		case "kind":
			return req.Kind
		case "limit":
			if req.Limit > 0 {
				return strconv.Itoa(req.Limit)
			}
		}
		return ""
	}
	f, err := parseTraceFilter(get, 100, 20)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	f.TaskID, f.ExcludeIntent = taskID, req.IntentID
	items, matched, err := s.searchTraces(ctx, f, true)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// 检索本身留痕: 知识复用可审计(谁在查什么)。
	s.logActivity(ctx, taskID, req.IntentID, "system", map[string]any{
		"msg": "peer trace search", "q": truncateStr(f.Q, 120), "kind": f.Kind, "matched": matched,
	})
	writeJSON(w, 200, map[string]any{"items": items, "matched": matched, "task_id": taskID})
}

// taskTraces: GET /api/tasks/{id}/traces —— 控制台侧的过程级检索面。
// 与 taskActivity 的区别: 面向"同伴 worker 看到了什么"的排查视角,
// 默认小窗口 + 带意图 objective + payload 截断, 可直接读出可复用观察。
func (s *Server) taskTraces(w http.ResponseWriter, r *http.Request) {
	get := r.URL.Query().Get
	f, err := parseTraceFilter(get, 500, 50)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	f.TaskID = r.PathValue("id")
	if f.TaskID == "" {
		writeErr(w, 400, "task id required")
		return
	}
	items, matched, err := s.searchTraces(r.Context(), f, false)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if items == nil {
		items = []traceItem{}
	}
	writeJSON(w, 200, map[string]any{"items": items, "matched": matched, "has_more": matched > len(items)})
}

// tracesSituation: planner 态势里的同伴过程提示(只在确有可复用观察时出现)。
// 不渲染全量 trace —— 那会挤爆 planner 上下文; 只给"有多少过程观察可查"的指针。
func (s *Server) tracesSituation(ctx context.Context, taskID string) string {
	var n int
	if err := s.pool.QueryRow(ctx, `
		SELECT count(*) FROM activity
		WHERE task_id=$1 AND kind IN ('observation','tool_call')`, taskID).Scan(&n); err != nil || n == 0 {
		return ""
	}
	b, _ := json.Marshal(n)
	return "Peer worker process traces available: " + string(b) +
		" observations/tool calls from earlier intents. Workers can search them with the search_traces action " +
		"(hidden parameters leaked in errors, request shapes that worked, why a path 404s). " +
		"Prefer dispatching an intent that REVIEWS peer traces over re-running the same blind probes.\n"
}
