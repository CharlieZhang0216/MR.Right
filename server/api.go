package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/charliezhang0216/mr.right/core/scope"
	"github.com/charliezhang0216/mr.right/internal/version"
)

// ---------- tasks ----------

func (s *Server) listTasks(w http.ResponseWriter, r *http.Request) {
	// ★ P1-5: 分档计数与总数一次查回。只回总数时用户无法判断「12 个发现」
	// 是 12 条 info 观察还是 3 个 critical, 任务多了必须逐个点进去看。
	// 未知 severity 归 info(与前端 sevBadge 的兜底一致), 保证五档之和 == 总数。
	// ★ #201: 默认隐藏已归档任务(演示/测试数据隔离); include_archived=1
	// 显式审计口径。总数与列表同一过滤 —— 不拿全量冒充窗口。
	where := ` WHERE t.archived_at IS NULL`
	if r.URL.Query().Get("include_archived") == "1" {
		where = ""
	}
	rows, err := s.pool.Query(r.Context(), `
		SELECT t.id, t.title, t.goal, t.scope, t.status, t.result, t.created_at, t.updated_at, t.archived_at,
		       (SELECT count(*) FROM findings f WHERE f.task_id=t.id) AS findings,
		       (SELECT count(*) FROM intents i WHERE i.task_id=t.id) AS intents,
		       (SELECT count(*) FROM findings f WHERE f.task_id=t.id AND lower(f.severity)='critical') AS crit,
		       (SELECT count(*) FROM findings f WHERE f.task_id=t.id AND lower(f.severity)='high') AS high,
		       (SELECT count(*) FROM findings f WHERE f.task_id=t.id AND lower(f.severity)='medium') AS med,
		       (SELECT count(*) FROM findings f WHERE f.task_id=t.id AND lower(f.severity)='low') AS low,
		       (SELECT count(*) FROM findings f WHERE f.task_id=t.id
		          AND lower(f.severity) NOT IN ('critical','high','medium','low')) AS info
		FROM tasks t`+where+` ORDER BY created_at DESC LIMIT 100`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, title, goal, status, result string
		var scope []byte
		var created, updated time.Time
		var archivedAt *time.Time
		var nf, ni, crit, high, med, low, info int
		if err := rows.Scan(&id, &title, &goal, &scope, &status, &result, &created, &updated, &archivedAt,
			&nf, &ni, &crit, &high, &med, &low, &info); err != nil {
			continue
		}
		out = append(out, map[string]any{
			"id": id, "title": title, "goal": goal, "scope": jsonRaw(scope), "status": status,
			"result": result, "created_at": created, "updated_at": updated,
			"archived_at": archivedAt,
			"findings": nf, "intents": ni,
			"severity_counts": map[string]int{
				"critical": crit, "high": high, "medium": med, "low": low, "info": info,
			},
		})
	}
	// ★ P2-10: 窗口(LIMIT 100)必须自报全量口径, 否则前端拿窗口行数冒充总数。
	var total int
	_ = s.pool.QueryRow(r.Context(), `SELECT count(*) FROM tasks t`+where).Scan(&total)
	writeJSON(w, 200, map[string]any{"items": out, "total": total, "window": len(out)})
}

func (s *Server) createTask(w http.ResponseWriter, r *http.Request) {
	req, err := decode[struct {
		Title  string   `json:"title"`
		Goal   string   `json:"goal"`
		Scope  []string `json:"scope"`
		Budget struct {
			MaxRounds    int    `json:"max_rounds"`
			Workers      int    `json:"workers"`
			MaxTurns     int    `json:"max_turns"`
			ExtendRounds int    `json:"extend_rounds"` // ADR-010 动态扩展轮(0=默认2, 负数=禁用)
			Modeling     string `json:"modeling"`      // ADR-016 Phase A 建模("off"=禁用, 默认启用)
			Noise        string `json:"noise"`         // Noise Governor 档位(relaxed/moderate/strict, 默认 relaxed=现行为)
			// #194 token 硬顶: 任务级累计输入/输出上限, 0=不限(默认零回归)
			MaxInputTokens  int64 `json:"max_input_tokens"`
			MaxOutputTokens int64 `json:"max_output_tokens"`
		} `json:"budget"`
		Start         bool   `json:"start"`
		Acknowledged  bool   `json:"acknowledged"`   // 外部目标授权断言(必勾)
		Authorization string `json:"authorization"`  // 授权说明(可选, 落库留痕)
		PreauthWrites bool   `json:"preauth_writes"` // 授权范围内写操作免逐条审批(显式, 默认关)
	}](r)
	if err != nil || req.Title == "" || len(req.Scope) == 0 {
		writeErr(w, 400, "title and scope required")
		return
	}
	// scope 合法性 + 外部目标授权门(ADR-012): 含公网 IP/域名时必须勾选授权声明。
	external := false
	for _, item := range req.Scope {
		if !scope.ParseEntryString(item) {
			writeErr(w, 400, "invalid scope entry: "+item)
			return
		}
		if scope.IsExternal(item) {
			external = true
		}
	}
	if external && !req.Acknowledged {
		writeErr(w, 400, "scope contains external targets; written-authorization acknowledgement is required")
		return
	}
	// 预授权是「已持有授权」之上的免审批声明, 不是授权的替代品:
	// 外部目标未勾选书面授权时不允许开启, 避免用它绕过授权门。
	if req.PreauthWrites && external && !req.Acknowledged {
		writeErr(w, 400, "preauth_writes requires the written-authorization acknowledgement")
		return
	}
	// ★ 缺省预算按长思考主模型(deepseek-v4-pro)校准为 5/2/14, 与控制台
	// 新建任务表单同口径。旧默认 3/2/8 在 pro 下深链验证轮次不足
	// (多步业务逻辑漏检多为预算深度问题, ADR-010)。只改缺省, 显式值原样尊重。
	if req.Budget.MaxRounds == 0 {
		req.Budget.MaxRounds = 5
	}
	if req.Budget.Workers == 0 {
		req.Budget.Workers = 2
	}
	if req.Budget.MaxTurns == 0 {
		req.Budget.MaxTurns = 14
	}
	// Noise Governor: 缺省 relaxed(现行为零回归); 非法档位 400 ——
	// 不静默吞掉用户意图, 也不让拼错的档位悄悄变成"不限速"。
	req.Budget.Noise = strings.ToLower(strings.TrimSpace(req.Budget.Noise))
	if req.Budget.Noise == "" {
		req.Budget.Noise = "relaxed"
	}
	switch req.Budget.Noise {
	case "relaxed", "moderate", "strict":
	default:
		writeErr(w, 400, "invalid budget.noise: must be relaxed, moderate or strict")
		return
	}
	scopeB, _ := json.Marshal(req.Scope)
	budgetB, _ := json.Marshal(req.Budget)
	var id string
	err = s.pool.QueryRow(r.Context(), `
		INSERT INTO tasks(title, goal, scope, budget, acknowledged_at, authz_note,
		                  preauth_writes, preauth_writes_at)
		VALUES($1,$2,$3,$4, CASE WHEN $5 THEN now() ELSE NULL END, $6,
		       $7, CASE WHEN $7 THEN now() ELSE NULL END) RETURNING id`,
		req.Title, req.Goal, scopeB, budgetB, req.Acknowledged, req.Authorization, req.PreauthWrites).Scan(&id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.logActivity(r.Context(), id, "", "system", map[string]any{"msg": "task created", "scope": req.Scope})
	if external {
		s.logActivity(r.Context(), id, "", "system", map[string]any{
			"msg":          "external-target authorization asserted",
			"acknowledged": req.Acknowledged, "authorization": req.Authorization,
		})
	}
	if req.Start {
		s.startPlanner(id)
	}
	writeJSON(w, 200, map[string]any{"id": id})
}

// ---------- 构建元信息 ----------

// versionInfo: 免鉴权返回版本/commit/构建时间。前端"关于"面板与登录页脚
// 从这里取值, 而非硬编码版本号(版本单一事实来源见 internal/version)。
func (s *Server) versionInfo(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{
		"version":  version.Version,
		"commit":   version.Commit,
		"built_at": version.BuiltAt,
	})
}

func (s *Server) getTask(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var title, goal, status, result, authorization string
	var scopeB, budget []byte
	var created, updated time.Time
	var acked, preauthAt, archivedAt *time.Time
	var preauth bool
	err := s.pool.QueryRow(r.Context(),
		`SELECT title, goal, scope, status, budget, result, created_at, updated_at,
		        acknowledged_at, authz_note, preauth_writes, preauth_writes_at, archived_at FROM tasks WHERE id=$1`, id).
		Scan(&title, &goal, &scopeB, &status, &budget, &result, &created, &updated, &acked, &authorization,
			&preauth, &preauthAt, &archivedAt)
	if err != nil {
		writeErr(w, 404, "not found")
		return
	}
	// ★ token 消耗(按角色分项): 任务 dashboard 展示 planner/worker 各自
	// 与合计的 prompt/completion token 及调用次数。数据源 llm_usage 留痕。
	usage := map[string]any{}
	var totalP, totalC, totalK, totalN int64
	if rows, err := s.pool.Query(r.Context(), `
		SELECT role, coalesce(sum(prompt_tokens),0), coalesce(sum(completion_tokens),0),
		  coalesce(sum(cached_tokens),0), count(*)
		FROM llm_usage WHERE task_id=$1 GROUP BY role`, id); err == nil {
		for rows.Next() {
			var role string
			var p, c, k, n int64
			if rows.Scan(&role, &p, &c, &k, &n) == nil {
				usage[role] = map[string]any{"prompt_tokens": p, "completion_tokens": c, "cached_tokens": k, "calls": n}
				totalP += p
				totalC += c
				totalK += k
				totalN += n
			}
		}
		rows.Close()
	}
	usage["total"] = map[string]any{"prompt_tokens": totalP, "completion_tokens": totalC, "cached_tokens": totalK, "calls": totalN}
	writeJSON(w, 200, map[string]any{
		"id": id, "title": title, "goal": goal, "scope": jsonRaw(scopeB), "status": status,
		"budget": jsonRaw(budget), "result": result, "created_at": created, "updated_at": updated,
		"acknowledged_at": acked, "authorization": authorization, "llm_usage": usage,
		// 预授权是高权限开关, 任务详情必须可见 —— 否则无人值守跑完后
		// 用户无法从控制台确认写操作当时是否免逐条审批。
		"preauth_writes": preauth, "preauth_writes_at": preauthAt,
		"archived_at": archivedAt, // #201: 详情页据此显示归档徽章与取消归档
	})
}

func (s *Server) controlTask(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	req, err := decode[struct {
		Action string `json:"action"` // start|stop|pause|resume
	}](r)
	if err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	ctx := r.Context()
	// ★ #201: 已归档任务不可直接启动 —— 先取消归档(显式意图, 不静默复活)。
	var archivedAt *time.Time
	if err := s.pool.QueryRow(ctx, `SELECT archived_at FROM tasks WHERE id=$1`, id).Scan(&archivedAt); err != nil {
		writeErr(w, 404, "task not found")
		return
	}
	if archivedAt != nil && (req.Action == "start" || req.Action == "resume") {
		writeErr(w, 409, "task is archived; unarchive before starting")
		return
	}
	switch req.Action {
	case "start":
		// 已有意图 = 续跑(stop→start / failed 重启), 轮次从水位续接(ADR-015b)
		s.startPlannerFrom(id, s.resumeRound(ctx, id))
		writeJSON(w, 200, map[string]any{"ok": true})
	case "stop":
		s.stopPlanner(id)
		writeJSON(w, 200, map[string]any{"ok": true})
	case "pause":
		// ★ 软停(借鉴 ARTEX pause): 只有 running 可 pause(CAS 白名单)。
		// 在飞意图跑完写回(drain), 不再派新意图; resume 从水位续跑。
		tag, err := s.pool.Exec(ctx, `UPDATE tasks SET status='paused', updated_at=now() WHERE id=$1 AND status='running'`, id)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if tag.RowsAffected() == 0 {
			writeErr(w, 409, "only running tasks can be paused")
			return
		}
		s.pauseTask(id)
		writeJSON(w, 200, map[string]any{"ok": true})
	case "resume":
		// 只有 paused 可 resume; 复用 start 的水位续接(预算不翻倍)。
		var st string
		if err := s.pool.QueryRow(ctx, `SELECT status FROM tasks WHERE id=$1`, id).Scan(&st); err != nil {
			writeErr(w, 404, "task not found")
			return
		}
		if st != "paused" {
			writeErr(w, 409, "only paused tasks can be resumed")
			return
		}
		s.startPlannerFrom(id, s.resumeRound(ctx, id))
		writeJSON(w, 200, map[string]any{"ok": true})
	default:
		writeErr(w, 400, "unknown action")
	}
}

func (s *Server) deleteTask(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.stopPlanner(id)
	s.stopSandbox(id)
	// ★ P2-12: traffic/activity/approvals/llm_usage/notify_events 的 task_id
	// 无外键(egress 直写/历史原因), DELETE tasks 不会级联它们 —— UI 承诺
	// 「删除任务及其全部活动与流量」, 不清理就留下永久孤儿行混进全局统计。
	// 同一事务: 先删无外键子表, 再删 tasks(有外键的表由 FK 级联)。
	ctx := r.Context()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer tx.Rollback(ctx)
	for _, tbl := range []string{"traffic", "activity", "approvals", "llm_usage", "notify_events", "operator_questions", "operator_hints", "llm_messages"} {
		if _, err := tx.Exec(ctx, `DELETE FROM `+tbl+` WHERE task_id=$1`, id); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	// ★ 全局资产图(P1): source_task 无外键(全局库要活过贡献它的任务之外),
	// 但删除承诺仍要兑现 —— 清除本任务贡献的全局条目。其他任务已继承的副本
	// 是它们自己任务内的 assets, 随各自任务删除, 不受影响。
	if _, err := tx.Exec(ctx, `DELETE FROM global_assets WHERE source_task=$1`, id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if _, err := tx.Exec(ctx, `DELETE FROM tasks WHERE id=$1`, id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := tx.Commit(ctx); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// archiveTask: ★ #201 任务归档(演示/测试数据隔离)。
// 软标记 archived_at, 不删数据 —— 审计链完整保留, 可随时取消归档。
// running/paused 不可归档: 在飞执行必须先停, 不静默切断(与 pause/drain
// 同一原则)。归档/取消归档幂等且入活动流留痕。
func (s *Server) archiveTask(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	req, err := decode[struct {
		Archived bool `json:"archived"`
	}](r)
	if err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	ctx := r.Context()
	var status string
	var archivedAt *time.Time
	if err := s.pool.QueryRow(ctx, `SELECT status, archived_at FROM tasks WHERE id=$1`, id).
		Scan(&status, &archivedAt); err != nil {
		writeErr(w, 404, "task not found")
		return
	}
	if req.Archived && (status == "running" || status == "paused") {
		writeErr(w, 409, "running or paused tasks cannot be archived; stop the task first")
		return
	}
	// 幂等: 已是目标状态直接 200(不重复留痕刷屏)。
	if (archivedAt != nil) == req.Archived {
		writeJSON(w, 200, map[string]any{"ok": true, "archived": req.Archived})
		return
	}
	if _, err := s.pool.Exec(ctx,
		`UPDATE tasks SET archived_at=CASE WHEN $2 THEN now() ELSE NULL END, updated_at=now() WHERE id=$1`,
		id, req.Archived); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	msg := "task unarchived by user"
	if req.Archived {
		msg = "task archived by user"
	}
	s.logActivity(ctx, id, "", "archive", map[string]any{"msg": msg, "archived": req.Archived})
	writeJSON(w, 200, map[string]any{"ok": true, "archived": req.Archived})
}

// taskActivity: ★ P2-8 服务端筛选/检索/翻页。
// 响应从裸数组升级为对象 {items,total,matched,has_more,oldest_id}:
//   - total   = 任务全量事件数(不受筛选影响);
//   - matched = kind/q/时间窗筛选后的命中数(不含翻页边界);
//   - items   = 当前窗口(时间升序), has_more 表示窗口外还有更早的命中。
//
// 取窗方向: after>0 是增量追帧(SSE 断线补洞), 从水位向后取 ASC;
// 否则取「最近 limit 条」(DESC 取满再反转), before>0 时向更早翻页。
func (s *Server) taskActivity(w http.ResponseWriter, r *http.Request) {
	get := r.URL.Query().Get
	f, err := parseActivityFilter(get)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	f.TaskID = r.PathValue("id")
	ctx := r.Context()

	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM activity WHERE task_id=$1`, f.TaskID).Scan(&total); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// matched 只含内容筛选(kind/q/时间窗), 不含 after/before 翻页边界 ——
	// 否则「加载更早」每翻一页命中数就变小, 用户会以为事件丢了。
	pageless := f
	pageless.After, pageless.Before = 0, 0
	filterClause, filterArgs := buildActivityWhere(pageless, 1)
	matched := total
	if filterClause != "" {
		if err := s.pool.QueryRow(ctx,
			`SELECT count(*) FROM activity WHERE task_id=$1`+filterClause,
			append([]any{f.TaskID}, filterArgs...)...).Scan(&matched); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}

	where, args := buildActivityWhere(f, 1)
	dir := "DESC"
	if f.After > 0 {
		dir = "ASC"
	}
	rows, err := s.pool.Query(ctx,
		`SELECT id, intent_id, kind, payload, created_at FROM activity WHERE task_id=$1`+where+
			` ORDER BY id `+dir+` LIMIT `+strconv.Itoa(f.Limit),
		append([]any{f.TaskID}, args...)...)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var aid int64
		var intentID, kind string
		var payload []byte
		var ts time.Time
		if err := rows.Scan(&aid, &intentID, &kind, &payload, &ts); err != nil {
			continue
		}
		out = append(out, map[string]any{"id": aid, "intent_id": intentID, "kind": kind, "payload": jsonRaw(payload), "ts": ts.UnixMilli()})
	}
	if dir == "DESC" {
		for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
			out[i], out[j] = out[j], out[i]
		}
	}
	var oldest int64
	if len(out) > 0 {
		oldest = out[0]["id"].(int64)
	}
	// has_more: 窗口外是否还有更早的命中(向旧翻页是否还有页)。
	// ★ 内容筛选子句必须作用于本查询, 否则「筛选后只有一页」也会显示
	// 「加载更早」, 点开却是别的事件 —— 翻页边界与命中口径就错位了。
	hasMore := false
	if oldest > 0 {
		olderClause, olderArgs := buildActivityWhere(pageless, 2)
		var n int
		if err := s.pool.QueryRow(ctx,
			`SELECT count(*) FROM activity WHERE task_id=$1 AND id < $2`+olderClause,
			append([]any{f.TaskID, oldest}, olderArgs...)...).Scan(&n); err == nil {
			hasMore = n > 0
		}
	}
	writeJSON(w, 200, map[string]any{
		"items": out, "total": total, "matched": matched,
		"has_more": hasMore, "oldest_id": oldest,
	})
}

func (s *Server) taskAssets(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rows, err := s.pool.Query(r.Context(),
		`SELECT id, kind, value, meta, created_at FROM assets WHERE task_id=$1 ORDER BY created_at`, id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var aid, kind, value, meta string
		var ts time.Time
		if err := rows.Scan(&aid, &kind, &value, &meta, &ts); err != nil {
			continue
		}
		out = append(out, map[string]any{"id": aid, "kind": kind, "value": value, "meta": meta, "created_at": ts})
	}
	writeJSON(w, 200, out)
}

func (s *Server) taskFindings(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	// ★ P1-4: 结构化证据绑定一次查回(避免 N+1), 未绑定的发现回传空数组。
	bindings := s.loadEvidenceBindings(r.Context(), id)
	rows, err := s.pool.Query(r.Context(),
		`SELECT id, task_id, intent_id, title, severity, detail, evidence, status, verified, corroborated, contradicted, contradiction_note, evidence_version, skeptic_verdict, skeptic_reason, created_at, cwe, cvss, remediation
		 FROM findings WHERE task_id=$1 ORDER BY created_at`, id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var fid, ftask, intentID, title, sev, detail, ev, status, cnote, skReason string
		var verified, contradicted bool
		var corroborated *bool
		var skVerdict *string
		var evVersion int
		var ts time.Time
		var cwe, remediation string
		var cvss float64
		if err := rows.Scan(&fid, &ftask, &intentID, &title, &sev, &detail, &ev, &status, &verified, &corroborated, &contradicted, &cnote, &evVersion, &skVerdict, &skReason, &ts, &cwe, &cvss, &remediation); err != nil {
			continue
		}
		binds := bindings[fid]
		if binds == nil {
			binds = []evidenceBinding{}
		}
		out = append(out, map[string]any{
			// task_id 必须回传: 前端绑定证据时要按同任务拉流量, 缺它只能靠猜。
			"id": fid, "task_id": ftask, "intent_id": intentID, "title": title, "severity": sev,
			"detail": detail, "evidence": ev, "status": status,
			"verified": verified, "corroborated": corroborated,
			"contradicted": contradicted, "contradiction_note": cnote, "created_at": ts,
			"evidence_version": evVersion, "evidence_bindings": binds,
			// Skeptic 机器裁决(未跑过为 null, 前端不得伪造徽章)。
			"skeptic_verdict": skVerdict, "skeptic_reason": skReason,
			// 专业化字段(worker 写回原值; 平台推导只在报告层做, API 不伪造)。
			"cwe": cwe, "cvss": cvss, "remediation": remediation,
		})
	}
	writeJSON(w, 200, out)
}

// ---------- findings ----------

func (s *Server) listFindings(w http.ResponseWriter, r *http.Request) {
	// ★ P2-10: 窗口(LIMIT 200)与全量口径分离 —— total/severity 基于全库,
	// 前端 KPI 不再拿窗口行数冒充「全部发现」。
	// ★ #201: 全局漏洞库与任务列表同口径排除已归档任务(演示数据隔离)。
	const liveTask = `SELECT id FROM tasks WHERE archived_at IS NULL`
	var total int
	_ = s.pool.QueryRow(r.Context(), `SELECT count(*) FROM findings WHERE task_id IN (`+liveTask+`)`).Scan(&total)
	sevAll := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
	if rows, err := s.pool.Query(r.Context(),
		`SELECT lower(severity), count(*) FROM findings WHERE task_id IN (`+liveTask+`) GROUP BY lower(severity)`); err == nil {
		defer rows.Close()
		for rows.Next() {
			var k string
			var n int
			if rows.Scan(&k, &n) == nil {
				if _, ok := sevAll[k]; !ok {
					k = "info" // 未知严重度归 info, 与前端 sevBadge 兜底一致
				}
				sevAll[k] += n
			}
		}
	}
	rows, err := s.pool.Query(r.Context(), `
		SELECT f.id, f.task_id, t.title, f.title, f.severity, f.status, f.created_at
		FROM findings f JOIN tasks t ON t.id=f.task_id
		WHERE t.archived_at IS NULL ORDER BY f.created_at DESC LIMIT 200`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var fid, tid, ttitle, ftitle, sev, status string
		var ts time.Time
		if err := rows.Scan(&fid, &tid, &ttitle, &ftitle, &sev, &status, &ts); err != nil {
			continue
		}
		out = append(out, map[string]any{"id": fid, "task_id": tid, "task_title": ttitle, "title": ftitle, "severity": sev, "status": status, "created_at": ts})
	}
	writeJSON(w, 200, map[string]any{"items": out, "total": total, "window": len(out), "severity": sevAll})
}

func (s *Server) patchFinding(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	req, err := decode[struct {
		Status string `json:"status"`
	}](r)
	if err != nil || req.Status == "" {
		writeErr(w, 400, "status required")
		return
	}
	// ★ #204: 人工裁决状态白名单 —— 拼错的值(如 "comfirmed")不得静默入库
	// 变成报告分区读不懂的孤儿状态。与前端按钮/报告分区同一词表。
	switch req.Status {
	case "open", "confirmed", "false_positive", "rejected", "fixed", "accepted":
	default:
		writeErr(w, 400, "invalid status: must be open, confirmed, false_positive, rejected, fixed or accepted")
		return
	}
	tag, err := s.pool.Exec(r.Context(), `UPDATE findings SET status=$2 WHERE id=$1`, id, req.Status)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if tag.RowsAffected() == 0 {
		writeErr(w, 404, "finding not found")
		return
	}
	// 人工状态变更入审计链(谁在何时改成了什么, 事后不可抵赖/不可悄悄改写)。
	s.auditFindingStatus(r.Context(), id, req.Status, s.whoAmI(r))
	writeJSON(w, 200, map[string]any{"ok": true})
}

// ---------- approvals ----------

func (s *Server) listApprovals(w http.ResponseWriter, r *http.Request) {
	// ★ 过滤参数(2026-11-18): ?status=pending&task_id=xxx —— 此前无过滤,
	// 守护脚本/前端全量拉再筛, 长任务里 LIMIT 200 还会截断 pending 项。
	q := r.URL.Query()
	where := "WHERE 1=1"
	var args []any
	if st := q.Get("status"); st != "" {
		args = append(args, st)
		where += fmt.Sprintf(" AND status=$%d", len(args))
	}
	if tid := q.Get("task_id"); tid != "" {
		args = append(args, tid)
		where += fmt.Sprintf(" AND task_id=$%d", len(args))
	}
	limit := 200
	if l := atoi64(q.Get("limit")); l > 0 && l <= 1000 {
		limit = int(l)
	}
	// ★ P2-10: 全量口径与窗口分离。total/pending 基于全库(不受 status 筛选),
	// matched 是筛选后的命中数 —— 前端角标/KPI 不再拿窗口行数冒充。
	var total, pending, matched int
	_ = s.pool.QueryRow(r.Context(),
		`SELECT count(*), count(*) FILTER (WHERE status='pending') FROM approvals`).Scan(&total, &pending)
	matched = total
	if where != "WHERE 1=1" {
		_ = s.pool.QueryRow(r.Context(),
			`SELECT count(*) FROM approvals `+where, args...).Scan(&matched)
	}
	args = append(args, limit)
	// pending 永远排在最前: 待决策审批被历史窗截断 = worker 挂起而用户
	// 看不到待办(线上曾出现 2260/2460 条落在窗口外)。已决策的按时间倒序。
	rows, err := s.pool.Query(r.Context(), fmt.Sprintf(`
		SELECT id, task_id, intent_id, tool, command, rule_name, status, coalesce(decided_by,''), created_at, decided_at
		FROM approvals %s ORDER BY (status='pending') DESC, created_at DESC LIMIT $%d`, where, len(args)), args...)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, tid, iid, tool, cmd, rule, status, decidedBy string
		var created time.Time
		var decided *time.Time
		if err := rows.Scan(&id, &tid, &iid, &tool, &cmd, &rule, &status, &decidedBy, &created, &decided); err != nil {
			continue
		}
		out = append(out, map[string]any{
			"id": id, "task_id": tid, "intent_id": iid, "tool": tool, "command": cmd,
			"rule_name": rule, "status": status, "decided_by": decidedBy,
			"created_at": created, "decided_at": decided,
		})
	}
	writeJSON(w, 200, map[string]any{
		"items": out, "total": total, "pending": pending, "matched": matched, "window": len(out),
	})
}

func (s *Server) decideApproval(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	req, err := decode[struct {
		Decision string `json:"decision"` // approved | denied
	}](r)
	if err != nil || (req.Decision != "approved" && req.Decision != "denied") {
		writeErr(w, 400, "decision must be approved|denied")
		return
	}
	user := s.whoAmI(r)
	tag, err := s.pool.Exec(r.Context(), `
		UPDATE approvals SET status=$2, decided_by=$3, decided_at=now()
		WHERE id=$1 AND status='pending'`, id, req.Decision, user)
	if err != nil || tag.RowsAffected() == 0 {
		writeErr(w, 409, "approval not pending")
		return
	}
	// 审批决定入审计链 —— 高危放行的授权凭据必须可核验。
	s.auditApprovalDecision(r.Context(), id, req.Decision, user)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// ---------- rules ----------

func (s *Server) listRules(w http.ResponseWriter, r *http.Request) {
	rows, err := s.pool.Query(r.Context(), `
		SELECT id, name, target, type, pattern, action, message, priority, builtin, enabled
		FROM intercept_rules ORDER BY priority, id`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id int64
		var name, target, typ, pattern, action, msg string
		var prio int
		var builtin, enabled bool
		if err := rows.Scan(&id, &name, &target, &typ, &pattern, &action, &msg, &prio, &builtin, &enabled); err != nil {
			continue
		}
		out = append(out, map[string]any{
			"id": id, "name": name, "target": target, "type": typ, "pattern": pattern,
			"action": action, "message": msg, "priority": prio, "builtin": builtin, "enabled": enabled,
			// hard: 硬底线规则不可停用(控制台据此渲染锁定态)。
			"hard": hardDestructionRuleNames[name] && s.hardDestructionDenied(r.Context()),
		})
	}
	writeJSON(w, 200, out)
}

func (s *Server) toggleRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	// 厂商底线(priority=1 的 host deny)不可禁用 —— 平台底线不容租户配置突破
	var prio int
	var name, action, target string
	if err := s.pool.QueryRow(r.Context(),
		`SELECT name, priority, action, target FROM intercept_rules WHERE id=$1`, id).Scan(&name, &prio, &action, &target); err != nil {
		writeErr(w, 404, "not found")
		return
	}
	if prio <= 1 && action == "deny" && target == "host" {
		writeErr(w, 403, "vendor baseline rules cannot be disabled")
		return
	}
	// 硬底线(批量/不可逆销毁)同样不可停用。需要放宽时改设置
	// guard.hard_destruction=approve(降为逐条人工审批), 而不是关掉规则。
	if hardDestructionRuleNames[name] && s.hardDestructionDenied(r.Context()) {
		writeErr(w, 403, "hard destruction baseline cannot be disabled; set guard.hard_destruction=approve to require per-call approval instead")
		return
	}
	if _, err := s.pool.Exec(r.Context(),
		`UPDATE intercept_rules SET enabled = NOT enabled WHERE id=$1`, id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// ---------- traffic ----------

// listTraffic: 明细窗口 + 全量聚合分离。
// 明细默认最近 300 条(limit 可调, 上限 2000, before_id 游标翻旧页);
// 但 total/denied/hosts/methods/codes 聚合永远基于全量数据 ——
// 修复旧实现"KPI 拿窗口行数冒充总数"的口径 bug(大任务恒显 300)。
func (s *Server) listTraffic(w http.ResponseWriter, r *http.Request) {
	get := r.URL.Query().Get
	filter, err := parseTrafficFilter(get)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// 内容检索不可用时显式报错: 静默空集会让用户把平台缺陷当成测试结论。
	if filter.Q != "" && !s.trafficSearchAvailable(r.Context()) {
		writeErr(w, 503, "traffic content search is unavailable (body columns missing); narrow by path/status instead")
		return
	}
	taskID := filter.TaskID
	where, args := "", []any{}
	if taskID != "" {
		where = ` WHERE task_id=$1`
		args = append(args, taskID)
	}

	// ---- 全量聚合(不受明细窗口影响) ----
	var total, denied int
	_ = s.pool.QueryRow(r.Context(),
		`SELECT count(*), count(*) FILTER (WHERE denied) FROM traffic`+where, args...).Scan(&total, &denied)
	agg := func(col string) map[string]int {
		m := map[string]int{}
		rows, err := s.pool.Query(r.Context(),
			`SELECT `+col+`, count(*) FROM traffic`+where+` GROUP BY `+col+` ORDER BY count(*) DESC LIMIT 50`, args...)
		if err != nil {
			return m
		}
		defer rows.Close()
		for rows.Next() {
			var k string
			var n int
			if rows.Scan(&k, &n) == nil {
				m[k] = n
			}
		}
		return m
	}
	hosts, methods := agg("host"), agg("method")
	codes := map[string]int{}
	if rows, err := s.pool.Query(r.Context(),
		`SELECT CASE WHEN status_code>=500 THEN '5xx' WHEN status_code>=400 THEN '4xx'
		 WHEN status_code>=300 THEN '3xx' WHEN status_code>0 THEN '2xx' ELSE '—' END g,
		 count(*) FROM traffic`+where+` GROUP BY g`, args...); err == nil {
		defer rows.Close()
		for rows.Next() {
			var k string
			var n int
			if rows.Scan(&k, &n) == nil {
				codes[k] = n
			}
		}
	}

	// ---- 明细窗口 ----
	limit := 300
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > 2000 {
		limit = 2000
	}
	// ---- 筛选后的命中总数(与全量聚合分开, 不用窗口行数冒充) ----
	filterClause, filterArgs := buildTrafficWhere(filter, len(args))
	matchWhere := where
	if matchWhere == "" {
		matchWhere = ` WHERE TRUE`
	}
	matchWhere += filterClause
	matched := total
	if filterClause != "" {
		_ = s.pool.QueryRow(r.Context(),
			`SELECT count(*) FROM traffic`+matchWhere, append(append([]any{}, args...), filterArgs...)...).Scan(&matched)
	}

	// ★ P2-10: before_id 是翻页边界, 与内容筛选同口径 —— has_more 用
	// 「同一筛选子句 + id < oldest」判定, 否则筛后一页仍显示「加载更早」。
	var beforeID int64
	if v := r.URL.Query().Get("before_id"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			beforeID = n
		}
	}
	pageWhere := matchWhere
	pageArgs := append(append([]any{}, args...), filterArgs...)
	if beforeID > 0 {
		pageWhere += fmt.Sprintf(` AND id < %d`, beforeID)
	}
	q := `SELECT id, task_id, intent_id, host, method, url, status_code, denied, deny_reason, duration_ms, created_at, source, length(resp_body) AS resp_len, throttle_wait_ms FROM traffic`
	q += pageWhere
	queryArgs := pageArgs
	q += trafficOrderBy(filter) + fmt.Sprintf(` LIMIT %d`, limit)
	rows, err := s.pool.Query(r.Context(), q, queryArgs...)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id int64
		var tid, iid, host, method, url, denyReason, source string
		var code, respLen int
		var denied bool
		var dur, throttleWait int64
		var ts time.Time
		if err := rows.Scan(&id, &tid, &iid, &host, &method, &url, &code, &denied, &denyReason, &dur, &ts, &source, &respLen, &throttleWait); err != nil {
			continue
		}
		out = append(out, map[string]any{
			"id": id, "task_id": tid, "intent_id": iid, "host": host, "method": method, "url": url,
			"status_code": code, "denied": denied, "deny_reason": denyReason,
			"duration_ms": dur, "created_at": ts, "source": source, "resp_len": respLen,
			"throttle_wait_ms": throttleWait,
		})
	}
	// 游标翻页: oldest_id 是本页最旧行, has_more 判定「同一筛选口径下
	// 是否还有更旧命中」。排序非时间序时 id 边界只是近似(与活动流一致)。
	var oldest int64
	if len(out) > 0 {
		oldest = out[0]["id"].(int64)
		for _, it := range out {
			if v := it["id"].(int64); v < oldest {
				oldest = v
			}
		}
	}
	hasMore := false
	if oldest > 0 {
		var n int
		olderWhere := matchWhere + fmt.Sprintf(` AND id < %d`, oldest)
		if err := s.pool.QueryRow(r.Context(),
			`SELECT count(*) FROM traffic`+olderWhere, queryArgs...).Scan(&n); err == nil {
			hasMore = n > 0
		}
	}
	writeJSON(w, 200, map[string]any{
		"items": out, "total": total, "denied": denied, "matched": matched,
		"hosts": hosts, "methods": methods, "codes": codes,
		"window": len(out), "limit": limit,
		"sort": filter.Sort, "order": filter.Order,
		"has_more": hasMore, "oldest_id": oldest,
	})
}

// ---------- stats ----------

func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	ctx := context.Background()
	// ★ #201: 仪表盘 KPI 与任务列表同口径 —— 已归档(测试/演示)任务不计入,
	// 否则客户第一屏仍混入测试任务的漏洞/流量, 演示隔离形同虚设。
	const liveTask = `SELECT id FROM tasks WHERE archived_at IS NULL`
	var tasks, running, findings, open, traffic, denied int
	_ = s.pool.QueryRow(ctx, `SELECT count(*) FROM tasks WHERE archived_at IS NULL`).Scan(&tasks)
	_ = s.pool.QueryRow(ctx, `SELECT count(*) FROM tasks WHERE status='running' AND archived_at IS NULL`).Scan(&running)
	_ = s.pool.QueryRow(ctx, `SELECT count(*) FROM findings WHERE task_id IN (`+liveTask+`)`).Scan(&findings)
	_ = s.pool.QueryRow(ctx, `SELECT count(*) FROM findings WHERE status='open' AND task_id IN (`+liveTask+`)`).Scan(&open)
	_ = s.pool.QueryRow(ctx, `SELECT count(*) FROM traffic WHERE task_id IN (`+liveTask+`)`).Scan(&traffic)
	_ = s.pool.QueryRow(ctx, `SELECT count(*) FROM traffic WHERE denied AND task_id IN (`+liveTask+`)`).Scan(&denied)
	var pt, ct int
	_ = s.pool.QueryRow(ctx, `SELECT coalesce(sum(prompt_tokens),0), coalesce(sum(completion_tokens),0) FROM llm_usage WHERE task_id IN (`+liveTask+`)`).Scan(&pt, &ct)
	writeJSON(w, 200, map[string]any{
		"tasks": tasks, "running": running, "findings": findings, "open_findings": open,
		"traffic": traffic, "denied_traffic": denied,
		"prompt_tokens": pt, "completion_tokens": ct,
		"llm_enabled": s.setting(ctx, "llm.api_key", "") != "",
	})
}
