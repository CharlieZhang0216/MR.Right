package server

import (
	"net/http"
	"strconv"
	"time"
)

// ★ 攻击链图(借鉴 ARTEX exploration-graph 的机制, 不抄 AGPL 代码)。
//
// 与 ARTEX 的刻意差异 —— 图的每条边都必须来自本库真实外键, 不造假血缘:
//   - ARTEX 有独立 explore_nodes 表(goal/hint/fact/digest), 我们没有这些
//     一等实体, 就不画这些节点; 图从 tasks/intents/findings/traffic/
//     finding_traffic_bindings 五张既有表派生。
//   - assets 没有 intent_id 列 → 不画「意图产出资产」边(画了就是编造归属)。
//   - 意图间没有 parent 列 → 不画「意图派生意图」边; 轮次(round)是真实的
//     时序分组, 用它做分层布局的依据。
//
// 节点类型: task | intent | finding | traffic(聚合)
// 边类型:   spawns(任务→意图) | yields(意图→发现) |
//           executes(意图→流量聚合, 带计数) | proves(发现→证据流量, 带角色)
//
// 流量不逐条上图(一个任务动辄上万条, 图会糊成一团): 每个意图聚合成一个
// 流量节点带 total/denied 计数; 只有被绑定为证据的流量才作为独立节点出现。
// 这保留了「攻击过程可见」又不牺牲可读性。

type graphNode struct {
	ID    string `json:"id"`
	Type  string `json:"type"` // task|intent|finding|traffic|traffic_group
	Label string `json:"label"`
	State string `json:"state,omitempty"` // 意图/发现/任务的真实状态
	Round int    `json:"round,omitempty"`
	// 类型专属字段(omitempty, 不伪造缺省值)
	Severity   string `json:"severity,omitempty"`
	Target     string `json:"target,omitempty"`
	Verified   *bool  `json:"verified,omitempty"`
	Total      int    `json:"total,omitempty"`
	Denied     int    `json:"denied,omitempty"`
	Method     string `json:"method,omitempty"`
	URL        string `json:"url,omitempty"`
	StatusCode int    `json:"status_code,omitempty"`
	Ts         int64  `json:"ts,omitempty"`
}

type graphEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Rel  string `json:"rel"`            // spawns|yields|executes|proves
	Role string `json:"role,omitempty"` // proves 边: baseline|proof|verification|supporting
}

// taskGraph 派生攻击链图。GET /api/tasks/{id}/graph
func (s *Server) taskGraph(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ctx := r.Context()

	var title, status string
	var created time.Time
	if err := s.pool.QueryRow(ctx,
		`SELECT title, status, created_at FROM tasks WHERE id=$1`, id).
		Scan(&title, &status, &created); err != nil {
		writeErr(w, 404, "task not found")
		return
	}

	nodes := []graphNode{{ID: "task:" + id, Type: "task", Label: title, State: status, Ts: created.UnixMilli()}}
	edges := []graphEdge{}

	// ---- 意图(轮次分层) + 流量聚合 ----
	intentSeen := map[string]bool{}
	rows, err := s.pool.Query(ctx, `
		SELECT i.id, i.round, i.seq, i.objective, i.target, i.status, i.created_at,
		       (SELECT count(*) FROM traffic t WHERE t.task_id=i.task_id AND t.intent_id=i.id) AS tr_total,
		       (SELECT count(*) FROM traffic t WHERE t.task_id=i.task_id AND t.intent_id=i.id AND t.denied) AS tr_denied
		FROM intents i WHERE i.task_id=$1 ORDER BY i.round, i.seq`, id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for rows.Next() {
		var gid, objective, target, st string
		var round, seq, total, denied int
		var ts time.Time
		if err := rows.Scan(&gid, &round, &seq, &objective, &target, &st, &ts, &total, &denied); err != nil {
			continue
		}
		intentSeen[gid] = true
		nodes = append(nodes, graphNode{
			ID: "intent:" + gid, Type: "intent", Label: objective, State: st,
			Round: round, Target: target, Ts: ts.UnixMilli(),
		})
		edges = append(edges, graphEdge{From: "task:" + id, To: "intent:" + gid, Rel: "spawns"})
		if total > 0 {
			tg := "traffic_group:" + gid
			nodes = append(nodes, graphNode{ID: tg, Type: "traffic_group", Label: target, Total: total, Denied: denied, Round: round})
			edges = append(edges, graphEdge{From: "intent:" + gid, To: tg, Rel: "executes"})
		}
	}
	rows.Close()

	// ---- 发现 + 证据绑定 ----
	bindings := s.loadEvidenceBindings(ctx, id)
	trafficSeen := map[string]bool{}
	frows, err := s.pool.Query(ctx, `
		SELECT id, intent_id, title, severity, status, verified, created_at
		FROM findings WHERE task_id=$1 ORDER BY created_at`, id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	type findingRow struct {
		fid, intentID string
	}
	var findings []findingRow
	for frows.Next() {
		var fid, intentID, ftitle, sev, st string
		var verified bool
		var ts time.Time
		if err := frows.Scan(&fid, &intentID, &ftitle, &sev, &st, &verified, &ts); err != nil {
			continue
		}
		v := verified
		nodes = append(nodes, graphNode{
			ID: "finding:" + fid, Type: "finding", Label: ftitle, State: st,
			Severity: sev, Verified: &v, Ts: ts.UnixMilli(),
		})
		findings = append(findings, findingRow{fid, intentID})
		// yields 边只在意图真实存在时画(发现可能来自已删意图/建模阶段)。
		// intent_id 为空或悬空 → 挂到任务根, 不编造归属。
		from := "task:" + id
		if intentID != "" && intentSeen[intentID] {
			from = "intent:" + intentID
		}
		edges = append(edges, graphEdge{From: from, To: "finding:" + fid, Rel: "yields"})
	}
	frows.Close()

	for _, f := range findings {
		for _, b := range bindings[f.fid] {
			tid := strconv.FormatInt(b.TrafficID, 10)
			if !trafficSeen[tid] {
				trafficSeen[tid] = true
				nodes = append(nodes, graphNode{
					ID: "traffic:" + tid, Type: "traffic", Label: b.URL,
					Method: b.Method, URL: b.URL, StatusCode: b.StatusCode,
					State: map[bool]string{true: "denied", false: "allowed"}[b.Denied],
				})
			}
			edges = append(edges, graphEdge{From: "finding:" + f.fid, To: "traffic:" + tid, Rel: "proves", Role: b.Role})
		}
	}

	writeJSON(w, 200, map[string]any{"nodes": nodes, "edges": edges})
}
