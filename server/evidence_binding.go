package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// ★ P1-4: 证据角色化绑定与重测跟踪。
//
// 为什么需要: findings.evidence 是一段自由文本, 与 traffic 表没有结构化关联。
// 用户看到「已佐证」却无法回答「哪条请求是基线? 哪条是攻击证明? 哪条是修复后
// 的验证?」—— 复核只能人肉在几万条流量里翻。角色化绑定把证据链变成可核对的结构。
//
// ★ 诚实性边界(与 ARTEX 的三值裁决刻意不同): 重测只创建跟踪意图并记录状态
// 生命周期, 平台**不**自动宣称「已修复 / 仍存在」。判定权留给人:
// 一次重测没复现可能是前置条件没满足、凭据过期、目标状态已脏 —— 把它自动
// 判成「已修复」会制造虚假的安全结论。

// evidenceRoles 是绑定角色白名单(与 schema CHECK 一致)。
var evidenceRoles = map[string]bool{
	"baseline":     true, // 正常身份下的基线请求(对照组)
	"proof":        true, // 触发漏洞的攻击请求
	"verification": true, // 修复/加固后的复验请求
	"supporting":   true, // 其他辅助上下文
}

// bindFindingEvidence 把一条流量按角色绑定到发现上。
// 绑定与 evidence_version 递增在同一事务内完成(不丢更新)。
func (s *Server) bindFindingEvidence(w http.ResponseWriter, r *http.Request) {
	fid := r.PathValue("id")
	req, err := decode[struct {
		TrafficID int64  `json:"traffic_id"`
		Role      string `json:"role"`
		Note      string `json:"note"`
	}](r)
	if err != nil || req.TrafficID <= 0 {
		writeErr(w, 400, "traffic_id required")
		return
	}
	if !evidenceRoles[req.Role] {
		writeErr(w, 400, "role must be baseline, proof, verification or supporting")
		return
	}
	ctx := r.Context()
	taskID, err := s.findingTask(ctx, fid)
	if err != nil {
		writeErr(w, 404, "finding not found")
		return
	}
	// ★ 同任务约束: 跨任务绑定会让证据张冠李戴(A 任务的漏洞挂 B 任务的流量)。
	var trafficTask string
	if err := s.pool.QueryRow(ctx, `SELECT task_id FROM traffic WHERE id=$1`, req.TrafficID).Scan(&trafficTask); err != nil {
		writeErr(w, 400, "traffic record not found")
		return
	}
	if trafficTask != taskID {
		writeErr(w, 409, "traffic belongs to a different task; evidence must come from the same task")
		return
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// ★ evidence_version 是乐观并发令牌: 只在证据链**实际发生变化**时递增。
	// 先锁住既有绑定行(FOR UPDATE)再比对, 避免并发下"读旧值→都判定无变化"的丢更新。
	// 幂等重绑(同 role 同 note)不抬版本 —— 否则前端重试/双击会凭空制造版本号,
	// 让持有旧版本的复核者被误判为"证据已变"。
	var oldRole, oldNote string
	var oldPos int
	existing := true
	if err := tx.QueryRow(ctx,
		`SELECT role, note, position FROM finding_traffic_bindings
		 WHERE finding_id=$1 AND traffic_id=$2 FOR UPDATE`,
		fid, req.TrafficID).Scan(&oldRole, &oldNote, &oldPos); err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			writeErr(w, 500, err.Error())
			return
		}
		existing = false
	}
	unchanged := existing && oldRole == req.Role && oldNote == req.Note
	// 同一 (finding, traffic) 唯一: 重复绑定改为更新角色/备注, 不产生第二行。
	var pos int
	err = tx.QueryRow(ctx, `
		INSERT INTO finding_traffic_bindings(finding_id, traffic_id, role, note, position)
		VALUES($1,$2,$3,$4,
		  coalesce((SELECT max(position)+1 FROM finding_traffic_bindings WHERE finding_id=$1), 1))
		ON CONFLICT (finding_id, traffic_id)
		DO UPDATE SET role=EXCLUDED.role, note=EXCLUDED.note
		RETURNING position`, fid, req.TrafficID, req.Role, req.Note).Scan(&pos)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var version int
	q := `SELECT evidence_version FROM findings WHERE id=$1`
	if !unchanged {
		q = `UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1 RETURNING evidence_version`
	}
	if err := tx.QueryRow(ctx, q, fid).Scan(&version); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := tx.Commit(ctx); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.logActivity(ctx, taskID, "", "system", map[string]any{
		"msg": "evidence bound", "finding_id": fid, "traffic_id": req.TrafficID,
		"role": req.Role, "evidence_version": version,
	})
	// 幂等重绑(证据链无实际变化)不入审计链, 避免噪声; 实际变化必须留痕。
	if !unchanged {
		action := "bind"
		if existing {
			action = "rebind"
		}
		s.auditEvidenceBinding(ctx, taskID, fid, req.TrafficID, req.Role, action)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "position": pos, "evidence_version": version})
}

// unbindFindingEvidence 解绑一条证据, 同样在事务内抬版本。
func (s *Server) unbindFindingEvidence(w http.ResponseWriter, r *http.Request) {
	fid, tid := r.PathValue("id"), r.PathValue("traffic_id")
	ctx := r.Context()
	taskID, err := s.findingTask(ctx, fid)
	if err != nil {
		writeErr(w, 404, "finding not found")
		return
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tag, err := tx.Exec(ctx, `DELETE FROM finding_traffic_bindings WHERE finding_id=$1 AND traffic_id=$2`, fid, tid)
	if err != nil {
		writeErr(w, 400, "invalid traffic id")
		return
	}
	if tag.RowsAffected() == 0 {
		writeErr(w, 404, "binding not found")
		return
	}
	var version int
	if err := tx.QueryRow(ctx,
		`UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1 RETURNING evidence_version`,
		fid).Scan(&version); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := tx.Commit(ctx); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.logActivity(ctx, taskID, "", "system", map[string]any{
		"msg": "evidence unbound", "finding_id": fid, "traffic_id": tid, "evidence_version": version,
	})
	trafficID, _ := strconv.ParseInt(tid, 10, 64)
	s.auditEvidenceBinding(ctx, taskID, fid, trafficID, "", "unbind")
	writeJSON(w, 200, map[string]any{"ok": true, "evidence_version": version})
}

func (s *Server) findingTask(ctx context.Context, fid string) (string, error) {
	var taskID string
	err := s.pool.QueryRow(ctx, `SELECT task_id FROM findings WHERE id=$1`, fid).Scan(&taskID)
	return taskID, err
}

// evidenceBinding 是一条结构化证据(带流量元信息, 前端不必二次查询)。
type evidenceBinding struct {
	TrafficID  int64  `json:"traffic_id"`
	Role       string `json:"role"`
	Note       string `json:"note"`
	Position   int    `json:"position"`
	URL        string `json:"url"`
	Method     string `json:"method"`
	StatusCode int    `json:"status_code"`
	Denied     bool   `json:"denied"`
}

// loadEvidenceBindings 一次查回该任务全部发现的绑定(避免 N+1)。
func (s *Server) loadEvidenceBindings(ctx context.Context, taskID string) map[string][]evidenceBinding {
	out := map[string][]evidenceBinding{}
	rows, err := s.pool.Query(ctx, `
		SELECT b.finding_id, b.traffic_id, b.role, b.note, b.position,
		       t.url, t.method, t.status_code, t.denied
		FROM finding_traffic_bindings b
		JOIN findings f ON f.id=b.finding_id
		JOIN traffic t ON t.id=b.traffic_id
		WHERE f.task_id=$1
		ORDER BY b.finding_id, b.position`, taskID)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var fid string
		var b evidenceBinding
		if err := rows.Scan(&fid, &b.TrafficID, &b.Role, &b.Note, &b.Position,
			&b.URL, &b.Method, &b.StatusCode, &b.Denied); err != nil {
			continue
		}
		out[fid] = append(out[fid], b)
	}
	return out
}

// trafficDetail 回传单条流量的完整请求/响应体。
//
// 为什么需要: 列表接口只给元信息(方法/URL/状态码/长度)。证据角色化绑定之后,
// 复核者必须能看到「基线请求返回了什么、攻击请求返回了什么」才能判定, 否则
// 绑定只是换了个地方存 ID。响应体可能很大, 按 maxBytes 截断并**显式标注截断**,
// 不静默给出半截内容让人误判。
func (s *Server) trafficDetail(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid traffic id")
		return
	}
	const maxBody = 64 << 10 // 64KiB: 足够看清结构, 又不至于把抽屉撑爆
	var out struct {
		ID             int64     `json:"id"`
		TaskID         string    `json:"task_id"`
		IntentID       string    `json:"intent_id"`
		Host           string    `json:"host"`
		Method         string    `json:"method"`
		URL            string    `json:"url"`
		StatusCode     int       `json:"status_code"`
		Denied         bool      `json:"denied"`
		DenyReason     string    `json:"deny_reason"`
		DurationMS     int64     `json:"duration_ms"`
		CreatedAt      time.Time `json:"created_at"`
		Source         string    `json:"source"`
		ReqBody        string    `json:"req_body"`
		RespBody       string    `json:"resp_body"`
		ReqLen         int       `json:"req_len"`
		RespLen        int       `json:"resp_len"`
		ThrottleWaitMS int64     `json:"throttle_wait_ms"`
	}
	ctx := r.Context()
	err = s.pool.QueryRow(ctx, `
		SELECT id, task_id, intent_id, host, method, url, status_code, denied, deny_reason,
		       duration_ms, created_at, source,
		       left(req_body,$2), left(resp_body,$2), length(req_body), length(resp_body), throttle_wait_ms
		FROM traffic WHERE id=$1`, id, maxBody).Scan(
		&out.ID, &out.TaskID, &out.IntentID, &out.Host, &out.Method, &out.URL, &out.StatusCode,
		&out.Denied, &out.DenyReason, &out.DurationMS, &out.CreatedAt, &out.Source,
		&out.ReqBody, &out.RespBody, &out.ReqLen, &out.RespLen, &out.ThrottleWaitMS)
	if err != nil {
		writeErr(w, 404, "traffic record not found")
		return
	}
	writeJSON(w, 200, map[string]any{
		"id": out.ID, "task_id": out.TaskID, "intent_id": out.IntentID, "host": out.Host, "method": out.Method,
		"url": out.URL, "status_code": out.StatusCode, "denied": out.Denied,
		"deny_reason": out.DenyReason, "duration_ms": out.DurationMS,
		"created_at": out.CreatedAt, "source": out.Source,
		"req_body": out.ReqBody, "resp_body": out.RespBody,
		"req_len": out.ReqLen, "resp_len": out.RespLen,
		"throttle_wait_ms": out.ThrottleWaitMS,
		// 截断必须显式可见 —— 半截响应体被当成完整响应会制造错误结论。
		"req_truncated":  out.ReqLen > maxBody,
		"resp_truncated": out.RespLen > maxBody,
		"max_body_bytes": maxBody,
	})
}

// retestFinding 为一条发现发起重测: 创建跟踪意图 + 记录生命周期。
//
// ★ 不做裁决: 返回体里没有 verdict/fixed/still_vulnerable, findings.status
// 也不被自动改写。重测没复现 ≠ 已修复(前置条件/凭据/脏状态都可能导致),
// 平台只如实记录, 判定权留给人。
func (s *Server) retestFinding(w http.ResponseWriter, r *http.Request) {
	fid := r.PathValue("id")
	req, _ := decode[struct {
		Note string `json:"note"`
	}](r)
	ctx := r.Context()
	var taskID, title, evidence string
	if err := s.pool.QueryRow(ctx,
		`SELECT task_id, title, evidence FROM findings WHERE id=$1`, fid).Scan(&taskID, &title, &evidence); err != nil {
		writeErr(w, 404, "finding not found")
		return
	}
	binds := s.loadEvidenceBindings(ctx, taskID)[fid]
	if len(binds) == 0 {
		writeErr(w, 409, "bind at least one traffic record as evidence before requesting a retest")
		return
	}
	// 重测目标从证据本身推导(可复用, 不硬编码任何靶机):
	// 优先 proof 角色的请求, 其次第一条; host 必须在任务 scope 内由 egress 兜底。
	primary := binds[0]
	for _, b := range binds {
		if b.Role == "proof" {
			primary = b
			break
		}
	}
	host, path := evidenceTarget(primary.URL)
	if host == "" {
		writeErr(w, 409, "bound evidence has no usable request URL")
		return
	}
	objective := retestObjective(title, primary, path, req.Note)
	round := s.resumeRound(ctx, taskID)
	var intentID string
	if err := s.pool.QueryRow(ctx, `
		INSERT INTO intents(task_id, round, seq, objective, target, mode)
		VALUES($1,$2,1,$3,$4,'deep') RETURNING id`,
		taskID, round, objective, host).Scan(&intentID); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var retestID string
	if err := s.pool.QueryRow(ctx, `
		INSERT INTO finding_retests(finding_id, intent_id, note) VALUES($1,$2,$3) RETURNING id`,
		fid, intentID, req.Note).Scan(&retestID); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.logActivity(ctx, taskID, intentID, "system", map[string]any{
		"msg": "retest requested", "finding_id": fid, "retest_id": retestID,
		"objective": objective, "note": req.Note,
		"adjudication": "none — the platform records the retest; a human decides the outcome",
	})
	writeJSON(w, 200, map[string]any{
		"ok": true, "retest_id": retestID, "intent_id": intentID,
		"round": round, "status": "requested",
		"note": "重测已排入下一轮；平台不自动裁决修复与否，请对比重测证据后人工判定。",
	})
}

// evidenceTarget 从证据 URL 拆出 host 与 path(含查询串)。
func evidenceTarget(raw string) (host, path string) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", ""
	}
	host = u.Hostname()
	path = u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}
	return host, path
}

// retestObjective 生成重测意图文本: 引用原证据的具体请求, 要求复现同一条件,
// 并明确「没复现不等于已修复」—— 与 worker 提示词的阴性证据标准一致。
func retestObjective(title string, b evidenceBinding, path, note string) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "RETEST of a previously reported finding: %s. ", title)
	fmt.Fprintf(&sb, "Re-issue the SAME request under the SAME conditions as the bound evidence: %s %s (recorded status %d). ",
		b.Method, path, b.StatusCode)
	sb.WriteString("Establish the same preconditions first (authenticate as the same role, create/obtain a fresh object if the original one was consumed). ")
	sb.WriteString("Then compare the new response against the recorded evidence and report BOTH responses verbatim. ")
	sb.WriteString("If it does not reproduce, report it as INCONCLUSIVE with the actual responses and the precondition you could not satisfy — a failed reproduction is NOT proof that the issue is fixed. ")
	sb.WriteString("Do not claim fixed/verified-safe without a positive control showing the original attack still works on a known-vulnerable path.")
	if strings.TrimSpace(note) != "" {
		fmt.Fprintf(&sb, " Operator note: %s", strings.TrimSpace(note))
	}
	return sb.String()
}
