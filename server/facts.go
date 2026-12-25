package server

// facts.go —— P0 事实驱动攻击链 + not-applicable 语义 + P1 全局资产图。
//
// 借鉴 ARTEX 的"意图-事实推理链 + 双图分离", 但保持 Mr.Right 的既有边界:
//   - 事实(facts): worker 写回的结构化事实(凭据到手/会话建立/前置满足)。
//     意图声明 requires(前置事实键), planner 只派前置已就绪的下一步 ——
//     串行攻击链在无状态一次性沙箱下按序推进, 不再靠 LLM 每轮"凭感觉"接力。
//   - not-applicable: 目标不存在某攻击面时凭真实流量证据关闭维度,
//     而不是让缺口永远挂着 → resume 秒停。无证据的声明一律拒绝;
//     后续出现矛盾流量自动重开(不适用 ≠ 安全, 只是"该面不存在")。
//   - 全局资产图: assets 仍是任务内探索图(删除级联不变); global_assets 是
//     tenant 级真值库, 按 scope 主机键控 —— 只有授权 scope 相交的任务继承。
//
// 诚实性约束(与 Skeptic/覆盖闸门同一哲学):
//   - 事实必须带 evidence(空证据不入库); invalidated 事实不满足依赖。
//   - not-applicable 必须绑定真实 egress 流量(traffic_id), 且矛盾即重开。
//   - 依赖未就绪的意图不派单也不计失败 —— 下一轮事实到位后自动可派。

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// ---------- 事实依赖(纯函数, 可离线回归) ----------

// factRequirementsMet: 意图的全部前置事实键是否都已确立。
// established 为 nil 时任何非空 requires 都不满足(fail-closed:
// 读不到事实库 ≠ 事实已就绪, 与 egress fail-closed 同哲学)。
func factRequirementsMet(requires []string, established map[string]bool) bool {
	for _, k := range requires {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		if !established[k] {
			return false
		}
	}
	return true
}

// normalizeFactKey: 事实键归一 —— 小写、空白折叠、只留 [a-z0-9_.:-]。
// 键是 planner/worker 之间的契约标识(如 "session.alice" / "tier.gold"),
// 归一保证两端写法差异不破坏依赖匹配。空/全非法字符返回 ""。
func normalizeFactKey(k string) string {
	k = strings.ToLower(strings.TrimSpace(k))
	var sb strings.Builder
	prevSep := false
	for _, c := range k {
		switch {
		case c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == ':' || c == '-':
			sb.WriteRune(c)
			prevSep = false
		case c == ' ' || c == '\t':
			if !prevSep && sb.Len() > 0 {
				sb.WriteRune('-')
				prevSep = true
			}
		}
	}
	return strings.Trim(sb.String(), "-._:")
}

// sanitizeRequires: 清洗 planner 输出的 requires 数组(归一+去重+限量)。
// LLM 输出不可信: 超长/垃圾键直接丢弃, 上限 8 个防止依赖爆炸。
func sanitizeRequires(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, k := range in {
		nk := normalizeFactKey(k)
		if nk == "" || len(nk) > 80 || seen[nk] {
			continue
		}
		seen[nk] = true
		out = append(out, nk)
		if len(out) >= 8 {
			break
		}
	}
	return out
}

// wbFact: worker 写回的事实契约。
type wbFact struct {
	Key      string `json:"key"`
	Value    string `json:"value"`
	Evidence string `json:"evidence"`
	// Invalidate=true 表示推翻既有事实(如会话已失效)。推翻同样要证据。
	Invalidate bool `json:"invalidate"`
}

// validateFact: 事实入库前的确定性校验。返回归一键或错误。
// 无证据的事实一律拒绝 —— 事实是派单依据, 空口白话不能解锁攻击链。
func validateFact(f wbFact) (string, error) {
	key := normalizeFactKey(f.Key)
	if key == "" || len(key) > 80 {
		return "", fmt.Errorf("fact key invalid")
	}
	if strings.TrimSpace(f.Evidence) == "" {
		return "", fmt.Errorf("fact %q requires evidence", key)
	}
	if len(f.Value) > 2000 || len(f.Evidence) > 4000 {
		return "", fmt.Errorf("fact %q too large", key)
	}
	return key, nil
}

// taskScopeEntries: 任务的授权 scope 原文条目(全局资产键控用)。
// 读不到 scope 返回 nil —— 无授权边界就不晋升/不继承(fail-closed)。
func (s *Server) taskScopeEntries(ctx context.Context, taskID string) []string {
	var scopeB []byte
	if err := s.pool.QueryRow(ctx, `SELECT scope FROM tasks WHERE id=$1`, taskID).Scan(&scopeB); err != nil {
		return nil
	}
	var out []string
	_ = json.Unmarshal(scopeB, &out)
	return out
}

// establishedFacts: 任务当前已确立的事实键集合。
func (s *Server) establishedFacts(ctx context.Context, taskID string) map[string]bool {
	out := map[string]bool{}
	rows, err := s.pool.Query(ctx,
		`SELECT key FROM facts WHERE task_id=$1 AND status='established'`, taskID)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		if rows.Scan(&k) == nil {
			out[k] = true
		}
	}
	return out
}

// factLine: claim 回喂与 situation 渲染共用的事实行。
type factLine struct {
	Key, Value, Evidence string
}

// taskFacts: 已确立事实(带值与证据摘要), 按键排序保证渲染稳定。
func (s *Server) taskFacts(ctx context.Context, taskID string, limit int) []factLine {
	if limit <= 0 {
		limit = 24
	}
	rows, err := s.pool.Query(ctx, `
		SELECT key, value, left(evidence, 200) FROM facts
		WHERE task_id=$1 AND status='established' ORDER BY key LIMIT $2`, taskID, limit)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []factLine
	for rows.Next() {
		var f factLine
		if rows.Scan(&f.Key, &f.Value, &f.Evidence) == nil {
			out = append(out, f)
		}
	}
	return out
}

// factsSituation: planner 态势里的事实段 —— 已确立事实是派单依据,
// 等待中的依赖显式列出, planner 据此派"满足前置"的意图而非空转。
func (s *Server) factsSituation(ctx context.Context, taskID string) string {
	facts := s.taskFacts(ctx, taskID, 24)
	var waiting []string
	if rows, err := s.pool.Query(ctx, `
		SELECT objective, requires FROM intents
		WHERE task_id=$1 AND status='pending' AND requires<>'[]'::jsonb
		ORDER BY created_at LIMIT 12`, taskID); err == nil {
		for rows.Next() {
			var obj string
			var reqB []byte
			if rows.Scan(&obj, &reqB) == nil {
				var req []string
				_ = json.Unmarshal(reqB, &req)
				est := s.establishedFacts(ctx, taskID)
				var missing []string
				for _, k := range req {
					if !est[k] {
						missing = append(missing, k)
					}
				}
				if len(missing) > 0 {
					waiting = append(waiting, truncateStr(obj, 100)+" — waiting for facts: "+strings.Join(missing, ", "))
				}
			}
		}
		rows.Close()
	}
	if len(facts) == 0 && len(waiting) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("== ESTABLISHED FACTS (verified preconditions — build the attack chain on these; do NOT re-establish them) ==\n")
	if len(facts) == 0 {
		sb.WriteString("(none yet)\n")
	}
	for _, f := range facts {
		sb.WriteString(fmt.Sprintf("- %s = %s (evidence: %s)\n", f.Key, truncateStr(f.Value, 120), truncateStr(f.Evidence, 120)))
	}
	if len(waiting) > 0 {
		sb.WriteString("Intents WAITING on facts (dispatch intents that ESTABLISH the missing facts first; the waiting intents run automatically once facts land):\n")
		for _, w := range waiting {
			sb.WriteString("  - " + w + "\n")
		}
	}
	return sb.String()
}

// ---------- 控制台可见性(事实与不适用声明都必须可审, 不做黑箱) ----------

// taskFactsAPI: GET /api/tasks/{id}/facts —— 事实链与挂起意图可见。
func (s *Server) taskFactsAPI(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	taskID := r.PathValue("id")
	items := []map[string]any{}
	if rows, err := s.pool.Query(ctx, `
		SELECT key, value, left(evidence,600), status, coalesce(intent_id,''),
		       to_char(updated_at,'YYYY-MM-DD"T"HH24:MI:SS"Z"')
		FROM facts WHERE task_id=$1 ORDER BY status, key LIMIT 200`, taskID); err == nil {
		for rows.Next() {
			var k, v, ev, st, iid, ts string
			if rows.Scan(&k, &v, &ev, &st, &iid, &ts) == nil {
				items = append(items, map[string]any{
					"key": k, "value": v, "evidence": ev, "status": st,
					"intent_id": iid, "updated_at": ts,
				})
			}
		}
		rows.Close()
	}
	waiting := []map[string]any{}
	if rows, err := s.pool.Query(ctx, `
		SELECT id, objective, requires FROM intents
		WHERE task_id=$1 AND status='pending' AND requires<>'[]'::jsonb
		ORDER BY round, seq LIMIT 100`, taskID); err == nil {
		for rows.Next() {
			var id, obj string
			var reqB []byte
			if rows.Scan(&id, &obj, &reqB) == nil {
				var req []string
				_ = json.Unmarshal(reqB, &req)
				waiting = append(waiting, map[string]any{"intent_id": id, "objective": obj, "requires": req})
			}
		}
		rows.Close()
	}
	writeJSON(w, 200, map[string]any{"facts": items, "waiting_intents": waiting})
}

// taskDispositionsAPI: GET /api/tasks/{id}/dispositions —— 不适用声明与证据流量。
// 带上证据流量的 method/url/status, 让人能一眼判断声明是否站得住。
// derived=语义派生关闭(surface na → 攻击面维度), 单列呈现不混入原始声明。
func (s *Server) taskDispositionsAPI(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	taskID := r.PathValue("id")
	// 重算是懒触发的(planner 轮/写回时); API 读前也先对照真实流量重开矛盾声明,
	// 否则新矛盾流量到达后、下一轮 planner 前, 控制台会短暂展示已作废的声明。
	na := s.activeDispositions(ctx, taskID)
	items := []map[string]any{}
	if rows, err := s.pool.Query(ctx, `
		SELECT d.dimension, d.reason, d.status, d.traffic_id,
		       coalesce(t.method,''), coalesce(t.url,''), coalesce(t.status_code,0),
		       to_char(d.updated_at,'YYYY-MM-DD"T"HH24:MI:SS"Z"')
		FROM surface_dispositions d LEFT JOIN traffic t ON t.id=d.traffic_id
		WHERE d.task_id=$1 ORDER BY d.status, d.dimension LIMIT 200`, taskID); err == nil {
		for rows.Next() {
			var dim, reason, st, method, u, ts string
			var tid int64
			var code int
			if rows.Scan(&dim, &reason, &st, &tid, &method, &u, &code, &ts) == nil {
				items = append(items, map[string]any{
					"dimension": dim, "reason": reason, "status": st, "traffic_id": tid,
					"evidence_request": method + " " + u, "evidence_status": code, "updated_at": ts,
				})
			}
		}
		rows.Close()
	}
	// ★ 语义派生关闭单列(可审): 原始声明是 worker 写的, 派生是平台按
	// 词形对应+全失败流量推的 —— 两者必须分得开, 派生带来源声明溯源。
	derived := []map[string]any{}
	for d, reason := range na {
		if !strings.HasPrefix(reason, "derived from ") {
			continue
		}
		derived = append(derived, map[string]any{"dimension": d, "reason": reason})
	}
	sort.Slice(derived, func(i, j int) bool {
		return derived[i]["dimension"].(string) < derived[j]["dimension"].(string)
	})
	writeJSON(w, 200, map[string]any{"dispositions": items, "derived": derived})
}

// ---------- not-applicable(凭证据关闭不适用维度) ----------

// normalizeDispositionDimension: 确定性形态归一(零 LLM)。
// 真实任务观察: worker 常把描述写进 dimension("surface:/backup.sql.gz full SQL
// dump"、"surface:/admin (write/tamper endpoints)")。路径本身合法时剥离描述
// 尾巴救回声明; 救不回的保持原样交给校验拒绝 —— 不静默吞掉、不猜测语义。
// 多路径列表/自造前缀(authz:/x)语义不明确, 一律不归一。
func normalizeDispositionDimension(dim string) string {
	dim = strings.TrimSpace(dim)
	if !strings.HasPrefix(dim, "surface:/") {
		return dim
	}
	body := strings.TrimPrefix(dim, "surface:")
	// 路径字符集: RFC 3986 unreserved + sub-delims + "/"(不含空格/括号/逗号)。
	// 取最长合法路径前缀; 后面跟的是描述就剥掉。
	end := 0
	for end < len(body) {
		c := body[end]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			strings.ContainsRune("/-._~!$&'*+;=:@%", rune(c))
		if !ok {
			break
		}
		end++
	}
	path := body[:end]
	if len(path) < 2 || !strings.HasPrefix(path, "/") {
		return dim
	}
	if end == len(body) {
		return dim // 已规范
	}
	// 尾巴必须以分隔符起(空格/括号/破折号)才是"描述"; 逗号/分号是列表
	// 分隔符 —— 多路径列表语义不明确(只关第一个面会静默丢声明), 保持原样拒绝。
	if !strings.ContainsRune(" \t\n()（）—–", rune(body[end])) {
		return dim
	}
	if strings.ContainsAny(path, "{}<>\"'\\") {
		return dim
	}
	return "surface:" + path
}

// validDispositionDimension: 声明目标必须是已知维度名、业务面(surface:/api/x)
// 或矩阵模块名。开放集合但做形态校验, 防垃圾键。
func validDispositionDimension(dim string, knownDims map[string]bool) bool {
	dim = strings.TrimSpace(dim)
	if dim == "" || len(dim) > 120 {
		return false
	}
	if knownDims[dim] {
		return true
	}
	// 业务面: 任意绝对路径(不限 /api —— 靶机路由风格各异, 过度限制会误伤)。
	// 逗号/分号是列表分隔符: 多路径声明语义不明确, 拒绝(不静默只关第一个)。
	if strings.HasPrefix(dim, "surface:/") && !strings.ContainsAny(dim, " \t\n{}<>\"'\\,;，；") {
		return true
	}
	if a, b, ok := strings.Cut(dim, "/"); ok {
		// 复合覆盖维度: 两段都是已知 attackSurface 维度且至少一段带连字符
		// (payment-state/numeric-precision) = 两个维度同时不适用, 合法。
		// 当前 15 个覆盖维度均无连字符, 与模块名空间天然不相交;
		// 带连字符的形态要求保证未来扩维也不会与模块单格语义混淆。
		if knownDims[a] && knownDims[b] && (strings.Contains(a, "-") || strings.Contains(b, "-")) {
			return true
		}
		// 矩阵单格: "<module>/<dim>" —— 模块整体不适用与单维不适用是两回事
		return validMatrixName(a) && knownDims[b] && cellDimSet()[b]
	}
	// 矩阵模块名: 小写字母数字与 -/_ (与建模模块命名一致)
	return validMatrixName(dim)
}

// validMatrixName: 建模模块名的形态(小写字母数字与 -/_, 长度 ≥2)。
func validMatrixName(s string) bool {
	if len(s) < 2 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func cellDimSet() map[string]bool {
	out := map[string]bool{}
	for _, d := range cellDims {
		out[d] = true
	}
	return out
}

// knownDispositionDims: 平台已知的可声明维度全集(覆盖维度 + 矩阵维度)。
// 模块名走形态校验(建模产物是开放集合), 故这里只收固定枚举。
func knownDispositionDims() map[string]bool {
	out := map[string]bool{}
	for _, a := range attackSurface {
		out[a.Dim] = true
	}
	for _, d := range cellDims {
		out[d] = true
	}
	return out
}

// resolveDispositionEvidence: 不适用声明的证据必须是**本任务真实 egress 流量**。
//
// 两种引证方式(都不可信, 都在服务端复核):
//   - traffic_id: 直接给 id(控制面可见 id 的调用方/测试用), 按 id+task 复核;
//   - method+url: worker 引证自己真实发过的请求 —— 沙箱看不到 traffic 主键,
//     让它报 id 等于逼它编。服务端按 task+method+URL 反查真实流量行。
//
// 反查不到 = 请求从未真实发生 = 声明拒绝。返回解析出的 traffic_id(0=无效)。
func (s *Server) resolveDispositionEvidence(ctx context.Context, taskID string, trafficID int64, method, rawURL string) int64 {
	if trafficID > 0 {
		var id int64
		if err := s.pool.QueryRow(ctx,
			`SELECT id FROM traffic WHERE id=$1 AND task_id=$2 AND source='egress'`,
			trafficID, taskID).Scan(&id); err == nil {
			return id
		}
		return 0
	}
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return 0
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	var id int64
	// URL 允许省略 scheme/host(worker 常写相对路径): 按路径后缀匹配, 但仍要求
	// 该 URL 真实出现在本任务 egress 留痕里。method 为空则不限方法。
	q := `SELECT id FROM traffic WHERE task_id=$1 AND source='egress' AND url=$2`
	args := []any{taskID, rawURL}
	if method != "" {
		q += ` AND upper(method)=$3`
		args = append(args, method)
	}
	q += ` ORDER BY id DESC LIMIT 1`
	if err := s.pool.QueryRow(ctx, q, args...).Scan(&id); err == nil {
		return id
	}
	if u, err := url.Parse(rawURL); err == nil && u.Path != "" {
		q2 := `SELECT id FROM traffic WHERE task_id=$1 AND source='egress' AND url LIKE '%'||$2`
		args2 := []any{taskID, u.Path}
		if u.RawQuery != "" {
			args2[1] = u.Path + "?" + u.RawQuery
		}
		if method != "" {
			q2 += ` AND upper(method)=$3`
			args2 = append(args2, method)
		}
		q2 += ` ORDER BY id DESC LIMIT 1`
		if err := s.pool.QueryRow(ctx, q2, args2...).Scan(&id); err == nil {
			return id
		}
	}
	return 0
}

// dispositionContradicts: 后续真实流量是否推翻了"不适用"声明。
// 判定是确定性的: 该维度相关关键词出现在【成功触达】的真实请求/响应里,
// 或声明的业务面出现了真实 2xx 流量 ⇒ 面存在, 声明作废。
// 注意: 4xx/被拒流量不构成矛盾(打不进去恰是"不适用/被挡"的常态),
// 只有真实成功交互才重开 —— 与 gate 解除同语义。
func dispositionContradicts(dim string, kws []string, requests []coverageRequest) bool {
	for _, r := range requests {
		if r.Denied || r.Status < 200 || r.Status >= 300 {
			continue
		}
		if strings.HasPrefix(dim, "surface:") {
			sf := strings.TrimPrefix(dim, "surface:")
			p := r.path()
			if p != "" && (p == sf || strings.HasPrefix(p, sf+"/")) {
				return true
			}
			continue
		}
		text := strings.ToLower(r.URL + " " + r.ReqBody + " " + r.RespBody)
		for _, kw := range kws {
			if strings.Contains(text, kw) {
				return true
			}
		}
	}
	return false
}

// compoundCoverageDims: 复合覆盖维度声明 → 成员维度列表(非复合返回 nil)。
// 与 validDispositionDimension 的复合格式判定同口径: 两段都必须是已知
// attackSurface 维度且至少一段带连字符(与模块名空间不相交)。
func compoundCoverageDims(dim string, knownDims map[string]bool) []string {
	if strings.HasPrefix(dim, "surface:") {
		return nil
	}
	a, b, ok := strings.Cut(dim, "/")
	if !ok || !knownDims[a] || !knownDims[b] {
		return nil
	}
	if !strings.Contains(a, "-") && !strings.Contains(b, "-") {
		return nil
	}
	return []string{a, b}
}

// activeDispositions: 任务当前有效的不适用声明(dimension → reason)。
// 每次调用都对照全量真实流量重开矛盾声明(幂等, 确定性, 零 LLM)。
func (s *Server) activeDispositions(ctx context.Context, taskID string) map[string]string {
	out := map[string]string{}
	rows, err := s.pool.Query(ctx, `
		SELECT dimension, reason FROM surface_dispositions
		WHERE task_id=$1 AND status='not_applicable'`, taskID)
	if err != nil {
		return out
	}
	type disp struct{ dim, reason string }
	var all []disp
	for rows.Next() {
		var d disp
		if rows.Scan(&d.dim, &d.reason) == nil {
			all = append(all, d)
		}
	}
	rows.Close()
	if len(all) == 0 {
		return out
	}
	requests, _ := s.loadCoverageRequests(ctx, taskID)
	kwOf := map[string][]string{}
	for _, a := range attackSurface {
		kwOf[a.Dim] = a.Kws
	}
	known := knownDispositionDims()
	for _, d := range all {
		// 复合覆盖维度: 任一成员维度被矛盾即整体重开(与声明语义对称)。
		members := compoundCoverageDims(d.dim, known)
		if members == nil {
			members = []string{d.dim}
		}
		contradicted := false
		for _, m := range members {
			if dispositionContradicts(m, kwOf[m], requests) {
				contradicted = true
				break
			}
		}
		if contradicted {
			_, _ = s.pool.Exec(ctx, `
				UPDATE surface_dispositions SET status='reopened'
				WHERE task_id=$1 AND dimension=$2 AND status='not_applicable'`, taskID, d.dim)
			s.logActivity(ctx, taskID, "", "system", map[string]any{
				"msg": "not-applicable disposition reopened by contradicting traffic", "dimension": d.dim,
			})
			continue
		}
		out[d.dim] = d.reason
		// 复合声明展开到每个成员维度: 覆盖判定(coverageSplit)按单维查表。
		for _, m := range members {
			out[m] = d.reason
		}
	}
	// ★ 语义派生(遗留修复①): surface 声明关闭后, 其词形语义对应的攻击面
	// 维度同样不适用(payment 面不存在 ⇒ payment-state 无的放矢)。
	// fail-closed: 只派生【该面全部真实流量失败】的声明; 任何真实 2xx
	// 否决派生(面存在)。派生条目带 "derived from" 溯源, 单列可审;
	// 原始声明被矛盾重开时派生条目随之消失(本函数每次全量重算)。
	for d, reason := range s.derivedSurfaceNA(ctx, out, requests) {
		out[d] = reason
	}
	return out
}

// applyPlanDispositions: 把不适用声明落到矩阵格上(纯函数, 可离线回归)。
//
// 三种作用域, 语义严格区分:
//   - "surface:/api/x"  → 该路径下的模块整行不适用(业务面不存在)
//   - "<module>"        → 该模块整行不适用(建模模块在目标上不存在)
//   - "<module>/<dim>"  → 只关这一格(模块存在但该维度不适用)
//
// 已有 tested 的格不被覆盖(真实测过的证据优先于声明)。标注 status 仍是 gap
// 家族但前缀独立("not-applicable:"), 与 no-reachable-role / budget-deferred
// 三者互不覆盖 —— planCellGaps 据此不计缺口, 报告仍如实列出。
func applyPlanDispositions(p *testPlan, disp map[string]string) bool {
	if p == nil {
		return false
	}
	// 注意: disp 为空也要走一遍 —— 全部声明被矛盾流量重开时必须擦掉过期标注。
	// 匹配优先级确定化: 单格 > 模块 > 业务面(按字典序取首个命中面)。
	surfaces := make([]string, 0, len(disp))
	for d := range disp {
		if strings.HasPrefix(d, "surface:/") {
			surfaces = append(surfaces, d)
		}
	}
	sort.Strings(surfaces)
	changed := false
	for i := range p.Cells {
		c := &p.Cells[i]
		if c.Status == "tested" {
			continue // 真实测过的证据优先于任何声明
		}
		reason, hit := "", false
		if r, ok := disp[c.Module+"/"+c.Dim]; ok {
			reason, hit = r, true
		} else if r, ok := disp[c.Module]; ok {
			reason, hit = r, true
		} else {
			for _, d := range surfaces {
				if cellModuleOnSurface(c.Module, strings.TrimPrefix(d, "surface:")) {
					reason, hit = disp[d], true
					break
				}
			}
		}
		status, nr := c.Status, c.Reason
		if hit {
			status, nr = "gap", "not-applicable: "+truncateStr(reason, 300)
		} else if strings.HasPrefix(c.Reason, "not-applicable:") {
			// 声明已被矛盾流量重开 → 擦掉标注回到真实状态(缺凭据仍 gap,
			// 否则 pending), 由后续证据重算决定, 不留过期标注。
			status, nr = "pending", ""
			if c.Reason == "" {
				continue
			}
		}
		if c.Status != status || c.Reason != nr {
			c.Status, c.Reason = status, nr
			changed = true
		}
	}
	return changed
}

// dispositionCoversEndpoint: 端点("METHOD /path" 或裸路径)是否落在已声明
// 不适用的业务面下。只认 surface: 前缀的声明, 按路径前缀匹配(含子路径) ——
// 模块级/维度级声明不在此处生效(它们由矩阵格判定负责), 避免过度关闭。
func dispositionCoversEndpoint(disp map[string]string, endpoint string) bool {
	if len(disp) == 0 {
		return false
	}
	_, path := splitModelEndpoint(endpoint)
	if path == "" {
		return false
	}
	for d := range disp {
		if !strings.HasPrefix(d, "surface:/") {
			continue
		}
		sf := strings.TrimPrefix(d, "surface:")
		if path == sf || strings.HasPrefix(path, sf+"/") {
			return true
		}
	}
	return false
}

// cellModuleOnSurface: 模块名与业务面路径是否对应。
// 建模模块名常来自 /api/<segment> 的 segment(backfillModelModules 同源),
// 故跳过通用技术前缀(api/v1/v2/rest)取首个业务段; 也允许模块名本身就是首段
// (如 admin 面板模块 ↔ /admin/panel)。只做保守的字面匹配, 宁可不关也不多关。
func cellModuleOnSurface(module, surfacePath string) bool {
	mod := strings.ToLower(strings.TrimSpace(module))
	if mod == "" {
		return false
	}
	segs := strings.Split(strings.Trim(surfacePath, "/"), "/")
	if len(segs) == 0 || segs[0] == "" {
		return false
	}
	if strings.EqualFold(mod, segs[0]) {
		return true
	}
	for _, seg := range segs {
		switch strings.ToLower(seg) {
		case "", "api", "rest", "v1", "v2", "v3":
			continue
		}
		return strings.EqualFold(mod, seg)
	}
	return false
}

// dispositionsSituation: planner 态势里的不适用段(透明呈现, 不隐藏)。
func (s *Server) dispositionsSituation(ctx context.Context, taskID string) string {
	disp := s.activeDispositions(ctx, taskID)
	if len(disp) == 0 {
		return ""
	}
	keys := make([]string, 0, len(disp))
	for k := range disp {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var sb strings.Builder
	sb.WriteString("== NOT APPLICABLE (evidence-backed: these surfaces do NOT exist on this target — do NOT dispatch intents for them; they are closed, not 'safe') ==\n")
	for _, k := range keys {
		sb.WriteString(fmt.Sprintf("- %s: %s\n", k, truncateStr(disp[k], 160)))
	}
	return sb.String()
}

// ---------- 全局资产图(P1: 跨任务知识复利) ----------

// globalAssetKinds: 可晋升全局真值库的资产类别。
// 只收"客观可复用"的知识: 端点/凭据/门槛/面/入口/参数变体/模型结构。
// note/state 是任务内过程观察(脏状态/临时笔记), 不跨任务复用。
var globalAssetKinds = map[string]bool{
	"endpoint": true, "credential": true, "gate": true, "surface": true,
	"entry": true, "param-variant": true, "frontend-endpoint": true,
	"model-module": true, "model-entity": true, "model-flow": true,
	"model-role": true, "model-note": true, "host": true, "service": true,
}

// scopeHostKey: scope 条目 → 归一主机键(小写, 去 scheme/路径/端口)。
// 全局库按主机键控: 端口不同的同主机服务共享知识(端点路径含端口信息时
// 由 value 自身区分); 不同主机绝不互借(授权边界)。
func scopeHostKey(entry string) string {
	e := strings.ToLower(strings.TrimSpace(entry))
	e = strings.TrimPrefix(strings.TrimPrefix(e, "http://"), "https://")
	if i := strings.IndexAny(e, "/?#"); i >= 0 {
		e = e[:i]
	}
	if u, err := url.Parse("http://" + e); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	if i := strings.LastIndex(e, ":"); i > 0 {
		e = e[:i]
	}
	return strings.Trim(e, "[]")
}

// taskScopeHosts: 任务 scope 的归一主机集合。
func taskScopeHosts(sc []string) map[string]bool {
	out := map[string]bool{}
	for _, e := range sc {
		if h := scopeHostKey(e); h != "" {
			out[h] = true
		}
	}
	return out
}

// assetHosts: 资产 value/meta 里可提取的主机(端点 URL / host 类资产)。
// 提取不到主机的资产(如裸凭据 user:pass)挂到任务全部 scope 主机 ——
// 凭据属于整个授权目标, 同 scope 复测理应继承。
func assetHosts(kind, value string, scopeHosts map[string]bool) []string {
	v := strings.TrimSpace(value)
	lower := strings.ToLower(v)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		if u, err := url.Parse(v); err == nil && u.Hostname() != "" {
			h := strings.ToLower(u.Hostname())
			if scopeHosts[h] {
				return []string{h}
			}
			return nil // 越界主机不入库(防御: 资产不得携带 scope 外目标)
		}
	}
	if kind == "host" || kind == "service" {
		h := scopeHostKey(v)
		if h != "" && scopeHosts[h] {
			return []string{h}
		}
		return nil
	}
	// 无主机语义的资产(credential/note/model-*): 挂全部 scope 主机
	var out []string
	for h := range scopeHosts {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// promoteGlobalAssets: 把任务资产晋升进全局真值库(幂等 upsert)。
// 只收 globalAssetKinds 白名单类别; 冲突时保留最新 meta(知识更新)。
func (s *Server) promoteGlobalAssets(ctx context.Context, taskID string, sc []string, assets []wbAsset) {
	hosts := taskScopeHosts(sc)
	if len(hosts) == 0 {
		return
	}
	for _, a := range assets {
		if a.Kind == "" || a.Value == "" || !globalAssetKinds[a.Kind] {
			continue
		}
		dedup := a.Kind + ":" + a.Value
		for _, h := range assetHosts(a.Kind, a.Value, hosts) {
			_, _ = s.pool.Exec(ctx, `
				INSERT INTO global_assets(tenant_id, host, kind, value, dedup_key, meta, source_task)
				VALUES('t-default',$1,$2,$3,$4,$5,$6)
				ON CONFLICT(tenant_id, host, dedup_key) DO UPDATE
				SET meta=EXCLUDED.meta, source_task=EXCLUDED.source_task, updated_at=now()`,
				h, a.Kind, a.Value, dedup, a.Meta, taskID)
		}
	}
}

// inheritGlobalAssets: 新任务启动时从全局库继承同 scope 主机知识。
// 写入任务 assets(带 inherited 标记) + 锚点表(可见可审)。
// 返回继承条数。幂等: 已有同 dedup 键的任务资产不重复写。
func (s *Server) inheritGlobalAssets(ctx context.Context, taskID string, sc []string) int {
	hosts := taskScopeHosts(sc)
	if len(hosts) == 0 {
		return 0
	}
	// gate/surface/entry/param-variant 是侦察信号, 继承后仍参与本任务判定;
	// credential/endpoint/model-* 是接力关键知识。按类别限额防淹没。
	rows, err := s.pool.Query(ctx, `
		SELECT id, kind, value, dedup_key, coalesce(meta,'') FROM global_assets
		WHERE tenant_id='t-default' AND host = ANY($1)
		ORDER BY updated_at DESC LIMIT 400`, pgTextArray(hosts))
	if err != nil {
		return 0
	}
	type ga struct {
		id              int64
		kind, value, dk string
		meta            string
	}
	var all []ga
	for rows.Next() {
		var g ga
		if rows.Scan(&g.id, &g.kind, &g.value, &g.dk, &g.meta) == nil {
			all = append(all, g)
		}
	}
	rows.Close()
	n := 0
	for _, g := range all {
		// inherited 标记必须无条件成立: meta 可能是任意自由文本(如 "registered"),
		// 不能只在 JSON 形态时合并 —— 否则继承溯源对非 JSON meta 静默丢失。
		m := map[string]any{"inherited": true}
		var orig map[string]any
		if json.Unmarshal([]byte(g.meta), &orig) == nil && orig != nil {
			for k, v := range orig {
				m[k] = v
			}
			m["inherited"] = true
		} else if strings.TrimSpace(g.meta) != "" {
			m["note"] = truncateStr(g.meta, 500)
		}
		meta := `{"inherited":true}`
		if b, err := json.Marshal(m); err == nil {
			meta = string(b)
		}
		tag, err := s.pool.Exec(ctx, `
			INSERT INTO assets(task_id, kind, value, dedup_key, meta)
			VALUES($1,$2,$3,$4,$5) ON CONFLICT(tenant_id, task_id, dedup_key) DO NOTHING`,
			taskID, g.kind, g.value, g.dk, meta)
		if err != nil {
			continue
		}
		// 锚点只记真实新继承的(已存在的不重复记)
		if tag.RowsAffected() > 0 {
			n++
			_, _ = s.pool.Exec(ctx, `
				INSERT INTO task_asset_anchors(task_id, global_asset_id)
				VALUES($1,$2) ON CONFLICT DO NOTHING`, taskID, g.id)
		}
	}
	if n > 0 {
		s.logActivity(ctx, taskID, "", "system", map[string]any{
			"msg": "inherited global asset knowledge from earlier tasks (same authorized scope)", "count": n,
		})
	}
	return n
}

// pgTextArray: map 键 → pg text[](参数化绑定用)。
func pgTextArray(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// purgeGlobalContributions: 删除任务时清除其贡献的全局条目(尊重删除承诺)。
// 其他任务已继承的副本不受影响(它们是自己任务内的资产, 随各自任务删除)。
func (s *Server) purgeGlobalContributions(ctx context.Context, taskID string) {
	_, _ = s.pool.Exec(ctx, `DELETE FROM global_assets WHERE source_task=$1`, taskID)
}

// scopeIntersects: 两任务 scope 是否相交(全局继承的授权前提, 测试用)。
func scopeIntersects(a, b []string) bool {
	ha, hb := taskScopeHosts(a), taskScopeHosts(b)
	for h := range ha {
		if hb[h] {
			return true
		}
	}
	return false
}
