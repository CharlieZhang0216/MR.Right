package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/charliezhang0216/mr.right/core/guard"
	"github.com/charliezhang0216/mr.right/core/llm"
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
	return s.applyGuardPolicy(ctx, out)
}

// hardDestructionRuleNames 是「批量/不可逆销毁」类内置规则。它们默认是硬底线:
// 任务级授权与预授权都不能把 deny 降级, 控制台也不允许停用。
//
// 为什么单列名单而不是给所有 deny 加锁: 用户明确要求「不要过度限制, 免得伤到
// 其他类型靶机」。客户在自有环境里做删除测试是合理需求, 因此提供
// settings.guard.hard_destruction=approve 的显式逃生口 —— 降级后仍逐条人工审批,
// 不是放行。单对象删除规则从来就是 approve, 不受本机制影响。
var hardDestructionRuleNames = map[string]bool{
	"[内置] 批量销毁类接口":   true,
	"[内置] 批量销毁类动作参数": true,
}

// applyGuardPolicy 把平台策略(硬底线)叠加到规则集上。策略存在 settings 里,
// 规则表只存策略数据本身 —— 单一事实来源, 避免两处状态漂移。
func (s *Server) applyGuardPolicy(ctx context.Context, rules []guard.Rule) []guard.Rule {
	hard := s.hardDestructionDenied(ctx)
	for i := range rules {
		if hardDestructionRuleNames[rules[i].Name] {
			rules[i].Hard = hard
		}
	}
	return rules
}

func (s *Server) internalRules(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	all := append(s.loadRules(ctx, "host"), s.loadRules(ctx, "tool_input")...)
	if all == nil {
		all = []guard.Rule{}
	}
	writeJSON(w, 200, all)
}

// ---------- scope 白名单下发(egress fail-closed 用) ----------

// internalScopes: 返回当前「运行中」任务的 scope 并集。
// egress 默认拒绝一切出网, 仅放行命中该白名单的 host。
// 与 traffic 归属同一假设: 同时只有一个 running 任务(多任务并发时取并集,
// 语义为「任一运行中任务授权的目标都可达」——scope 由创建者负责, 且留痕可按任务审计)。
//
// ★ Skeptic 对照验证: 终态任务的 finding 重放需要短暂可达。持有未过期
// skeptic_grants 的任务额外下发 —— scope 仍是该任务自己的(不扩权),
// 授予显式、短时效(2min)、留痕可审计, 到期自动失效回到 fail-closed。
func (s *Server) internalScopes(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	// ★ pause/drain: paused 任务的 scope 仍下发 —— 在飞 worker 要跑完写回,
	// 其出网必须继续可达(否则 drain 变成硬断)。paused 不派新意图(planner
	// 已取消), claim 也被挡, 所以保留 scope 不会引入新的攻击面。
	rows, err := s.pool.Query(ctx, `
		SELECT id, scope, budget FROM tasks WHERE status IN ('running','paused')
		UNION
		SELECT t.id, t.scope, t.budget FROM tasks t
		WHERE EXISTS (SELECT 1 FROM skeptic_grants g WHERE g.task_id=t.id AND g.expires_at > now())`)
	if err != nil {
		writeJSON(w, 200, map[string]any{"tasks": []any{}})
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id string
		var scopeB, budgetB []byte
		if err := rows.Scan(&id, &scopeB, &budgetB); err != nil {
			continue
		}
		var items []string
		_ = json.Unmarshal(scopeB, &items)
		// Noise Governor 档位随 scope 下发(数据面强制执行的唯一来源)。
		// 缺省/解析失败 → relaxed: 老任务与脏数据绝不意外收紧。
		noise := "relaxed"
		var budget struct {
			Noise string `json:"noise"`
		}
		if json.Unmarshal(budgetB, &budget) == nil {
			switch strings.ToLower(strings.TrimSpace(budget.Noise)) {
			case "moderate", "strict":
				noise = strings.ToLower(strings.TrimSpace(budget.Noise))
			}
		}
		out = append(out, map[string]any{"task_id": id, "scope": items, "noise": noise})
	}
	writeJSON(w, 200, map[string]any{"tasks": out})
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
	var taskID, objective, target, goal, mode, taskStatus string
	var scopeB, reqB []byte
	var archivedAt *time.Time
	err = s.pool.QueryRow(ctx, `
		SELECT i.task_id, i.objective, i.target, t.goal, t.scope, i.mode, i.requires, t.status, t.archived_at
		FROM intents i JOIN tasks t ON t.id=i.task_id WHERE i.id=$1`, req.IntentID).
		Scan(&taskID, &objective, &target, &goal, &scopeB, &mode, &reqB, &taskStatus, &archivedAt)
	if err != nil {
		writeErr(w, 404, "intent not found")
		return
	}
	// ★ pause/drain 第二道闸: paused 任务不再领取新意图(在飞已领取的
	// 照常跑完写回)。409 而非 404 —— 意图存在, resume 后可续。
	if taskStatus == "paused" {
		writeErr(w, 409, "task is paused; resume to claim new intents")
		return
	}
	// ★ #201 归档闸(与 paused 同层): 已归档任务的意图不可领取 ——
	// 遗留 pending 意图(如重测排队)不得让归档任务悄悄复活出网。
	if archivedAt != nil {
		writeErr(w, 409, "task is archived; unarchive to claim intents")
		return
	}
	// ★ 事实驱动攻击链(P0): 前置事实未全部就绪的意图不可领取 ——
	// planner 侧已过滤, 这里是执行面的第二道闸(runner 直接点名/重试同样挡住)。
	// 409 而非 404: 意图存在但还不能跑, runner 应换意图或等待, 不是当作丢失。
	var requires []string
	_ = json.Unmarshal(reqB, &requires)
	if !factRequirementsMet(requires, s.establishedFacts(ctx, taskID)) {
		writeErr(w, 409, "intent preconditions not established: "+strings.Join(requires, ", "))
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

	// ★ 资产图回喂(ADR-007): 把本任务已积累的资产(凭据/端点/笔记)带给 worker。
	// 背景: 一次性沙箱每轮丢失 JWT/cookie, 早期实测 worker 每轮重复登录+重复侦察。
	// 资产图是跨轮共享内存(架构版 §3.2 双图), claim 时回喂即实现"接力探索"。
	type assetLine struct {
		Kind, Value, Meta string
	}
	var known []assetLine
	seenAsset := map[string]bool{}
	addKnown := func(a assetLine) {
		key := a.Kind + "\x00" + a.Value
		if !seenAsset[key] {
			seenAsset[key] = true
			known = append(known, a)
		}
	}
	// ★ 侦察信号类(gate/param-variant/entry/surface)按类别限额单独取,
	// 避免数百条 gate 挤掉凭据/端点等接力关键资产(按 created_at 全量取时
	// 早期枚举产生的 gate 洪峰会占满 LIMIT)。
	// ★ 接力关键类(credential/state/model-*)同样按类别限额单独取:
	// acme-portal 回归实测 session_token 会话资产排全量第 65 位, 被最旧 40 条
	// 窗口挤出 → 后续每轮重新登录撞限流, 误报"session 签发损坏"。
	// 会话/凭据/模型是跨轮接力的命脉, 必须保证在回喂窗口内(取最新)。
	rows, err := s.pool.Query(ctx, `
		SELECT kind, value, coalesce(meta,'') FROM assets
		WHERE task_id=$1 AND kind NOT IN ('gate','param-variant','entry','surface','credential','state','model-module','model-entity','model-flow','model-role','model-note')
		ORDER BY created_at DESC LIMIT 30`, taskID)
	if err == nil {
		for rows.Next() {
			var a assetLine
			if rows.Scan(&a.Kind, &a.Value, &a.Meta) == nil {
				addKnown(a)
			}
		}
		rows.Close()
	}
	for _, sig := range []struct {
		kind  string
		limit int
	}{{"credential", 8}, {"state", 12}, {"model-module", 20}, {"model-role", 8}, {"model-flow", 8}, {"model-entity", 8}, {"model-note", 6}} {
		if rows, err := s.pool.Query(ctx, `
			SELECT kind, value, coalesce(meta,'') FROM assets
			WHERE task_id=$1 AND kind=$2 ORDER BY created_at DESC LIMIT $3`, taskID, sig.kind, sig.limit); err == nil {
			for rows.Next() {
				var a assetLine
				if rows.Scan(&a.Kind, &a.Value, &a.Meta) == nil {
					addKnown(a)
				}
			}
			rows.Close()
		}
	}
	for _, sig := range []struct {
		kind  string
		limit int
	}{{"gate", 12}, {"param-variant", 12}, {"entry", 6}, {"surface", 10}} {
		if rows, err := s.pool.Query(ctx, `
			SELECT kind, value, coalesce(meta,'') FROM assets
			WHERE task_id=$1 AND kind=$2 ORDER BY created_at LIMIT $3`, taskID, sig.kind, sig.limit); err == nil {
			for rows.Next() {
				var a assetLine
				if rows.Scan(&a.Kind, &a.Value, &a.Meta) == nil {
					addKnown(a)
				}
			}
			rows.Close()
		}
	}
	// 已报告漏洞标题: 提示 worker 不要重复劳动
	var foundTitles []string
	rows, err = s.pool.Query(ctx, `
		SELECT DISTINCT title FROM findings WHERE task_id=$1 ORDER BY title LIMIT 20`, taskID)
	if err == nil {
		for rows.Next() {
			var t string
			if rows.Scan(&t) == nil {
				foundTitles = append(foundTitles, t)
			}
		}
		rows.Close()
	}

	// ★ 事实回喂(P0): 已确立的前置事实(凭据到手/会话建立/门槛满足)带值与证据
	// 交给 worker —— 攻击链下一步直接站在既有事实上, 不重复确立。
	// 不适用声明同样下发: worker 不该再去测已被证据关闭的面。
	type factOut struct {
		Key      string `json:"key"`
		Value    string `json:"value"`
		Evidence string `json:"evidence"`
	}
	var factsOut []factOut
	for _, f := range s.taskFacts(ctx, taskID, 24) {
		factsOut = append(factsOut, factOut{Key: f.Key, Value: f.Value, Evidence: f.Evidence})
	}
	type dispOut struct {
		Dimension string `json:"dimension"`
		Reason    string `json:"reason"`
	}
	var dispOutList []dispOut
	for d, reason := range s.activeDispositions(ctx, taskID) {
		dispOutList = append(dispOutList, dispOut{Dimension: d, Reason: reason})
	}

	// ★ Chat steering: 未消费的操作员引导同样下发给执行面。
	// 只读不标记 —— 消费标记归 planner(hintsSituation), 避免 worker 先领
	// 走导致 planner 决策时听不到引导。
	opHints := s.pendingHints(ctx, taskID, 8)

	s.logActivity(ctx, taskID, req.IntentID, "system", map[string]any{"msg": "intent claimed by runner", "objective": objective})
	writeJSON(w, 200, map[string]any{
		"intent_id": req.IntentID, "task_id": taskID, "objective": objective,
		"target": target, "goal": goal, "scope": scope, "mode": mode,
		"known_assets":   known,
		"found_titles":   foundTitles,
		"requires":       requires,
		"facts":          factsOut,
		"not_applicable": dispOutList,
		"operator_hints": opHints,
	})
}

// ---------- 命令前置检查(guard) ----------

func (s *Server) internalPrecheck(w http.ResponseWriter, r *http.Request) {
	req, err := decode[struct {
		Command  string `json:"command"`
		IntentID string `json:"intent_id"`
	}](r)
	if err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	ctx := r.Context()
	d := guard.EvaluateCommand(s.loadRules(ctx, "tool_input"), req.Command)
	// 任务级预授权: 用户创建任务时显式声明授权范围内写操作免逐条审批。
	// 只放行内置写类 HTTP 审批; deny/自定义审批/越界出网均不受影响。
	var intentTask, intentMode string
	if req.IntentID != "" {
		_ = s.pool.QueryRow(ctx, `SELECT task_id, mode FROM intents WHERE id=$1`, req.IntentID).
			Scan(&intentTask, &intentMode)
		if applyPreauthorizedWrite(&d, s.taskPreauthWrites(ctx, intentTask)) {
			s.logActivity(ctx, intentTask, req.IntentID, "system", map[string]any{
				"msg":  "write auto-approved (task preauthorization)",
				"rule": d.Rule, "command": truncateStr(req.Command, 200),
			})
		}
	}
	// 身份动作(登录/注册/发码)豁免按命令形态风险判定, 不按执行阶段:
	// 严格字面量 curl + 自助身份路由 + 凭据字段白名单本身就是安全边界,
	// 渗透期第一步登录与建模期同样低风险。绑死 mode=="model" 会让渗透链
	// 在第一步就卡审批 → 拿不到会话 → 整条链断电(见 identityWriteExemptForMode)。
	// 业务写、复杂 shell、文件输出、敏感路由、自定义审批及 deny 均不受影响。
	if req.IntentID != "" && modelingWriteApprovalWhitelisted(d.Action, d.Rule, req.Command) {
		if identityWriteExemptForMode(intentMode) {
			// 留痕必须带 task_id, 否则按任务查审计链看不到这次自动放行。
			s.logActivity(ctx, intentTask, req.IntentID, "system", map[string]any{
				"msg":  "identity write auto-approved (low-risk literal request)",
				"rule": d.Rule, "mode": intentMode, "command": truncateStr(req.Command, 200),
			})
			d.Action = "allow"
		}
	}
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

	// ★ 任务级预授权优先于记忆: 冷启动(尚无任何人工决定)时也能放行,
	// 否则无人值守的首个写请求必然等满 180s 后 expired。
	// 仅限内置写类 HTTP 规则; deny 与自定义审批仍走原流程。
	// ★ req.Rule 是 runner 回传的字符串, 不可信: 必须用命令在 server 侧
	// 重新求值, 否则伪造 rule 名即可让自定义审批/deny 被预授权绕过。
	preauthDecision := guard.EvaluateCommand(s.loadRules(ctx, "tool_input"), req.Command)
	if preauthorizedWriteApproval(s.taskPreauthWrites(ctx, req.TaskID), preauthDecision.Action, preauthDecision.Rule) {
		var id string
		if err := s.pool.QueryRow(ctx, `
			INSERT INTO approvals(task_id, intent_id, tool, command, rule_name, status, decided_by)
			VALUES($1,$2,'bash',$3,$4,'approved','task-preauth') RETURNING id`,
			req.TaskID, req.IntentID, req.Command, req.Rule).Scan(&id); err == nil {
			s.logActivity(ctx, req.TaskID, req.IntentID, "system", map[string]any{
				"msg": "approval auto-approved by task preauthorization", "rule": req.Rule,
				"approval_id": id, "command": truncateStr(req.Command, 120),
			})
			writeJSON(w, 200, map[string]any{"id": id, "status": "approved", "by_preauth": true})
			return
		}
	}

	// ★ 审批记忆(ADR-008): 同任务同规则已有终局决定 → 直接复用, 不再打扰人工。
	// 背景: 早期实测中大量工具调用触发审批等待, 登录类 POST
	// 被规则反复拦截烧光预算。批准是「任务级信任授予」: 用户批准某规则一次, 即表示
	// 接受该类动作在本任务内执行。拒绝同样记忆, 防止 worker 死循环重试。
	// ★ 粒度可配置 —— settings["approval.memory"]=off 时逐条人工审批。
	if s.approvalMemoryOn(ctx) {
		var memStatus, memBy string
		err = s.pool.QueryRow(ctx, `
			SELECT status, coalesce(decided_by,'') FROM approvals
			WHERE task_id=$1 AND rule_name=$2 AND status IN ('approved','denied')
			ORDER BY coalesce(decided_at, created_at) DESC LIMIT 1`, req.TaskID, req.Rule).Scan(&memStatus, &memBy)
		if err == nil && (memStatus == "approved" || memStatus == "denied") {
			var id string
			if err := s.pool.QueryRow(ctx, `
				INSERT INTO approvals(task_id, intent_id, tool, command, rule_name, status, decided_by)
				VALUES($1,$2,'bash',$3,$4,$5,'approval-memory') RETURNING id`,
				req.TaskID, req.IntentID, req.Command, req.Rule, memStatus).Scan(&id); err == nil {
				s.logActivity(ctx, req.TaskID, req.IntentID, "system", map[string]any{
					"msg": "approval auto-" + memStatus + " by memory", "rule": req.Rule,
					"original_decided_by": memBy, "approval_id": id,
					"command": truncateStr(req.Command, 120),
				})
				writeJSON(w, 200, map[string]any{"id": id, "status": memStatus, "by_memory": true})
				return
			}
		}
	}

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
	// ★ 活动意图时间窗维护(报告证据溯源): runner 的 worker started/finished
	// 系统 step 是意图执行边界的权威信号。据此把后续 traffic 归属到意图。
	if req.Kind == "system" && req.IntentID != "" && req.TaskID != "" {
		var p struct {
			Msg string `json:"msg"`
		}
		_ = json.Unmarshal(payload, &p)
		s.mu.Lock()
		switch p.Msg {
		case "worker started":
			if s.activeIntents[req.TaskID] == nil {
				s.activeIntents[req.TaskID] = map[string]time.Time{}
			}
			s.activeIntents[req.TaskID][req.IntentID] = time.Now()
		case "worker finished":
			if m := s.activeIntents[req.TaskID]; m != nil {
				delete(m, req.IntentID)
				if len(m) == 0 {
					delete(s.activeIntents, req.TaskID)
				}
			}
		}
		s.mu.Unlock()
	}
	s.sseHub.publish(req.TaskID)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// intentForTraffic: 无显式归属时的降级路径。
// 单活动意图(常态)精确归属; 并行多意图无法区分 → 返回 ''(诚实留空,
// 报告回退任务级端点匹配)。此前取"最近开始者"的启发式在双 worker 并行时
// 把全部流量记给一个意图(实测 ea01534a: seq2 意图 0 流量), 覆盖矩阵失真。
// 显式归属(egress 代理身份携带 intent)才是并行场景的正解。
func (s *Server) intentForTraffic(taskID string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.activeIntents[taskID]
	if len(m) != 1 {
		return ""
	}
	for id := range m {
		return id
	}
	return ""
}

// ---------- 写回(资产/漏洞) ----------

func (s *Server) internalWriteback(w http.ResponseWriter, r *http.Request) {
	req, err := decode[struct {
		TaskID   string    `json:"task_id"`
		IntentID string    `json:"intent_id"`
		Assets   []wbAsset `json:"assets"`
		Findings []struct {
			Title    string `json:"title"`
			Severity string `json:"severity"`
			Detail   string `json:"detail"`
			Evidence string `json:"evidence"`
			Verified bool   `json:"verified"` // ★ runner 证据自检结果(ADR-008)
			// ★ 专业化报告(2026-12-25): worker 可选提供 CWE/CVSS/修复建议。
			// LLM 输出在入口即做格式/值域清洗(垃圾值归零值), 消费侧再兜底推导。
			CWE         string  `json:"cwe"`
			CVSS        float64 `json:"cvss"`
			Remediation string  `json:"remediation"`
		} `json:"findings"`
		// ★ 事实驱动攻击链(P0): worker 写回结构化事实, 解锁依赖它的后续意图。
		Facts []wbFact `json:"facts"`
		// ★ not-applicable(P0): 凭真实流量证据声明某面在目标上不存在。
		Dispositions []struct {
			Dimension string `json:"dimension"`
			Reason    string `json:"reason"`
			TrafficID int64  `json:"traffic_id"`
			Method    string `json:"method"` // 引证真实请求(沙箱看不到 traffic 主键)
			URL       string `json:"url"`
		} `json:"dispositions"`
	}](r)
	if err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	ctx := r.Context()
	addedAssets, addedFindings, dedupFindings := 0, 0, 0
	addedFacts, rejectedFacts, addedDisp, rejectedDisp := 0, 0, 0, 0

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
		// 同极性语义去重; 无路径时保留标题中的模块/对象语义。
		// 冲突时整套采用最新 observation, 不混搭旧证据或 OR verified。
		key := findingDedupKey(f.Title, f.Detail, f.Evidence)
		// 入口清洗: 非法 CWE/越界 CVSS 归零值(消费侧回退平台推导), 不盲信 LLM。
		cwe := validWorkerCWE(f.CWE)
		cvss := validWorkerCVSS(f.CVSS)
		tag, err := s.pool.Exec(ctx, findingWritebackSQL,
			req.TaskID, req.IntentID, f.Title, sev, f.Detail, f.Evidence, key, f.Verified,
			cwe, cvss, truncateStr(f.Remediation, 4000))
		if err != nil {
			// 唯一索引可能因并发/旧数据冲突, 记录但不中断
			dedupFindings++
			continue
		}
		if tag.RowsAffected() > 0 {
			addedFindings++
			// ★ P2-7: 新发现推送(去重命中的不重复推)。通知失败不影响写回。
			s.emitNotify(ctx, req.TaskID, "finding", sev, f.Title, truncateStr(f.Detail, 800),
				map[string]any{"intent_id": req.IntentID, "verified": f.Verified})
		} else {
			dedupFindings++
		}
	}
	// ★ 事实写回(P0): 无证据一律拒绝 —— 事实是派单依据, 空口白话不能解锁攻击链。
	// invalidate=true 表示推翻既有事实(如会话失效), 同样要证据; 推翻后依赖它的
	// 挂起意图重新变为未就绪(fail-closed), 不会带着失效凭据继续跑。
	for _, f := range req.Facts {
		key, verr := validateFact(f)
		if verr != nil {
			rejectedFacts++
			s.logActivity(ctx, req.TaskID, req.IntentID, "system", map[string]any{
				"msg": "fact rejected: " + verr.Error(), "key": truncateStr(f.Key, 80),
			})
			continue
		}
		status := "established"
		if f.Invalidate {
			status = "invalidated"
		}
		tag, err := s.pool.Exec(ctx, `
			INSERT INTO facts(task_id, intent_id, key, value, evidence, status)
			VALUES($1,$2,$3,$4,$5,$6)
			ON CONFLICT(task_id, key) DO UPDATE
			SET value=EXCLUDED.value, evidence=EXCLUDED.evidence, status=EXCLUDED.status,
			    intent_id=EXCLUDED.intent_id, updated_at=now()`,
			req.TaskID, req.IntentID, key, f.Value, f.Evidence, status)
		if err != nil {
			rejectedFacts++
			continue
		}
		addedFacts++
		_ = tag
		s.logActivity(ctx, req.TaskID, req.IntentID, "system", map[string]any{
			"msg": "fact " + status, "key": key, "value": truncateStr(f.Value, 200),
		})
	}
	// ★ not-applicable 写回(P0): 维度形态校验 + 证据必须是本任务真实 egress 流量。
	// 声明即刻对照全量流量自检矛盾(刚打的 2xx 就在库里的话, 声明当场作废) ——
	// 避免"先声明不适用再打成功"的窗口。矛盾即重开, 不是覆盖闸门的永久后门。
	knownDims := knownDispositionDims()
	for _, d := range req.Dispositions {
		// 形态归一: worker 常把描述写进 dimension("surface:/x full SQL dump"),
		// 路径合法时确定性剥离尾巴救回声明; 救不回的仍按原样校验拒绝。
		dim := normalizeDispositionDimension(d.Dimension)
		reason := strings.TrimSpace(d.Reason)
		tid := s.resolveDispositionEvidence(ctx, req.TaskID, d.TrafficID, d.Method, d.URL)
		if !validDispositionDimension(dim, knownDims) || reason == "" || tid == 0 {
			rejectedDisp++
			s.logActivity(ctx, req.TaskID, req.IntentID, "system", map[string]any{
				"msg":       "not-applicable rejected (bad dimension / no reason / no real traffic evidence)",
				"dimension": truncateStr(dim, 120), "traffic_id": d.TrafficID,
			})
			continue
		}
		if _, err := s.pool.Exec(ctx, `
			INSERT INTO surface_dispositions(task_id, intent_id, dimension, reason, traffic_id)
			VALUES($1,$2,$3,$4,$5)
			ON CONFLICT(task_id, dimension) DO UPDATE
			SET reason=EXCLUDED.reason, traffic_id=EXCLUDED.traffic_id,
			    intent_id=EXCLUDED.intent_id, status='not_applicable', updated_at=now()`,
			req.TaskID, req.IntentID, dim, truncateStr(reason, 1000), tid); err != nil {
			rejectedDisp++
			continue
		}
		addedDisp++
	}
	if addedDisp > 0 {
		// 立即自检: 与既有真实流量矛盾的声明当场重开(activeDispositions 幂等)。
		s.activeDispositions(ctx, req.TaskID)
	}
	// ★ ADR-016: 建模 worker 的 model-* 资产确定性聚合进应用模型。
	s.mergeModelAssets(ctx, req.TaskID, req.Assets)
	// ★ 跨任务知识复利(P1): 客观可复用资产晋升 tenant 级真值库(按 scope 主机键控)。
	// 只收白名单类别; note/state 等任务内过程观察不跨任务。失败不阻塞写回。
	s.promoteGlobalAssets(ctx, req.TaskID, s.taskScopeEntries(ctx, req.TaskID), req.Assets)
	s.logActivity(ctx, req.TaskID, req.IntentID, "writeback", map[string]any{
		"assets": addedAssets, "findings": addedFindings, "findings_deduped": dedupFindings,
		"facts": addedFacts, "facts_rejected": rejectedFacts,
		"dispositions": addedDisp, "dispositions_rejected": rejectedDisp,
	})
	writeJSON(w, 200, map[string]any{
		"ok": true, "assets": addedAssets, "findings": addedFindings, "findings_deduped": dedupFindings,
		"facts": addedFacts, "facts_rejected": rejectedFacts,
		"dispositions": addedDisp, "dispositions_rejected": rejectedDisp,
	})
}

// finding_sev_rank: SQL 辅助函数在 schema 中定义(severity 排序用于去重时取高)。
// 去重键的生成见 finding_dedup.go 的 findingFingerprint。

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
		TaskID      string `json:"task_id"`
		Host        string `json:"host"`
		Method      string `json:"method"`
		URL         string `json:"url"`
		StatusCode  int    `json:"status_code"`
		Denied      bool   `json:"denied"`
		DenyReason  string `json:"deny_reason"`
		ReqBody     string `json:"req_body"`
		RespBody    string `json:"resp_body"`
		DurationMs  int64  `json:"duration_ms"`
		AuthContext string `json:"auth_context"`
		IntentID    string `json:"intent_id"`
		// ThrottleWaitMs: egress Noise Governor 排队等待(平台约束诚实标注)。
		// 负数按 0 处理; 不影响 denied 语义(排队后真实转发 ≠ 拦截)。
		ThrottleWaitMs int64 `json:"throttle_wait_ms"`
	}](r)
	if err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	ctx := r.Context()
	// Task identity comes from egress proxy authentication. Unattributed
	// traffic stays unattributed instead of borrowing the latest running task.
	taskID := req.TaskID
	// ★ 意图归属(报告证据溯源): 显式归属优先 —— egress 从已认证代理身份
	// (taskID.intentID:token)解析 intent 并上报。只接受属于该任务的真实
	// 意图 ID(伪造/跨任务 ID 拒绝归属, 流量仍入库)。无显式归属时降级:
	// 单活动意图精确归属; 多活动意图诚实留空 —— 时间窗猜"最近开始者"在
	// 双 worker 并行时把全部流量记给一个意图(实测 seq2 全 0), 覆盖判定失真。
	intentID := ""
	if req.IntentID != "" && taskID != "" {
		var ok bool
		if err := s.pool.QueryRow(ctx,
			`SELECT EXISTS(SELECT 1 FROM intents WHERE id=$1 AND task_id=$2)`,
			req.IntentID, taskID).Scan(&ok); err == nil && ok {
			intentID = req.IntentID
		}
	}
	if intentID == "" {
		intentID = s.intentForTraffic(taskID)
	}
	if req.ThrottleWaitMs < 0 {
		req.ThrottleWaitMs = 0
	}
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO traffic(task_id, host, method, url, status_code, denied, deny_reason, req_body, resp_body, duration_ms, intent_id, source, auth_context, throttle_wait_ms)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'egress',$12,$13)`,
		taskID, req.Host, req.Method, req.URL, req.StatusCode, req.Denied, req.DenyReason,
		truncBody(req.ReqBody), truncRespBody(req.URL, req.RespBody), req.DurationMs, intentID, normalizeTrafficAuthContext(req.AuthContext), req.ThrottleWaitMs); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if taskID != "" {
		// ★ 通用侦察信号提取(ADR-013): 门槛/参数变体/隐藏入口, 零靶机特化。
		s.recordReconSignals(ctx, taskID, req.Method, req.URL, req.StatusCode, req.ReqBody, req.RespBody)
		// ★ ADR-016 Phase C 增量重规划: 新业务面回写应用模型(确定性, 幂等)。
		s.harvestModelFromTraffic(ctx, taskID, req.Method, req.URL, req.StatusCode, req.RespBody)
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

// truncRespBody: 前端资源(JS/HTML/根页面)留痕放宽到 512KB —— 业务参数开关
// 常位于 bundle 后半段, 通用 16KB 截断会让 ADR-013 侦察信号提取失明。
// 与 egress respBodyLimit 同规则; 其余响应维持通用上限。
func truncRespBody(rawURL, body string) string {
	const max = 512 << 10
	if u, err := url.Parse(rawURL); err == nil {
		lower := strings.ToLower(u.Path)
		if strings.HasSuffix(lower, ".js") || strings.HasSuffix(lower, ".mjs") ||
			strings.HasSuffix(lower, ".html") || lower == "/" || lower == "/index.html" {
			if len(body) > max {
				return body[:max] + "\n…[truncated]"
			}
			return body
		}
	}
	return truncBody(body)
}

// ---------- LLM 代理(保护密钥: runner 不持有 key) ----------

// llmProvider 返回带熔断状态的多模型池(P2-6)。
// 未配置任何 profile 时回落既有 llm.* 单 provider 设置, 老部署零改动可用。
func (s *Server) llmProvider(ctx context.Context) (*llm.Pool, error) {
	return s.llmPool(ctx)
}

func (s *Server) internalLLM(w http.ResponseWriter, r *http.Request) {
	req, err := decode[struct {
		TaskID    string        `json:"task_id"`
		Role      string        `json:"role"`
		System    string        `json:"system"`
		Messages  []llm.Message `json:"messages"`
		MaxTokens int           `json:"max_tokens"`
	}](r)
	if err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	ctx := r.Context()
	// ★ #194 token 硬顶: 任务累计用量达界 → 429 拒绝新调用。
	// runner 收到 llm error 后走既有 salvage 降级, 不伪造发现。
	if err := s.checkTokenBudget(ctx, req.TaskID); err != nil {
		writeErr(w, 429, err.Error())
		return
	}
	prov, err := s.llmProvider(ctx)
	if err != nil {
		writeErr(w, 503, err.Error())
		return
	}
	if req.MaxTokens == 0 {
		// 4000: 与 runner.llm 同口径 —— 长思考模型 reasoning 占输出额度,
		// 1200 会把 content 吃空(2026-11-30 v4-pro 实测)。老 runner 显式传
		// 1200 的兼容问题由 profile 级 reasoning_effort=low 缓解。
		req.MaxTokens = 4000
	}
	resp, err := prov.Complete(ctx, req.System, req.Messages, req.MaxTokens)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	// ★ 计量按**实际服务的模型**记: failover 后若仍按主模型记账, 成本归因全错。
	s.recordLLMUsage(ctx, req.TaskID, req.Role, resp.Model, resp.Usage)
	// ★ LLM Recording: 全对话留痕(截断+脱敏), 失败不阻塞主链路。
	s.recordLLMCall(ctx, req.TaskID, req.Role, resp.Model, req.System, req.Messages, resp.Text, resp.Usage)
	writeJSON(w, 200, map[string]any{"text": resp.Text, "model": resp.Model, "profile_id": resp.ProfileID})
}
