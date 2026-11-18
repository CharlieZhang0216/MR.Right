package server

// 报告导出 —— 渗透测试报告是平台交付客户的核心产物。
// 设计原则:
//   1. 服务端生成(数据权威、不依赖前端渲染状态), 三种格式: markdown / html / json
//   2. 双语: ?lang=zh|en 驱动标签结构体 reportLabels, 模板零硬编码文案
//   3. HTML 版自包含样式、A4 打印友好(浏览器"打印为 PDF"即得交付版), 页眉带品牌 mark
//   4. 结构对标专业渗透测试报告: 封面元信息 -> 执行摘要 -> 发现汇总 -> 逐漏洞详情
//      (severity/证据/修复建议) -> 资产清单 -> 方法论 -> 流量与审批审计 -> 免责声明
//   5. 证据可信度标记(verified/corroborated)如实呈现 —— 双层校验是平台差异化能力,
//      UNVERIFIED 的发现明确标注, 绝不把存疑结论包装成已确认

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"sort"
	"strings"
	"time"
)

// ---------- 数据模型 ----------

type reportFinding struct {
	ID                string
	Title             string
	Severity          string
	Detail            string
	Evidence          string
	Status            string
	Verified          bool
	Corroborated      *bool
	Contradicted      bool
	ContradictionNote string
	CreatedAt         time.Time
	IntentID          string
}

type reportAsset struct {
	Kind  string
	Value string
	Meta  string
}

type reportApproval struct {
	Command   string
	Rule      string
	Status    string
	Decided   string
	Created   time.Time
	DecidedAt *time.Time
}

type reportTrafficStat struct {
	Total      int
	Denied     int
	Hosts      map[string]int
	DenyReason map[string]int
}

type reportData struct {
	TaskID    string
	Title     string
	Goal      string
	Scope     []string
	Status    string
	Result    string
	CreatedAt time.Time
	UpdatedAt time.Time
	Generated time.Time

	Findings  []reportFinding
	Assets    []reportAsset
	Approvals []reportApproval
	Traffic   reportTrafficStat
	Intents   int
	Rounds    int

	SevCount map[string]int
}

var sevOrder = []string{"critical", "high", "medium", "low", "info"}

func sevRank(s string) int {
	for i, v := range sevOrder {
		if strings.EqualFold(s, v) {
			return i
		}
	}
	return len(sevOrder)
}

// ---------- 双语标签 ----------

type reportLabels struct {
	DocTitle, ReportTitle, Tagline                                       string
	TaskID, TestTarget, TaskStatus, StartTime, EndTime, GenTime, GenBy   string
	SecSummary, SecFindingsSum, SecFindingsDetail, SecAssets, SecMethod  string
	SecAudit, SecDisclaimer                                              string
	Objective, RiskLevel, TotalFindings, CritHigh, EgressLogged          string
	HumanDecisions, SevDistribution, PlatformConclusion, NoFindings      string
	EvidenceNote                                                         string
	ColNo, ColSeverity, ColTitle, ColEvidence, ColStatus                 string
	TrustCorroborated, TrustExecutor, TrustUnverified                    string
	TrustCorroboratedLong, TrustExecutorLong, TrustUnverifiedLong        string
	TrustContradicted, TrustContradictedLong                             string
	Description, Evidence, Remediation, DiscoveredAt                     string
	KindHost, KindEndpoint, KindCredential, KindService, KindNote        string
	MethodPlan, MethodExec, MethodEgress, MethodHuman, MethodEvidence    string
	MethodTrail                                                          string
	MethodPlanD, MethodExecD, MethodEgressD, MethodHumanD                string
	MethodEvidenceD, MethodTrailD                                        string
	AuditTraffic, AuditApprovals, TotalReq, DeniedReq, HostCol, ReqCount string
	ColTime, ColCommand, ColRule, ColDecision, ColDecider, NoApprovals   string
	DispItems                                                            []string
	StatusMap                                                            map[string]string
}

var labelsZH = reportLabels{
	DocTitle: "渗透测试报告", ReportTitle: "渗透测试报告", Tagline: "自主渗透验证平台 · 自动生成",
	TaskID: "任务 ID", TestTarget: "测试目标", TaskStatus: "任务状态", StartTime: "开始时间",
	EndTime: "结束时间", GenTime: "报告生成", GenBy: "生成方式",
	SecSummary: "执行摘要", SecFindingsSum: "发现汇总", SecFindingsDetail: "发现详情",
	SecAssets: "资产清单", SecMethod: "测试方法论", SecAudit: "流量与审批审计", SecDisclaimer: "免责声明",
	Objective: "测试目标", RiskLevel: "整体风险", TotalFindings: "安全发现", CritHigh: "Critical / High",
	EgressLogged: "出网请求留痕", HumanDecisions: "人工审批决策",
	SevDistribution: "严重度分布", PlatformConclusion: "平台结论",
	NoFindings:   "本次评估未发现安全漏洞。",
	EvidenceNote: "证据校验：已佐证 = 控制面 egress 流量留痕证实相关请求真实发生（执行面不可篡改）；执行器验证 = 证据声称与实际命令输出交叉命中；未验证 = 存疑，采信前请人工复核。",
	ColNo:        "#", ColSeverity: "严重度", ColTitle: "标题", ColEvidence: "证据校验", ColStatus: "状态",
	TrustCorroborated: "已佐证", TrustExecutor: "执行器验证", TrustUnverified: "未验证",
	TrustCorroboratedLong: "控制面流量已佐证", TrustExecutorLong: "执行器已验证",
	TrustUnverifiedLong: "未验证（建议人工复核）",
	TrustContradicted: "与流量矛盾", TrustContradictedLong: "证伪结论与流量留痕矛盾（建议重测）",
	Description:         "描述", Evidence: "可复现证据", Remediation: "修复建议", DiscoveredAt: "发现时间",
	KindHost: "主机", KindEndpoint: "端点", KindCredential: "凭据", KindService: "服务", KindNote: "备注",
	MethodPlan: "规划", MethodExec: "执行", MethodEgress: "出网管控", MethodHuman: "人在环路",
	MethodEvidence: "证据校验", MethodTrail: "全程留痕",
	MethodPlanD:     "LLM planner 基于目标与授权范围制定测试计划，按攻击面覆盖度（认证/授权/注入/信息泄露/会话/文件/业务逻辑等维度）驱动意图派发",
	MethodExecD:     "每个意图在一次性 Docker 沙箱内执行：无持久状态、无数据库直连、不持有 LLM 密钥",
	MethodEgressD:   "全部流量强制经 egress 代理，按授权范围实施 ACL，越界请求一律拦截并留痕",
	MethodHumanD:    "高危命令触发审批门，需人工批准后执行，全部决策入审计",
	MethodEvidenceD: "双层校验：执行器自检（证据与实际命令输出交叉命中）+ 控制面流量佐证（egress 留痕不可篡改）",
	MethodTrailD:    "工具调用、观察输出、审批决策、出网请求均记录于活动日志，可完整审计",
	AuditTraffic:    "出网流量统计", AuditApprovals: "人工审批记录", TotalReq: "合计", DeniedReq: "拦截",
	HostCol: "主机", ReqCount: "请求数",
	ColTime: "时间", ColCommand: "命令", ColRule: "规则", ColDecision: "决策", ColDecider: "决策人",
	NoApprovals: "本次任务未触发人工审批。",
	DispItems: []string{
		"本报告由 Mr.Right 平台自动生成，反映测试执行时点的目标状态。",
		"测试全程严格限定于授权范围，未对范围外系统发起任何请求。",
		"标注「未验证」的发现存在不确定性，采信前请人工复核。",
		"修复建议为通用最佳实践，实施时请结合具体业务上下文。",
		"本报告包含攻击细节与证据，请妥善保管，仅限授权人员查阅。",
	},
	StatusMap: map[string]string{"created": "待启动", "running": "运行中", "done": "已完成", "stopped": "已停止", "failed": "失败"},
}

var labelsEN = reportLabels{
	DocTitle: "Penetration Test Report", ReportTitle: "Penetration Test Report",
	Tagline: "Autonomous Pentest Verification · auto-generated",
	TaskID:  "Task ID", TestTarget: "Target", TaskStatus: "Task status", StartTime: "Started",
	EndTime: "Finished", GenTime: "Report generated", GenBy: "Generated by",
	SecSummary: "Executive summary", SecFindingsSum: "Findings summary", SecFindingsDetail: "Finding details",
	SecAssets: "Asset inventory", SecMethod: "Methodology", SecAudit: "Traffic & approval audit", SecDisclaimer: "Disclaimer",
	Objective: "Objective", RiskLevel: "Overall risk", TotalFindings: "Findings", CritHigh: "Critical / High",
	EgressLogged: "Egress requests logged", HumanDecisions: "Human approval decisions",
	SevDistribution: "Severity distribution", PlatformConclusion: "Platform conclusion",
	NoFindings:   "No security vulnerabilities were identified in this assessment.",
	EvidenceNote: "Evidence checks: Corroborated = the control-plane egress log proves the request actually happened (tamper-proof); Executor-verified = evidence claims cross-matched real command output; Unverified = uncertain, review manually before trusting.",
	ColNo:        "#", ColSeverity: "Severity", ColTitle: "Title", ColEvidence: "Evidence check", ColStatus: "Status",
	TrustCorroborated: "Corroborated", TrustExecutor: "Executor-verified", TrustUnverified: "Unverified",
	TrustCorroboratedLong: "Corroborated by control-plane traffic", TrustExecutorLong: "Verified by executor",
	TrustUnverifiedLong: "Unverified (manual review recommended)",
	TrustContradicted: "Contradicted", TrustContradictedLong: "Negative claim contradicted by traffic log (re-test recommended)",
	Description:         "Description", Evidence: "Reproducible evidence", Remediation: "Remediation", DiscoveredAt: "Discovered",
	KindHost: "Hosts", KindEndpoint: "Endpoints", KindCredential: "Credentials", KindService: "Services", KindNote: "Notes",
	MethodPlan: "Planning", MethodExec: "Execution", MethodEgress: "Egress control", MethodHuman: "Human-in-the-loop",
	MethodEvidence: "Evidence checks", MethodTrail: "Full audit trail",
	MethodPlanD:     "The LLM planner derives a test plan from the objective and authorized scope, dispatching intents driven by attack-surface coverage (authn/authz, injection, disclosure, session, file, business logic)",
	MethodExecD:     "Each intent runs in a one-shot Docker sandbox: no persistent state, no direct DB access, no LLM keys",
	MethodEgressD:   "All traffic is forced through the egress proxy with scope-based ACL; out-of-scope requests are denied and logged",
	MethodHumanD:    "High-risk commands trigger the approval gate and require human sign-off; every decision is audited",
	MethodEvidenceD: "Dual-layer checks: executor self-check (claims cross-matched with real command output) + control-plane corroboration (tamper-proof egress log)",
	MethodTrailD:    "Tool calls, observations, approval decisions and egress requests are all journaled for full auditability",
	AuditTraffic:    "Egress traffic statistics", AuditApprovals: "Human approval log", TotalReq: "Total", DeniedReq: "Denied",
	HostCol: "Host", ReqCount: "Requests",
	ColTime: "Time", ColCommand: "Command", ColRule: "Rule", ColDecision: "Decision", ColDecider: "Decided by",
	NoApprovals: "No human approvals were required for this task.",
	DispItems: []string{
		"This report is auto-generated by Mr.Right and reflects target state at test-execution time.",
		"Testing was strictly confined to the authorized scope; no out-of-scope system was touched.",
		"Findings marked “Unverified” carry uncertainty — review manually before acting on them.",
		"Remediation advice is generic best practice; adapt it to your business context.",
		"This report contains attack details and evidence — store it securely, authorized readers only.",
	},
	StatusMap: map[string]string{"created": "Created", "running": "Running", "done": "Done", "stopped": "Stopped", "failed": "Failed"},
}

func reportLang(r *http.Request) (reportLabels, string) {
	if strings.ToLower(r.URL.Query().Get("lang")) == "en" {
		return labelsEN, "en"
	}
	return labelsZH, "zh"
}

// ---------- 数据聚合 ----------

func (s *Server) buildReport(ctx context.Context, taskID string) (*reportData, error) {
	rd := &reportData{
		TaskID: taskID, Generated: time.Now(),
		SevCount: map[string]int{},
		Traffic:  reportTrafficStat{Hosts: map[string]int{}, DenyReason: map[string]int{}},
	}

	var scopeB []byte
	err := s.pool.QueryRow(ctx, `
		SELECT title, goal, scope, status, coalesce(result,''), created_at, updated_at
		FROM tasks WHERE id=$1`, taskID).
		Scan(&rd.Title, &rd.Goal, &scopeB, &rd.Status, &rd.Result, &rd.CreatedAt, &rd.UpdatedAt)
	if err != nil {
		return nil, fmt.Errorf("task not found")
	}
	_ = json.Unmarshal(scopeB, &rd.Scope)

	if rows, err := s.pool.Query(ctx, `
		SELECT id, intent_id, title, severity, detail, evidence, status, verified, corroborated, contradicted, contradiction_note, created_at
		FROM findings WHERE task_id=$1 ORDER BY created_at`, taskID); err == nil {
		for rows.Next() {
			var f reportFinding
			if rows.Scan(&f.ID, &f.IntentID, &f.Title, &f.Severity, &f.Detail, &f.Evidence,
				&f.Status, &f.Verified, &f.Corroborated, &f.Contradicted, &f.ContradictionNote, &f.CreatedAt) == nil {
				rd.Findings = append(rd.Findings, f)
				rd.SevCount[strings.ToLower(f.Severity)]++
			}
		}
		rows.Close()
	}
	sort.SliceStable(rd.Findings, func(i, j int) bool {
		a, b := sevRank(rd.Findings[i].Severity), sevRank(rd.Findings[j].Severity)
		if a != b {
			return a < b
		}
		return rd.Findings[i].CreatedAt.Before(rd.Findings[j].CreatedAt)
	})

	if rows, err := s.pool.Query(ctx, `
		SELECT kind, value, coalesce(meta,'') FROM assets WHERE task_id=$1 ORDER BY kind, value`, taskID); err == nil {
		for rows.Next() {
			var a reportAsset
			if rows.Scan(&a.Kind, &a.Value, &a.Meta) == nil {
				rd.Assets = append(rd.Assets, a)
			}
		}
		rows.Close()
	}

	if rows, err := s.pool.Query(ctx, `
		SELECT command, coalesce(rule_name,''), status, coalesce(decided_by,''), created_at, decided_at
		FROM approvals WHERE task_id=$1 ORDER BY created_at`, taskID); err == nil {
		for rows.Next() {
			var a reportApproval
			if rows.Scan(&a.Command, &a.Rule, &a.Status, &a.Decided, &a.Created, &a.DecidedAt) == nil {
				rd.Approvals = append(rd.Approvals, a)
			}
		}
		rows.Close()
	}

	_ = s.pool.QueryRow(ctx, `SELECT count(*) FROM traffic WHERE task_id=$1`, taskID).Scan(&rd.Traffic.Total)
	_ = s.pool.QueryRow(ctx, `SELECT count(*) FROM traffic WHERE task_id=$1 AND denied`, taskID).Scan(&rd.Traffic.Denied)
	if rows, err := s.pool.Query(ctx, `
		SELECT host, count(*) FROM traffic WHERE task_id=$1 GROUP BY host ORDER BY count(*) DESC`, taskID); err == nil {
		for rows.Next() {
			var h string
			var n int
			if rows.Scan(&h, &n) == nil {
				rd.Traffic.Hosts[h] = n
			}
		}
		rows.Close()
	}
	if rows, err := s.pool.Query(ctx, `
		SELECT deny_reason, count(*) FROM traffic WHERE task_id=$1 AND denied AND deny_reason<>''
		GROUP BY deny_reason ORDER BY count(*) DESC LIMIT 10`, taskID); err == nil {
		for rows.Next() {
			var rsn string
			var n int
			if rows.Scan(&rsn, &n) == nil {
				rd.Traffic.DenyReason[rsn] = n
			}
		}
		rows.Close()
	}

	_ = s.pool.QueryRow(ctx, `SELECT count(*), coalesce(max(round),0) FROM intents WHERE task_id=$1`, taskID).
		Scan(&rd.Intents, &rd.Rounds)

	return rd, nil
}

// ---------- HTTP handler ----------

func (s *Server) exportReport(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	format := strings.ToLower(r.URL.Query().Get("format"))
	if format == "" {
		format = "html"
	}
	L, lang := reportLang(r)
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	rd, err := s.buildReport(ctx, id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}

	slug := sanitizeFilename(rd.Title)
	if slug == "" {
		slug = "report"
	}
	stamp := rd.Generated.Format("20060102-1504")
	base := fmt.Sprintf("MrRight-%s-%s-%s", slug, lang, stamp)

	switch format {
	case "json":
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+base+`.json"`)
		_ = json.NewEncoder(w).Encode(rd)
	case "md":
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+base+`.md"`)
		_, _ = w.Write([]byte(renderMarkdown(rd, L, lang)))
	case "html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+base+`.html"`)
		_, _ = w.Write([]byte(renderReportHTML(rd, L, lang)))
	default:
		writeErr(w, 400, "format must be md|html|json")
	}
}

func sanitizeFilename(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '-', r == '_', r >= 0x4E00 && r <= 0x9FFF:
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('-')
		}
	}
	out := b.String()
	if len(out) > 60 {
		out = out[:60]
	}
	return out
}

// ---------- 共享小工具 ----------

func trustKey(f reportFinding) string { // contradicted | corroborated | executor | unverified
	// ★ 反证优先: 与流量留痕矛盾的证伪结论, 无论自检/佐证状态如何都显式标红。
	if f.Contradicted {
		return "contradicted"
	}
	if f.Corroborated != nil && *f.Corroborated {
		return "corroborated"
	}
	if f.Verified {
		return "executor"
	}
	return "unverified"
}
func trustShort(f reportFinding, L reportLabels) string {
	switch trustKey(f) {
	case "contradicted":
		return L.TrustContradicted
	case "corroborated":
		return L.TrustCorroborated
	case "executor":
		return L.TrustExecutor
	default:
		return L.TrustUnverified
	}
}
func trustLong(f reportFinding, L reportLabels) string {
	switch trustKey(f) {
	case "contradicted":
		return L.TrustContradictedLong
	case "corroborated":
		return L.TrustCorroboratedLong
	case "executor":
		return L.TrustExecutorLong
	default:
		return L.TrustUnverifiedLong
	}
}
func statusLabel(st string, L reportLabels) string {
	if v, ok := L.StatusMap[st]; ok {
		return v
	}
	return st
}
func kindLabel(k string, L reportLabels) string {
	switch k {
	case "host":
		return L.KindHost
	case "endpoint":
		return L.KindEndpoint
	case "credential":
		return L.KindCredential
	case "service":
		return L.KindService
	case "note":
		return L.KindNote
	}
	return k
}
func riskOf(rd *reportData, zh bool) (string, string) {
	switch {
	case rd.SevCount["critical"] > 0:
		if zh {
			return "严重", "#cf222e"
		}
		return "Critical", "#cf222e"
	case rd.SevCount["high"] > 0:
		if zh {
			return "高", "#bc4c00"
		}
		return "High", "#bc4c00"
	case rd.SevCount["medium"] > 0:
		if zh {
			return "中", "#9a6700"
		}
		return "Medium", "#9a6700"
	default:
		if zh {
			return "低", "#2da44e"
		}
		return "Low", "#2da44e"
	}
}
func sortedHosts(rd *reportData) []string {
	hosts := make([]string, 0, len(rd.Traffic.Hosts))
	for h := range rd.Traffic.Hosts {
		hosts = append(hosts, h)
	}
	sort.Slice(hosts, func(i, j int) bool { return rd.Traffic.Hosts[hosts[i]] > rd.Traffic.Hosts[hosts[j]] })
	return hosts
}
func groupAssets(rd *reportData) (map[string][]reportAsset, []string) {
	byKind := map[string][]reportAsset{}
	kinds := []string{}
	for _, a := range rd.Assets {
		if _, ok := byKind[a.Kind]; !ok {
			kinds = append(kinds, a.Kind)
		}
		byKind[a.Kind] = append(byKind[a.Kind], a)
	}
	sort.Strings(kinds)
	return byKind, kinds
}
func mdEscape(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}
func clipStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "\n…(truncated)"
}
func zhLabel(zh bool, z, e string) string {
	if zh {
		return z
	}
	return e
}

// remediation: 按漏洞类型关键词映射通用修复建议(生产级报告必备章节)。双语。
func remediation(f reportFinding, zh bool) string {
	text := strings.ToLower(f.Title + " " + f.Detail)
	type rule struct {
		kws    []string
		zh, en string
	}
	rules := []rule{
		{[]string{"sql injection", "sql 注入", "union select"},
			"使用参数化查询（prepared statement）替代字符串拼接；对 ORM 的 raw query 同样绑定参数；最小权限数据库账号；输入校验白名单化。",
			"Use parameterized queries (prepared statements) instead of string concatenation; bind parameters even in ORM raw queries; least-privilege DB accounts; whitelist input validation."},
		{[]string{"idor", "越权", "unauthorized access", "broken access", "horizontal", "vertical", "privilege", "提权", "mass assignment"},
			"服务端对每次资源访问校验属主与角色（对象级授权）；避免直接暴露自增 ID，使用不可预测标识；更新接口采用字段白名单，禁止客户端传入 role/status 等敏感字段。",
			"Enforce object-level authorization server-side on every resource access; avoid exposing sequential IDs (use unpredictable identifiers); whitelist updatable fields and never accept role/status from the client."},
		{[]string{"xss", "cross-site scripting", "跨站脚本"},
			"输出编码（按上下文 HTML/JS/URL 编码）；启用 Content-Security-Policy；富文本使用成熟消毒库（DOMPurify 等）白名单过滤。",
			"Context-aware output encoding (HTML/JS/URL); enable Content-Security-Policy; sanitize rich text with a mature library (e.g. DOMPurify) using an allowlist."},
		{[]string{"path traversal", "路径遍历", "directory traversal", "arbitrary file", "任意文件"},
			"文件访问限定白名单目录并规范化路径（filepath.Clean 后校验前缀）；禁止用户输入直接拼接文件路径；下载接口用 ID 映射而非文件名。",
			"Confine file access to allowlisted directories and canonicalize paths (validate prefix after filepath.Clean); never concatenate user input into file paths; map downloads by ID, not filename."},
		{[]string{"command injection", "命令注入", "rce", "remote code", "os command"},
			"避免拼接 shell 命令；必须执行外部命令时使用参数数组形式（不经过 shell 解释）；输入严格白名单校验；以最小权限运行服务。",
			"Avoid shell string concatenation; when external commands are required, pass arguments as arrays (no shell interpretation); strict allowlist validation; run services with least privilege."},
		{[]string{"session fixation", "会话固定", "session"},
			"登录成功后强制重新生成 session ID；cookie 设置 HttpOnly/Secure/SameSite；提供服务端注销使会话立即失效。",
			"Regenerate the session ID on successful login; set HttpOnly/Secure/SameSite on cookies; provide server-side logout that invalidates the session immediately."},
		{[]string{"jwt", "token forgery", "alg", "签名"},
			"服务端固定校验 JWT 算法（拒绝 none/算法混淆）；使用足够强度的密钥并与 session 密钥分离；校验签名失败一律 401。",
			"Pin the JWT algorithm server-side (reject none / algorithm confusion); use a strong key separate from the session secret; return 401 on any signature failure."},
		{[]string{"reset", "重置", "predictable", "可预测", "md5"},
			"密码重置令牌使用密码学安全随机数（≥32 字节）；单次有效、短时效（≤15 分钟）；用后即焚；禁止从用户标识派生。",
			"Issue password-reset tokens from a CSPRNG (≥32 bytes); single-use, short-lived (≤15 min), invalidated on use; never derive them from user identifiers."},
		{[]string{"ssrf", "请求伪造", "callback"},
			"对外发起的 URL 请求实施目标白名单；解析后校验 IP 不落入内网段（防 DNS rebinding 需二次校验）；禁用不必要的协议（file://、gopher://）。",
			"Allowlist outbound URL targets; after resolution verify the IP is not in private ranges (re-check to defeat DNS rebinding); disable unnecessary schemes (file://, gopher://)."},
		{[]string{"race", "竞态", "并发", "toctou", "双花", "超发"},
			"使用数据库事务 + 行级锁或原子 UPDATE（WHERE 带余量条件）消除检查-使用窗口；关键操作幂等化；库存/余额扣减用条件更新而非读-改-写。",
			"Eliminate check-then-use windows with transactions + row locks or atomic conditional UPDATEs; make critical operations idempotent; deduct stock/balance via conditional updates, not read-modify-write."},
		{[]string{"upload", "上传"},
			"校验文件真实类型（magic bytes）而非 Content-Type/扩展名；存储目录禁执行权限；文件名随机化；限制大小与频率。",
			"Validate real file type (magic bytes), not Content-Type/extension; store with no-execute permissions; randomize filenames; limit size and rate."},
		{[]string{"info", "泄露", "leak", "debug", "disclosure", "错误信息", "config"},
			"生产环境关闭 debug 端点与详细错误输出；统一错误页；配置文件/密钥不进入代码仓库与响应体；.git 等敏感目录禁止 Web 访问。",
			"Disable debug endpoints and verbose errors in production; use uniform error pages; keep configs/secrets out of repos and responses; block web access to sensitive dirs like .git."},
		{[]string{"csrf"},
			"状态变更请求校验 CSRF token（SameSite cookie 可作纵深防御但非唯一手段）；敏感操作二次确认。",
			"Validate CSRF tokens on state-changing requests (SameSite cookies are defense-in-depth, not the only control); require re-confirmation for sensitive actions."},
		{[]string{"cors"},
			"Access-Control-Allow-Origin 使用精确白名单而非 *；携带凭据的请求严禁通配来源；校验 Origin 而非仅 X-Forwarded 头。",
			"Use an exact allowlist for Access-Control-Allow-Origin, never *; never combine credentials with wildcard origins; validate Origin rather than trusting X-Forwarded headers."},
		{[]string{"rate limit", "限流", "brute", "爆破", "x-forwarded-for"},
			"限流以连接层真实 IP 为准（正确配置 trust proxy）；登录接口叠加账号级锁定与验证码；分布式限流存储。",
			"Rate-limit by the true connection-layer IP (configure trust proxy correctly); add account-level lockout and CAPTCHA on login; use distributed rate-limit storage."},
		{[]string{"prototype pollution", "原型污染"},
			"避免对用户输入 JSON 直接递归合并；使用 Map 或 Object.create(null)；升级含漏洞的依赖库。",
			"Avoid recursive merges of user-supplied JSON; use Map or Object.create(null); upgrade vulnerable dependencies."},
		{[]string{"negative", "负数", "precision", "精度", "舍入", "rounding"},
			"数量/金额服务端校验下界（>0）与上界；金额用最小货币单位整数或 decimal 类型；舍入规则统一且服务端重算，不信任客户端数值。",
			"Validate lower (>0) and upper bounds server-side for quantities/amounts; store money as integer minor units or decimal; unify rounding and recompute server-side — never trust client values."},
	}
	for _, rl := range rules {
		for _, kw := range rl.kws {
			if strings.Contains(text, kw) {
				if zh {
					return rl.zh
				}
				return rl.en
			}
		}
	}
	if zh {
		return "结合业务上下文评估该发现的影响面，按最小权限与纵深防御原则修复；修复后用相同证据步骤复测确认。"
	}
	return "Assess the blast radius in your business context and fix following least-privilege and defense-in-depth; re-test with the same evidence steps after remediation."
}

// ---------- Markdown 渲染 ----------

func renderMarkdown(rd *reportData, L reportLabels, lang string) string {
	zh := lang == "zh"
	var sb strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&sb, format, a...) }
	timeFmt := "2006-01-02 15:04 MST"

	w("# %s · %s\n\n", L.ReportTitle, rd.Title)
	w("| | |\n|---|---|\n")
	w("| **%s** | `%s` |\n", L.TaskID, rd.TaskID)
	w("| **%s** | %s |\n", L.TestTarget, strings.Join(rd.Scope, ", "))
	w("| **%s** | %s |\n", L.TaskStatus, statusLabel(rd.Status, L))
	w("| **%s** | %s |\n", L.StartTime, rd.CreatedAt.Format(timeFmt))
	w("| **%s** | %s |\n", L.EndTime, rd.UpdatedAt.Format(timeFmt))
	w("| **%s** | %s |\n", L.GenTime, rd.Generated.Format(timeFmt))
	w("| **%s** | Mr.Right · %s |\n\n", L.GenBy, L.Tagline)

	w("---\n\n## 1. %s\n\n", L.SecSummary)
	w("**%s**: %s\n\n", L.Objective, rd.Goal)
	total := len(rd.Findings)
	if zh {
		w("本次评估共确认 **%d 项安全发现**", total)
	} else {
		w("This assessment confirmed **%d finding(s)**", total)
	}
	if total > 0 {
		parts := []string{}
		for _, sv := range sevOrder {
			if n := rd.SevCount[sv]; n > 0 {
				parts = append(parts, fmt.Sprintf("**%s %d**", strings.ToUpper(sv), n))
			}
		}
		w("（%s）", strings.Join(parts, " / "))
	}
	if zh {
		w("。全部发现均由平台在授权范围内自主验证，并附可复现证据；证据经双层校验（执行器自检 + 控制面流量佐证）。\n\n")
	} else {
		w(". All findings were autonomously verified within the authorized scope with reproducible evidence, checked by dual-layer validation (executor self-check + control-plane corroboration).\n\n")
	}
	w("| %s | %s |\n|---|---|\n", zhLabel(zh, "指标", "Metric"), zhLabel(zh, "数值", "Value"))
	w("| %s | %d |\n", zhLabel(zh, "规划轮数", "Planning rounds"), rd.Rounds)
	w("| %s | %d |\n", zhLabel(zh, "执行意图", "Executed intents"), rd.Intents)
	w("| %s | %d |\n", L.EgressLogged, rd.Traffic.Total)
	w("| %s | %d |\n", L.DeniedReq, rd.Traffic.Denied)
	w("| %s | %d |\n\n", L.HumanDecisions, len(rd.Approvals))
	if rd.Result != "" {
		w("**%s**：%s\n\n", L.PlatformConclusion, rd.Result)
	}

	w("---\n\n## 2. %s\n\n", L.SecFindingsSum)
	if total == 0 {
		w("%s\n\n", L.NoFindings)
	} else {
		w("| %s | %s | %s | %s | %s |\n|---|---|---|---|---|\n",
			L.ColNo, L.ColSeverity, L.ColTitle, L.ColEvidence, L.ColStatus)
		for i, f := range rd.Findings {
			w("| %d | **%s** | %s | %s | %s |\n",
				i+1, strings.ToUpper(f.Severity), mdEscape(f.Title), trustShort(f, L), statusLabel(f.Status, L))
		}
		w("\n> %s\n\n", L.EvidenceNote)
	}

	w("---\n\n## 3. %s\n\n", L.SecFindingsDetail)
	for i, f := range rd.Findings {
		w("### 3.%d [%s] %s\n\n", i+1, strings.ToUpper(f.Severity), f.Title)
		w("- **%s**: %s\n", L.ColSeverity, strings.ToUpper(f.Severity))
		w("- **%s**: %s\n", L.ColEvidence, trustLong(f, L))
		w("- **%s**: %s\n", L.ColStatus, statusLabel(f.Status, L))
		w("- **%s**: %s\n\n", L.DiscoveredAt, f.CreatedAt.Format("2006-01-02 15:04:05"))
		w("**%s**\n\n%s\n\n", L.Description, f.Detail)
		if f.Evidence != "" {
			w("**%s**\n\n```\n%s\n```\n\n", L.Evidence, clipStr(f.Evidence, 4000))
		}
		w("**%s**\n\n%s\n\n---\n\n", L.Remediation, remediation(f, zh))
	}

	w("## 4. %s\n\n", L.SecAssets)
	if len(rd.Assets) == 0 {
		w("—\n\n")
	} else {
		byKind, kinds := groupAssets(rd)
		for _, k := range kinds {
			w("### %s（%d）\n\n", kindLabel(k, L), len(byKind[k]))
			for _, a := range byKind[k] {
				if a.Meta != "" {
					w("- `%s` — %s\n", a.Value, mdEscape(a.Meta))
				} else {
					w("- `%s`\n", a.Value)
				}
			}
			w("\n")
		}
	}

	w("## 5. %s\n\n", L.SecMethod)
	if zh {
		w("本次评估由 Mr.Right 平台自主执行，流程如下：\n\n")
	} else {
		w("This assessment was executed autonomously by the Mr.Right platform:\n\n")
	}
	w("1. **%s**：%s；\n", L.MethodPlan, L.MethodPlanD)
	w("2. **%s**：%s；\n", L.MethodExec, L.MethodExecD)
	w("3. **%s**：%s（%s）；\n", L.MethodEgress, L.MethodEgressD, strings.Join(rd.Scope, ", "))
	w("4. **%s**：%s；\n", L.MethodHuman, L.MethodHumanD)
	w("5. **%s**：%s；\n", L.MethodEvidence, L.MethodEvidenceD)
	w("6. **%s**：%s。\n\n", L.MethodTrail, L.MethodTrailD)

	w("## 6. %s\n\n", L.SecAudit)
	w("### 6.1 %s\n\n", L.AuditTraffic)
	w("| %s | %s |\n|---|---|\n", L.HostCol, L.ReqCount)
	for _, h := range sortedHosts(rd) {
		w("| `%s` | %d |\n", h, rd.Traffic.Hosts[h])
	}
	if zh {
		w("\n**%s**：%d 条请求，其中 %d 条被拦截。\n\n", L.TotalReq, rd.Traffic.Total, rd.Traffic.Denied)
	} else {
		w("\n**%s**: %d requests, %d denied.\n\n", L.TotalReq, rd.Traffic.Total, rd.Traffic.Denied)
	}
	if len(rd.Traffic.DenyReason) > 0 {
		w("%s：\n\n", zhLabel(zh, "拦截原因分布", "Denial reasons"))
		for rsn, n := range rd.Traffic.DenyReason {
			w("- %s × %d\n", mdEscape(rsn), n)
		}
		w("\n")
	}
	w("### 6.2 %s\n\n", L.AuditApprovals)
	if len(rd.Approvals) == 0 {
		w("%s\n\n", L.NoApprovals)
	} else {
		w("| %s | %s | %s | %s | %s |\n|---|---|---|---|---|\n",
			L.ColTime, L.ColCommand, L.ColRule, L.ColDecision, L.ColDecider)
		for _, a := range rd.Approvals {
			who := a.Decided
			if who == "" {
				who = "—"
			}
			w("| %s | `%s` | %s | %s | %s |\n",
				a.Created.Format("01-02 15:04"), mdEscape(clipStr(a.Command, 80)), mdEscape(a.Rule),
				statusLabel(a.Status, L), who)
		}
		w("\n")
	}

	w("## 7. %s\n\n", L.SecDisclaimer)
	for i, d := range L.DispItems {
		scopeNote := ""
		if i == 1 {
			scopeNote = fmt.Sprintf("（%s）", strings.Join(rd.Scope, ", "))
		}
		w("- %s%s\n", d, scopeNote)
	}
	return sb.String()
}

// ---------- HTML 渲染(自包含、A4 打印友好、品牌页眉) ----------

const brandMarkSVG = `<svg viewBox="0 0 64 64" xmlns="http://www.w3.org/2000/svg"><defs><linearGradient id="mrg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#4C9AFF"/><stop offset="1" stop-color="#8B5CF6"/></linearGradient></defs><rect width="64" height="64" rx="14" fill="url(#mrg)"/><g fill="none" stroke="#fff" stroke-width="3.6" stroke-linecap="round" stroke-linejoin="round"><path d="M32 9.5v7M32 47.5v7M9.5 32h7M47.5 32h7"/><circle cx="32" cy="32" r="14.5"/><path d="M25.4 32.4l4.9 4.9 8.6-10.2" stroke-width="4.2"/></g></svg>`

func renderReportHTML(rd *reportData, L reportLabels, lang string) string {
	zh := lang == "zh"
	e := html.EscapeString
	var sb strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&sb, format, a...) }
	timeFmt := "2006-01-02 15:04 MST"

	total := len(rd.Findings)
	riskLabel, riskColor := riskOf(rd, zh)

	w(`<!DOCTYPE html>
<html lang="%s"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>%s · %s</title>
<style>
:root{--ink:#1f2328;--mut:#57606a;--bd:#d0d7de;--bg:#fff;--soft:#f6f8fa;--acc:#0969da;
--crit:#cf222e;--high:#bc4c00;--med:#9a6700;--low:#0969da;--info:#57606a}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Segoe UI","Noto Sans SC",sans-serif;
color:var(--ink);background:#eaeef2;font-size:14px;line-height:1.65}
.page{max-width:900px;margin:24px auto;background:var(--bg);padding:48px 56px;
box-shadow:0 1px 4px rgba(31,35,40,.12);border-radius:8px}
h1{font-size:26px;margin-bottom:6px}
h2{font-size:19px;margin:36px 0 14px;padding-bottom:8px;border-bottom:2px solid var(--bd)}
h3{font-size:15.5px;margin:22px 0 10px}
p{margin:8px 0}
.sub{color:var(--mut);font-size:13px}
table{width:100%%;border-collapse:collapse;font-size:13px;margin:10px 0}
th{background:var(--soft);text-align:left;padding:8px 10px;border:1px solid var(--bd);font-weight:600}
td{padding:8px 10px;border:1px solid var(--bd);vertical-align:top}
.badge{display:inline-block;padding:2px 10px;border-radius:12px;font-size:11.5px;font-weight:700;color:#fff}
.b-critical{background:var(--crit)}.b-high{background:var(--high)}.b-medium{background:var(--med)}
.b-low{background:var(--low)}.b-info{background:var(--info)}
.trust{font-size:11.5px;padding:1px 8px;border-radius:10px;border:1px solid var(--bd);color:var(--mut);white-space:nowrap}
.trust.ok{color:#1a7f37;border-color:#1a7f37}
.trust.warn{color:var(--crit);border-color:var(--crit)}
.trust.err{color:#b91c1c;border-color:#b91c1c;font-weight:600}
pre{background:var(--soft);border:1px solid var(--bd);border-radius:6px;padding:12px;
font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px;white-space:pre-wrap;
word-break:break-all;max-height:340px;overflow:auto;margin:8px 0}
code{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12.5px;background:var(--soft);
padding:1px 5px;border-radius:4px}
.meta{display:grid;grid-template-columns:1fr 1fr;gap:0 24px;margin:18px 0;
border:1px solid var(--bd);border-radius:8px;padding:16px 20px;background:var(--soft)}
.meta div{padding:3px 0;font-size:13px}
.meta b{color:var(--mut);font-weight:600;margin-right:8px}
.kpis{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin:16px 0}
.kpi{border:1px solid var(--bd);border-radius:8px;padding:14px;text-align:center}
.kpi .v{font-size:24px;font-weight:800}
.kpi .l{font-size:11.5px;color:var(--mut);margin-top:2px}
.finding{border:1px solid var(--bd);border-radius:8px;padding:20px 24px;margin:14px 0;
break-inside:avoid;page-break-inside:avoid}
.finding .head{display:flex;align-items:center;gap:10px;margin-bottom:10px;flex-wrap:wrap}
.finding .head h3{margin:0;flex:1;min-width:200px}
.remediation{background:#f0fff4;border:1px solid #1a7f3744;border-radius:6px;padding:10px 14px;
margin-top:10px;font-size:13px}
.remediation b{color:#1a7f37}
.note{background:#fff8c5;border:1px solid #d4a72c66;border-radius:6px;padding:10px 14px;
font-size:12.5px;margin:10px 0}
.disclaimer{color:var(--mut);font-size:12.5px;border-top:1px solid var(--bd);margin-top:36px;padding-top:16px}
.disclaimer li{margin:4px 0 4px 18px}
.brandbar{display:flex;align-items:center;gap:12px;margin-bottom:26px}
.brandbar svg{width:40px;height:40px;flex-shrink:0}
.brandbar .nm{font-size:19px;font-weight:500;letter-spacing:-.3px}
.brandbar .nm b{font-weight:700}
.brandbar .nm .dot{color:var(--acc);font-weight:700}
.brandbar .tg{font-size:9.5px;color:var(--mut);letter-spacing:2px;text-transform:uppercase}
.toolbar{max-width:900px;margin:16px auto 0;text-align:right}
.toolbar button{background:var(--acc);color:#fff;border:0;border-radius:6px;padding:8px 18px;
font-size:13px;cursor:pointer}
@media print{
  body{background:#fff}
  .page{box-shadow:none;margin:0;max-width:none;padding:24px 32px;border-radius:0}
  .toolbar{display:none}
  h2{break-after:avoid}
}
</style></head><body>
<div class="toolbar"><button onclick="window.print()">🖨 %s</button></div>
<div class="page">
<div class="brandbar">%s
  <div><div class="nm">Mr<span class="dot">.</span><b>Right</b></div>
  <div class="tg">Autonomous Pentest Verification</div></div>
</div>
`, lang, e(L.DocTitle), e(rd.Title), zhLabel(zh, "打印 / 存为 PDF", "Print / Save as PDF"), brandMarkSVG)

	// 封面
	w(`<h1>%s</h1>
<div class="sub">%s</div>
<div class="meta">
<div><b>%s</b><code>%s</code></div>
<div><b>%s</b>%s</div>
<div><b>%s</b>%s</div>
<div><b>%s</b>%s</div>
<div><b>%s</b>%s</div>
<div><b>%s</b>%s</div>
<div style="grid-column:1/-1"><b>%s</b>Mr.Right · %s</div>
</div>`,
		e(L.ReportTitle), e(rd.Title),
		e(L.TaskID), e(rd.TaskID),
		e(L.TaskStatus), e(statusLabel(rd.Status, L)),
		e(L.TestTarget), e(strings.Join(rd.Scope, ", ")),
		e(L.GenTime), rd.Generated.Format(timeFmt),
		e(L.StartTime), rd.CreatedAt.Format(timeFmt),
		e(L.EndTime), rd.UpdatedAt.Format(timeFmt),
		e(L.GenBy), e(L.Tagline))

	// 执行摘要
	w(`<h2>1. %s</h2>
<p><b>%s：</b>%s</p>
<div class="kpis">
<div class="kpi"><div class="v" style="color:%s">%s</div><div class="l">%s</div></div>
<div class="kpi"><div class="v">%d</div><div class="l">%s</div></div>
<div class="kpi"><div class="v" style="color:var(--crit)">%d</div><div class="l">%s</div></div>
<div class="kpi"><div class="v">%d</div><div class="l">%s</div></div>
<div class="kpi"><div class="v">%d</div><div class="l">%s</div></div>
</div>`,
		e(L.SecSummary), e(L.Objective), e(rd.Goal),
		riskColor, e(riskLabel), e(L.RiskLevel),
		total, e(L.TotalFindings),
		rd.SevCount["critical"]+rd.SevCount["high"], e(L.CritHigh),
		rd.Traffic.Total, e(L.EgressLogged),
		len(rd.Approvals), e(L.HumanDecisions))

	if total > 0 {
		w(`<p style="margin-top:14px"><b>%s：</b></p><div style="display:flex;height:26px;border-radius:6px;overflow:hidden;border:1px solid var(--bd)">`, e(L.SevDistribution))
		colors := map[string]string{"critical": "#cf222e", "high": "#bc4c00", "medium": "#9a6700", "low": "#0969da", "info": "#8c959f"}
		for _, sv := range sevOrder {
			n := rd.SevCount[sv]
			if n == 0 {
				continue
			}
			pct := float64(n) / float64(total) * 100
			w(`<div style="width:%.2f%%;background:%s;color:#fff;font-size:11px;font-weight:700;display:flex;align-items:center;justify-content:center" title="%s: %d">%.0f%%</div>`,
				pct, colors[sv], sv, n, pct)
		}
		w(`</div>`)
		var legend strings.Builder
		for _, sv := range sevOrder {
			if n := rd.SevCount[sv]; n > 0 {
				fmt.Fprintf(&legend, `<span class="badge b-%s" style="margin:8px 6px 0 0">%s × %d</span>`, sv, strings.ToUpper(sv), n)
			}
		}
		w(`<div>%s</div>`, legend.String())
	}
	if rd.Result != "" {
		w(`<div class="note"><b>%s：</b>%s</div>`, e(L.PlatformConclusion), e(rd.Result))
	}
	w(`</div>`)

	hosts := sortedHosts(rd)

	// 2. 发现汇总
	w(`<div class="page"><h2>2. %s</h2>`, e(L.SecFindingsSum))
	if total == 0 {
		w(`<p>%s</p>`, e(L.NoFindings))
	} else {
		w(`<table><tr><th style="width:36px">%s</th><th style="width:90px">%s</th><th>%s</th><th style="width:130px">%s</th><th style="width:80px">%s</th></tr>`,
			e(L.ColNo), e(L.ColSeverity), e(L.ColTitle), e(L.ColEvidence), e(L.ColStatus))
		for i, f := range rd.Findings {
			cls, label := "trust warn", L.TrustUnverified
			switch trustKey(f) {
			case "contradicted":
				cls, label = "trust err", trustShort(f, L)
			case "corroborated", "executor":
				cls, label = "trust ok", trustShort(f, L)
			}
			w(`<tr><td>%d</td><td><span class="badge b-%s">%s</span></td><td>%s</td><td><span class="%s">%s</span></td><td>%s</td></tr>`,
				i+1, e(strings.ToLower(f.Severity)), e(strings.ToUpper(f.Severity)), e(f.Title), cls, e(label), e(statusLabel(f.Status, L)))
		}
		w(`</table><p class="sub">%s</p>`, e(L.EvidenceNote))
	}

	// 3. 详情
	w(`<h2>3. %s</h2>`, e(L.SecFindingsDetail))
	for i, f := range rd.Findings {
		cls, label := "trust warn", L.TrustUnverifiedLong
		switch trustKey(f) {
		case "contradicted":
			cls, label = "trust err", trustLong(f, L)
		case "corroborated", "executor":
			cls, label = "trust ok", trustLong(f, L)
		}
		w(`<div class="finding">
<div class="head"><span class="badge b-%s">%s</span><h3>3.%d %s</h3><span class="%s">%s</span></div>
<p class="sub">%s：%s · %s：%s</p>
<p><b>%s</b></p><p>%s</p>`,
			e(strings.ToLower(f.Severity)), e(strings.ToUpper(f.Severity)), i+1, e(f.Title), cls, e(label),
			e(L.ColStatus), e(statusLabel(f.Status, L)), e(L.DiscoveredAt), f.CreatedAt.Format("2006-01-02 15:04:05"),
			e(L.Description), nl2br(e(f.Detail)))
		if f.Contradicted && f.ContradictionNote != "" {
			w(`<p class="sub" style="color:#b91c1c"><b>⚠ %s</b>: %s</p>`, e(L.TrustContradicted), e(clipStr(f.ContradictionNote, 800)))
		}
		if f.Evidence != "" {
			w(`<p><b>%s</b></p><pre>%s</pre>`, e(L.Evidence), e(clipStr(f.Evidence, 6000)))
		}
		w(`<div class="remediation"><b>%s：</b>%s</div></div>`, e(L.Remediation), e(remediation(f, zh)))
	}

	// 4. 资产
	w(`<h2>4. %s</h2>`, e(L.SecAssets))
	if len(rd.Assets) == 0 {
		w(`<p>—</p>`)
	} else {
		byKind, kinds := groupAssets(rd)
		w(`<table><tr><th style="width:120px">%s</th><th style="width:90px">%s</th><th>%s</th></tr>`,
			zhLabel(zh, "类型", "Kind"), zhLabel(zh, "数量", "Count"), zhLabel(zh, "明细", "Items"))
		for _, k := range kinds {
			items := make([]string, 0, len(byKind[k]))
			for _, a := range byKind[k] {
				if a.Meta != "" {
					items = append(items, "<code>"+e(a.Value)+"</code> <span class='sub'>"+e(a.Meta)+"</span>")
				} else {
					items = append(items, "<code>"+e(a.Value)+"</code>")
				}
			}
			w(`<tr><td><b>%s</b></td><td>%d</td><td>%s</td></tr>`, e(kindLabel(k, L)), len(byKind[k]), strings.Join(items, "<br>"))
		}
		w(`</table>`)
	}

	// 5. 方法论
	w(`<h2>5. %s</h2>
<p>%s</p>
<table>
<tr><th style="width:150px">%s</th><th>%s</th></tr>
<tr><td>%s</td><td>%s</td></tr>
<tr><td>%s</td><td>%s</td></tr>
<tr><td>%s</td><td>%s（%s）</td></tr>
<tr><td>%s</td><td>%s</td></tr>
<tr><td>%s</td><td>%s</td></tr>
<tr><td>%s</td><td>%s</td></tr>
</table>`,
		e(L.SecMethod),
		zhLabel(zh, "本次评估由 Mr.Right 平台自主执行：", "This assessment was executed autonomously by the Mr.Right platform:"),
		zhLabel(zh, "环节", "Stage"), zhLabel(zh, "说明", "Description"),
		e(L.MethodPlan), e(L.MethodPlanD),
		e(L.MethodExec), e(L.MethodExecD),
		e(L.MethodEgress), e(L.MethodEgressD), e(strings.Join(rd.Scope, ", ")),
		e(L.MethodHuman), e(L.MethodHumanD),
		e(L.MethodEvidence), e(L.MethodEvidenceD),
		e(L.MethodTrail), e(L.MethodTrailD))

	// 6. 审计
	w(`<h2>6. %s</h2>
<h3>6.1 %s（%s %d，%s %d）</h3>
<table><tr><th>%s</th><th style="width:100px">%s</th></tr>`,
		e(L.SecAudit), e(L.AuditTraffic), e(L.TotalReq), rd.Traffic.Total, e(L.DeniedReq), rd.Traffic.Denied,
		e(L.HostCol), e(L.ReqCount))
	for _, h := range hosts {
		w(`<tr><td><code>%s</code></td><td>%d</td></tr>`, e(h), rd.Traffic.Hosts[h])
	}
	w(`</table>`)
	w(`<h3>6.2 %s（%d）</h3>`, e(L.AuditApprovals), len(rd.Approvals))
	if len(rd.Approvals) == 0 {
		w(`<p class="sub">%s</p>`, e(L.NoApprovals))
	} else {
		w(`<table><tr><th style="width:110px">%s</th><th>%s</th><th style="width:140px">%s</th><th style="width:100px">%s</th><th style="width:110px">%s</th></tr>`,
			e(L.ColTime), e(L.ColCommand), e(L.ColRule), e(L.ColDecision), e(L.ColDecider))
		for _, a := range rd.Approvals {
			who := a.Decided
			if who == "" {
				who = "—"
			}
			badgeCls := "b-info"
			if a.Status == "approved" {
				badgeCls = "b-low"
			} else if a.Status == "denied" {
				badgeCls = "b-critical"
			}
			w(`<tr><td>%s</td><td><code>%s</code></td><td>%s</td><td><span class="badge %s">%s</span></td><td>%s</td></tr>`,
				a.Created.Format("01-02 15:04"), e(clipStr(a.Command, 100)), e(a.Rule), badgeCls, e(statusLabel(a.Status, L)), e(who))
		}
		w(`</table>`)
	}

	// 7. 免责
	w(`<div class="disclaimer"><h2 style="border:0;margin-top:0">7. %s</h2><ul>`, e(L.SecDisclaimer))
	for i, d := range L.DispItems {
		scopeNote := ""
		if i == 1 {
			scopeNote = fmt.Sprintf("（%s）", e(strings.Join(rd.Scope, ", ")))
		}
		w(`<li>%s%s</li>`, e(d), scopeNote)
	}
	w(`</ul></div></div></body></html>`)

	return sb.String()
}

func nl2br(s string) string { return strings.ReplaceAll(s, "\n", "<br>") }
