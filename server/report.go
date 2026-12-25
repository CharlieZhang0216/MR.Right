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
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// ---------- 数据模型 ----------

type reportFinding struct {
	ID                string    `json:"id"`
	Title             string    `json:"title"`
	Severity          string    `json:"severity"`
	Detail            string    `json:"detail"`
	Evidence          string    `json:"evidence"`
	Status            string    `json:"status"`
	Verified          bool      `json:"verified"`
	Corroborated      *bool     `json:"corroborated"`
	Contradicted      bool      `json:"contradicted"`
	ContradictionNote string    `json:"contradiction_note"`
	CreatedAt         time.Time `json:"created_at"`
	IntentID          string    `json:"intent_id"`
	// ★ 专业化字段(2026-12-25): worker 可显式写回 CWE/CVSS/修复建议;
	// 均为 LLM 输出, 消费侧校验后采信, 缺失时平台按类别推导(见 report_pro.go)。
	CWE         string  `json:"cwe,omitempty"`
	CVSS        float64 `json:"cvss,omitempty"`
	Remediation string  `json:"remediation,omitempty"`
	// ★ 佐证请求留痕(2026-11-20): 从 egress traffic 按证据声称的端点回查
	// ≤5 条真实请求(method/path/status/时间), 让"已佐证"标签可落到具体留痕,
	// 客户复测时直接拿到最小请求集。优先 intent_id 精确归属(新留痕),
	// 旧数据回退任务级端点匹配; 再回退证据中的端点词干(如 send-code)。
	Provenance []reportProvReq `json:"provenance,omitempty"`
}

// reportProvReq: 一条佐证请求摘要(不含请求/响应体, 控制报告体积)。
type reportProvReq struct {
	Method string    `json:"method"`
	Path   string    `json:"path"`
	Status int       `json:"status"`
	At     time.Time `json:"at"`
}

type reportAsset struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
	Meta  string `json:"meta"`
}

type reportApproval struct {
	Command   string     `json:"command"`
	Rule      string     `json:"rule"`
	Status    string     `json:"status"`
	Decided   string     `json:"decided_by"`
	Created   time.Time  `json:"created_at"`
	DecidedAt *time.Time `json:"decided_at"`
}

type reportTrafficStat struct {
	Total      int            `json:"total"`
	Denied     int            `json:"denied"`
	Hosts      map[string]int `json:"hosts"`
	DenyReason map[string]int `json:"deny_reason"`
}

// reportUsage: LLM 成本归因(按角色), 数据源 llm_usage 留痕。
// Cached: 缓存命中输入 token(计费约常规 1/10), 单列让成本归因不失真。
type reportUsage struct {
	Role       string `json:"role"`
	Prompt     int64  `json:"prompt_tokens"`
	Completion int64  `json:"completion_tokens"`
	Cached     int64  `json:"cached_tokens"`
	Calls      int64  `json:"calls"`
}

// reportCoverage: 攻击面覆盖三态(复用 planner 的 coverageSplit 判定核心)。
// Covered=已触达且无阻塞门槛; Blocked=被前置门槛挡住(≠已验证安全);
// Unexplored=从未触达。ZeroTrafficSurfaces=前端引用但零流量的业务面(硬缺口)。
type reportCoverage struct {
	Covered             []string `json:"covered"`
	Blocked             []string `json:"blocked"`
	Unexplored          []string `json:"unexplored"`
	ZeroTrafficSurfaces []string `json:"zero_traffic_surfaces"`
	// ★ not-applicable(凭证据关闭, ≠安全): 原始声明与语义派生关闭。
	// 派生条目带 "derived from surface:/…" 溯源, 报告单列呈现不黑箱。
	NotApplicable []string `json:"not_applicable,omitempty"`
	// ★ ADR-016 模块口径(与维度口径并列): 对应用模型计算的真实触达。
	// 维度关键词全绿但整模块未触达时, 报告如实呈现模块缺口 —— 不再自欺。
	ModulesTouched   []string `json:"modules_touched,omitempty"`
	ModulesUntouched []string `json:"modules_untouched,omitempty"`
	ModulesGap       []string `json:"modules_gap,omitempty"`
	TestPlanCells    int      `json:"test_plan_cells,omitempty"`
	TestPlanTested   int      `json:"test_plan_tested,omitempty"`
}

// reportData: 报告聚合数据。JSON 输出为外部契约, tag 固定 snake_case。
type reportData struct {
	TaskID    string    `json:"task_id"`
	Title     string    `json:"title"`
	Goal      string    `json:"goal"`
	Scope     []string  `json:"scope"`
	Status    string    `json:"status"`
	Result    string    `json:"result"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	Generated time.Time `json:"generated_at"`

	// ★ 授权依据(2026-11-20): 建任务时采集的授权说明/工单号与确认时间,
	// 专业渗透报告封面必备 —— 此前 api.go 已采集但报告从未读取。
	AuthzNote      string     `json:"authz_note"`
	AcknowledgedAt *time.Time `json:"acknowledged_at"`

	Findings  []reportFinding   `json:"findings"`
	Assets    []reportAsset     `json:"assets"`
	Approvals []reportApproval  `json:"approvals"`
	Traffic   reportTrafficStat `json:"traffic"`
	Intents   int               `json:"intents"`
	Rounds    int               `json:"rounds"`

	// ★ 成本归因: planner/worker 各自与合计 token 消耗。
	Usage       []reportUsage `json:"usage"`
	TotalTokens int64         `json:"total_tokens"`

	// ★ 覆盖度: 与 planner 收敛判定同源, 报告如实呈现测了什么/没测什么。
	Coverage reportCoverage `json:"coverage"`

	SevCount map[string]int `json:"sev_count"`
	// ★ 三分区(2026-11-20): confirmed=确认漏洞(计入风险定级与 KPI),
	// negative=阴性结论(已测未破, 供覆盖佐证), review=待复核
	// (contradicted 证伪矛盾 + unverified 未验证)。此前 106 条发现里
	// 59 条阴性 info 与 6 条 critical 混排, 读者无法快速定位真漏洞。
	Confirmed []reportFinding `json:"confirmed"`
	Negative  []reportFinding `json:"negative"`
	Review    []reportFinding `json:"review"`
	// ★ #204 人工驳回区: false_positive 不进确认/待复核, 但保留在报告中
	// 可审计(驳回不是删除)。人工确认(confirmed)优先于机器验证信号。
	Dismissed []reportFinding `json:"dismissed,omitempty"`
	// NegativeCount/ReviewCount 供摘要 KPI; SevCount 仍为全量分布。
	ConfirmedSev map[string]int `json:"confirmed_sev_count"`
	Redacted     bool           `json:"redacted"`
	// ★ 数据层双语(2026-11-30): lang=en 时未译成功的字符串条数。
	// 0=全译或本就无中文; >0 时渲染层显式标注, 绝不静默混排。
	Untranslated int `json:"untranslated,omitempty"`

	// ★ 展示层派生字段(#199/#200/#202): 与 HTML/MD 同一口径, JSON 消费方
	// (客户系统/自动化)拿到的摘要叙事、终态结论与报告编号不再需要自行
	// 拼装。Result 原文保留(result_raw), result 字段为展示口径。
	SummaryNarrative string `json:"summary_narrative,omitempty"`
	ResultRaw        string `json:"result_raw,omitempty"`
	ReportNumber     string `json:"report_number,omitempty"`
}

// applyDisplayFields: 导出前统一计算展示层派生字段(三格式一致, #199)。
// 在数据层翻译之后调用 —— 叙事基于已翻译的 finding 标题, EN 报告零 CJK。
func applyDisplayFields(rd *reportData, lang string) {
	zh := lang != "en"
	rd.SummaryNarrative = summaryNarrative(rd, zh)
	rd.ReportNumber = reportNumber(rd)
	if rd.Result != "" {
		rd.ResultRaw = rd.Result
		rd.Result = localizeResult(rd.Result, zh)
	}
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
	DocTitle, ReportTitle, Tagline                                      string
	TaskID, TestTarget, TaskStatus, StartTime, EndTime, GenTime, GenBy  string
	SecSummary, SecFindingsSum, SecFindingsDetail, SecAssets, SecMethod string
	SecAudit, SecDisclaimer                                             string
	Objective, RiskLevel, TotalFindings, CritHigh, EgressLogged         string
	HumanDecisions, SevDistribution, PlatformConclusion, NoFindings     string
	EvidenceNote                                                        string
	ColNo, ColSeverity, ColTitle, ColEvidence, ColStatus                string
	TrustCorroborated, TrustExecutor, TrustUnverified                   string
	TrustCorroboratedLong, TrustExecutorLong, TrustUnverifiedLong       string
	TrustContradicted, TrustContradictedLong                            string
	Description, Evidence, Remediation, DiscoveredAt                    string
	// ★ 专业化报告(2026-12-25): CWE/CVSS 标注与执行摘要叙事标签
	CweL, CvssL, CvssEstNote, CvssWorkerSrc, SummaryAction                string
	KindHost, KindEndpoint, KindCredential, KindService, KindNote       string
	KindGate, KindSurface, KindVariant, KindEntry, KindState            string
	KindScreenshot                                                      string
	// ★ 2026-11-20 新增章节/分区标签
	SecAuthz, SecCoverage, SecCost                                       string
	AuthzNoteL, AuthzAcked, AuthzMissing                                 string
	ConfirmedL, NegativeL, ReviewL                                       string
	ConfirmedNote, NegativeNote, ReviewNote                              string
	DismissedL, DismissedNote                                            string
	ContradictedAlert                                                    string
	CovCovered, CovBlocked, CovUnexplored, CovZeroSurface, CovNone       string
	CovNA, CovNANote                                                     string
	CovNote                                                              string
	CovModTouched, CovModUntouched, CovModGap, CovPlan, CovModNote       string
	CostRole, CostPrompt, CostCompletion, CostCached, CostCalls, CostTotal, CostNone, CostCachedNote string
	ProvTitle, ProvNote                                                  string
	RemNone, RemRetest                                                   string
	GateResolved, GateBlocking                                           string
	RedactNote                                                           string
	RuleMap                                                              map[string]string
	DeciderMap                                                           map[string]string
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
	TrustContradicted:   "与流量矛盾", TrustContradictedLong: "证伪结论与流量留痕矛盾（建议重测）",
	Description: "描述", Evidence: "可复现证据", Remediation: "修复建议", DiscoveredAt: "发现时间",
	CweL: "缺陷分类", CvssL: "严重度评分",
	CvssEstNote:   "平台按漏洞类别的保守估计，非目标环境实测，可按业务上下文重评",
	CvssWorkerSrc: "执行面评估提供，建议按业务上下文复核",
	SummaryAction: "处置指引",
	KindHost: "主机", KindEndpoint: "端点", KindCredential: "凭据", KindService: "服务", KindNote: "备注",
	KindGate: "前置门槛", KindSurface: "业务面", KindVariant: "参数变体", KindEntry: "隐藏入口", KindState: "业务状态",
	KindScreenshot: "页面截图",
	SecAuthz: "授权与范围", SecCoverage: "攻击面覆盖度", SecCost: "资源消耗",
	AuthzNoteL: "授权依据 / 工单号", AuthzAcked: "授权确认时间",
	AuthzMissing: "未登记授权依据 —— 对外交付前请补录授权说明/工单号（建任务时填写）。",
	ConfirmedL:   "确认漏洞", NegativeL: "阴性结论（已测未破）", ReviewL: "待复核",
	DismissedL:        "已驳回（人工复核判定误报）",
	DismissedNote:     "以下发现经人工复核判定为误报，不计入风险定级；保留原文与证据供审计追溯，可在控制台恢复待处理。",
	ConfirmedNote:     "以下发现经执行器验证、控制面流量佐证或人工确认，计入整体风险定级。",
	NegativeNote:      "以下为「已测试、未发现可利用漏洞」的阴性结论，作为覆盖佐证呈现，不计入风险定级；标注「与流量矛盾」者已移入待复核区。",
	ReviewNote:        "以下结论存在不确定性：阴性结论与流量留痕矛盾（contradicted），或证据未经双层校验（unverified）。采信前请人工复核/重测。",
	ContradictedAlert: "⚠ 重测告警：{n} 条「已验证安全」的阴性结论与 egress 流量留痕矛盾（同端点存在成功写请求），相关攻击面可能实际失守，已列入待复核区，建议优先重测。",
	CovCovered:        "已覆盖", CovBlocked: "被门槛阻塞", CovUnexplored: "未触达", CovZeroSurface: "零流量业务面",
	CovNA:         "不适用（凭证据关闭）",
	CovNANote:     "不适用 = 目标上不存在该攻击面（真实流量证据支撑），不是「已验证安全」；后续出现矛盾流量会自动重开。标注 derived from 的条目为平台按业务面词形语义派生的关闭，来源声明一并列出可审。",
	CovNone:       "无覆盖度数据（任务未产生意图/资产）。",
	CovNote:       "覆盖判定与 planner 收敛判定同源：关键词命中且无阻塞门槛 = 已覆盖；被前置门槛挡住 ≠ 已验证安全；零流量业务面 = 前端引用但真实流量从未触达的硬缺口。",
	CovModTouched: "已触达模块", CovModUntouched: "未触达模块", CovModGap: "不可测模块（缺凭据）",
	CovPlan: "测试矩阵进度", CovModNote: "模块口径对应用模型计算（ADR-016）：真实流量/意图触达才算覆盖；缺凭据模块标缺口而非安全结论。",
	CostRole: "角色", CostPrompt: "输入 tokens", CostCompletion: "输出 tokens", CostCached: "缓存命中 tokens", CostCalls: "调用次数", CostTotal: "合计",
	CostNone:  "无 LLM 用量留痕。",
	CostCachedNote: "缓存命中 tokens = 输入中命中 provider 缓存的部分（计费约为常规输入的 1/10），单列以免成本低估。",
	ProvTitle: "佐证请求留痕（egress）", ProvNote: "以下请求摘自控制面 egress 留痕（执行面不可篡改），按证据声称的端点匹配，供复测参考。",
	RemNone:      "阴性结论：本次测试未发现可利用漏洞，无需修复。建议保留该测试用例纳入回归，业务变更后复测。",
	RemRetest:    "该结论与流量留痕矛盾或未经校验：请先人工复核/重测确认事实，再决定是否需要修复。",
	GateResolved: "已解除", GateBlocking: "仍阻塞",
	RedactNote: "凭据已脱敏（?redact=1）。",
	RuleMap: map[string]string{
		"[内置] 递归强制删除 rm -rf":    "[内置] 递归强制删除 rm -rf",
		"[内置] 删除系统关键目录":         "[内置] 删除系统关键目录",
		"[内置] 磁盘格式化 mkfs":       "[内置] 磁盘格式化 mkfs",
		"[内置] dd 覆写磁盘设备":        "[内置] dd 覆写磁盘设备",
		"[内置] Fork 炸弹":          "[内置] Fork 炸弹",
		"[内置] 关机/重启":            "[内置] 关机/重启",
		"[内置] 杀死全部进程":           "[内置] 杀死全部进程",
		"[内置] shred/wipe 擦除设备":  "[内置] shred/wipe 擦除设备",
		"[内置] 清空防火墙规则":          "[内置] 清空防火墙规则",
		"[内置] sudo 提权":          "[内置] sudo 提权",
		"[内置] 写类 HTTP 请求":       "[内置] 写类 HTTP 请求",
		"[内置] nmap 主动扫描(-A/脚本)": "[内置] nmap 主动扫描(-A/脚本)",
		"[厂商底线] 政府域名 .gov":      "[厂商底线] 政府域名 .gov",
		"[厂商底线] 政府域名 .gov.cn":   "[厂商底线] 政府域名 .gov.cn",
		"[厂商底线] 教育域名 .edu":      "[厂商底线] 教育域名 .edu",
		"[厂商底线] 教育域名 .edu.cn":   "[厂商底线] 教育域名 .edu.cn",
		"[厂商底线] 军事域名 .mil":      "[厂商底线] 军事域名 .mil",
	},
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
		"CVSS 基础分为按漏洞类别的保守估计（或执行面评估），非目标环境实测评分；对外交付前请按实际部署与业务影响重评。",
		"本报告包含攻击细节与证据，请妥善保管，仅限授权人员查阅。",
	},
	StatusMap: map[string]string{
		"created": "待启动", "running": "运行中", "done": "已完成", "stopped": "已停止", "failed": "失败",
		// finding 状态
		"open": "待处理", "rejected": "已驳回", "fixed": "已修复", "accepted": "已接受",
		"confirmed": "已确认（人工）", "false_positive": "已驳回（误报）",
		// approval 状态(此前裸英文直接漏进中英文报告)
		"pending": "待审批", "approved": "已批准", "denied": "已拒绝", "expired": "已超时",
	},
	DeciderMap: map[string]string{"approval-memory": "记忆自动批准", "task-preauth": "任务预授权自动批准"},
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
	TrustContradicted:   "Contradicted", TrustContradictedLong: "Negative claim contradicted by traffic log (re-test recommended)",
	Description: "Description", Evidence: "Reproducible evidence", Remediation: "Remediation", DiscoveredAt: "Discovered",
	CweL: "Weakness class", CvssL: "Severity score",
	CvssEstNote:   "conservative platform estimate by vulnerability class, not measured on your environment; re-score for your business context",
	CvssWorkerSrc: "assessed by the executor; review against your business context",
	SummaryAction: "Recommended actions",
	KindHost: "Hosts", KindEndpoint: "Endpoints", KindCredential: "Credentials", KindService: "Services", KindNote: "Notes",
	KindGate: "Precondition gates", KindSurface: "Business surfaces", KindVariant: "Parameter variants", KindEntry: "Hidden entries", KindState: "Business states",
	KindScreenshot: "Screenshots",
	SecAuthz: "Authorization & scope", SecCoverage: "Attack-surface coverage", SecCost: "Resource consumption",
	AuthzNoteL: "Authorization ref / ticket", AuthzAcked: "Authorization acknowledged",
	AuthzMissing: "No authorization reference on file — record the authorization note / ticket ID before external delivery.",
	ConfirmedL:   "Confirmed vulnerabilities", NegativeL: "Negative results (tested, not exploitable)", ReviewL: "Needs review",
	DismissedL:        "Dismissed (human-reviewed false positives)",
	DismissedNote:     "Findings below were judged false positives by human review; excluded from the risk rating. Original claims and evidence are kept for audit and can be reopened in the console.",
	ConfirmedNote:     "Findings below are executor-verified, corroborated by control-plane traffic, or confirmed by human review; they drive the overall risk rating.",
	NegativeNote:      "Negative results below document tests that found no exploitable vulnerability. They are coverage evidence, not risk items; claims contradicted by traffic are moved to the review section.",
	ReviewNote:        "These claims carry uncertainty: negative results contradicted by the egress log, or evidence not checked by dual-layer validation. Review / re-test manually before trusting.",
	ContradictedAlert: "⚠ Re-test alert: {n} negative claim(s) of \"verified secure\" are contradicted by the egress traffic log (successful writes to the same endpoints). Those surfaces may actually be exposed — listed under Needs review; re-test first.",
	CovCovered:        "Covered", CovBlocked: "Blocked by gates", CovUnexplored: "Unexplored", CovZeroSurface: "Zero-traffic surfaces",
	CovNA:         "Not applicable (evidence-backed closure)",
	CovNANote:     "Not applicable = the surface does not exist on the target (backed by real traffic evidence) — NOT 'verified secure'; contradicting traffic reopens it automatically. Entries marked 'derived from' are platform-derived closures from business-surface semantics; the source declaration is listed for audit.",
	CovNone:       "No coverage data (task produced no intents/assets).",
	CovNote:       "Coverage uses the same criteria as the planner's convergence check: keyword hit without a blocking gate = covered; blocked by a precondition gate ≠ verified secure; zero-traffic surface = referenced by the frontend but never touched by real traffic (hard gap).",
	CovModTouched: "Modules touched", CovModUntouched: "Modules untouched", CovModGap: "Untestable modules (missing credentials)",
	CovPlan: "Test-matrix progress", CovModNote: "Module coverage is computed against the application model (ADR-016): only real traffic/intent contact counts; modules without credentials are gaps, not safety conclusions.",
	CostRole: "Role", CostPrompt: "Prompt tokens", CostCompletion: "Completion tokens", CostCached: "Cached prompt tokens", CostCalls: "Calls", CostTotal: "Total",
	CostNone:  "No LLM usage recorded.",
	CostCachedNote: "Cached prompt tokens = the portion of input served from the provider's prompt cache (billed at roughly 1/10 of regular input), listed separately so costs are not overstated.",
	ProvTitle: "Corroborating requests (egress log)", ProvNote: "Requests below are excerpts from the tamper-proof control-plane egress log, matched by the endpoints claimed in the evidence — a minimal replay set for re-testing.",
	RemNone:      "Negative result: no exploitable vulnerability was found in this test; no remediation required. Keep the test case in regression and re-test after business changes.",
	RemRetest:    "This claim is contradicted by the traffic log or was not verified: manually review / re-test to establish the facts before deciding on remediation.",
	GateResolved: "resolved", GateBlocking: "blocking",
	RedactNote: "Credentials redacted (?redact=1).",
	RuleMap: map[string]string{
		"[内置] 递归强制删除 rm -rf":    "[builtin] recursive force delete (rm -rf)",
		"[内置] 删除系统关键目录":         "[builtin] delete critical system dirs",
		"[内置] 磁盘格式化 mkfs":       "[builtin] disk format (mkfs)",
		"[内置] dd 覆写磁盘设备":        "[builtin] dd overwrite disk device",
		"[内置] Fork 炸弹":          "[builtin] fork bomb",
		"[内置] 关机/重启":            "[builtin] shutdown / reboot",
		"[内置] 杀死全部进程":           "[builtin] kill all processes",
		"[内置] shred/wipe 擦除设备":  "[builtin] shred/wipe device",
		"[内置] 清空防火墙规则":          "[builtin] flush firewall rules",
		"[内置] sudo 提权":          "[builtin] sudo escalation",
		"[内置] 写类 HTTP 请求":       "[builtin] write-type HTTP request",
		"[内置] nmap 主动扫描(-A/脚本)": "[builtin] nmap active scan (-A/scripts)",
		"[厂商底线] 政府域名 .gov":      "[vendor baseline] government domain .gov",
		"[厂商底线] 政府域名 .gov.cn":   "[vendor baseline] government domain .gov.cn",
		"[厂商底线] 教育域名 .edu":      "[vendor baseline] education domain .edu",
		"[厂商底线] 教育域名 .edu.cn":   "[vendor baseline] education domain .edu.cn",
		"[厂商底线] 军事域名 .mil":      "[vendor baseline] military domain .mil",
	},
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
		"CVSS base scores are conservative estimates by vulnerability class (or executor assessments), not measurements of your environment; re-score against actual deployment and business impact before external delivery.",
		"This report contains attack details and evidence — store it securely, authorized readers only.",
	},
	StatusMap: map[string]string{
		"created": "Created", "running": "Running", "done": "Done", "stopped": "Stopped", "failed": "Failed",
		"open": "Open", "rejected": "Rejected", "fixed": "Fixed", "accepted": "Accepted",
		"confirmed": "Confirmed (human)", "false_positive": "Dismissed (false positive)",
		"pending": "Pending", "approved": "Approved", "denied": "Denied", "expired": "Expired",
	},
	DeciderMap: map[string]string{"approval-memory": "auto-approved (memory)", "task-preauth": "auto-approved (task preauthorization)"},
}

func reportLang(r *http.Request) (reportLabels, string) {
	if strings.ToLower(r.URL.Query().Get("lang")) == "en" {
		return labelsEN, "en"
	}
	return labelsZH, "zh"
}

// ---------- 数据聚合 ----------

func (s *Server) buildReport(ctx context.Context, taskID string, redact bool) (*reportData, error) {
	rd := &reportData{
		TaskID: taskID, Generated: time.Now(),
		SevCount: map[string]int{}, ConfirmedSev: map[string]int{},
		Traffic:  reportTrafficStat{Hosts: map[string]int{}, DenyReason: map[string]int{}},
		Redacted: redact,
	}

	var scopeB []byte
	err := s.pool.QueryRow(ctx, `
		SELECT title, goal, scope, status, coalesce(result,''), created_at, updated_at,
		       coalesce(authz_note,''), acknowledged_at
		FROM tasks WHERE id=$1`, taskID).
		Scan(&rd.Title, &rd.Goal, &scopeB, &rd.Status, &rd.Result, &rd.CreatedAt, &rd.UpdatedAt,
			&rd.AuthzNote, &rd.AcknowledgedAt)
	if err != nil {
		return nil, fmt.Errorf("task not found")
	}
	_ = json.Unmarshal(scopeB, &rd.Scope)

	if rows, err := s.pool.Query(ctx, `
		SELECT id, intent_id, title, severity, detail, evidence, status, verified, corroborated, contradicted, contradiction_note, created_at, cwe, cvss, remediation
		FROM findings WHERE task_id=$1 ORDER BY created_at`, taskID); err == nil {
		for rows.Next() {
			var f reportFinding
			if rows.Scan(&f.ID, &f.IntentID, &f.Title, &f.Severity, &f.Detail, &f.Evidence,
				&f.Status, &f.Verified, &f.Corroborated, &f.Contradicted, &f.ContradictionNote, &f.CreatedAt,
				&f.CWE, &f.CVSS, &f.Remediation) == nil {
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

	partitionFindings(rd)

	// ★ 佐证请求留痕: 按证据声称的端点回查 egress traffic(≤5 条/finding)。
	s.attachProvenance(ctx, taskID, rd.Findings)

	// ★ 成本归因: llm_usage 按角色聚合(与 getTask 同源)。
	if rows, err := s.pool.Query(ctx, `
		SELECT role, coalesce(sum(prompt_tokens),0), coalesce(sum(completion_tokens),0),
		  coalesce(sum(cached_tokens),0), count(*)
		FROM llm_usage WHERE task_id=$1 GROUP BY role ORDER BY role`, taskID); err == nil {
		for rows.Next() {
			var u reportUsage
			if rows.Scan(&u.Role, &u.Prompt, &u.Completion, &u.Cached, &u.Calls) == nil {
				rd.Usage = append(rd.Usage, u)
				rd.TotalTokens += u.Prompt + u.Completion
			}
		}
		rows.Close()
	}

	// ★ 覆盖度: 复用 planner 的 coverageSplit(同一判定核心, 不另造口径)。
	gaps, covered := s.coverageSplit(ctx, taskID)
	rd.Coverage.Covered = covered
	// ★ not-applicable 单列(关闭≠安全): 原始声明+语义派生都如实呈现。
	for d, reason := range s.activeDispositions(ctx, taskID) {
		rd.Coverage.NotApplicable = append(rd.Coverage.NotApplicable, d+" — "+truncateStr(reason, 200))
	}
	sort.Strings(rd.Coverage.NotApplicable)
	for _, g := range gaps {
		switch {
		case strings.HasPrefix(g, "surface:"):
			sf := strings.TrimPrefix(g, "surface:")
			if i := strings.Index(sf, " ("); i > 0 {
				sf = sf[:i]
			}
			rd.Coverage.ZeroTrafficSurfaces = append(rd.Coverage.ZeroTrafficSurfaces, sf)
		case strings.Contains(g, "(BLOCKED"):
			rd.Coverage.Blocked = append(rd.Coverage.Blocked, g)
		default:
			rd.Coverage.Unexplored = append(rd.Coverage.Unexplored, g)
		}
	}
	// ★ ADR-016 模块口径覆盖: 对应用模型计算(无模型的任务保持旧口径)。
	rd.Coverage.ModulesTouched, rd.Coverage.ModulesUntouched, rd.Coverage.ModulesGap = s.moduleCoverage(ctx, taskID)
	if p := s.loadTestPlan(ctx, taskID); p != nil {
		rd.Coverage.TestPlanCells = len(p.Cells)
		for _, c := range p.Cells {
			if c.Status == "tested" {
				rd.Coverage.TestPlanTested++
			}
		}
	}

	if rows, err := s.pool.Query(ctx, `
		SELECT kind, value, coalesce(meta,'') FROM assets WHERE task_id=$1 ORDER BY kind, value`, taskID); err == nil {
		for rows.Next() {
			var a reportAsset
			if rows.Scan(&a.Kind, &a.Value, &a.Meta) == nil {
				if redact && a.Kind == "credential" {
					a.Value = redactCredential(a.Value)
				}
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

	// ★ 脱敏必须放在全部数据(findings/assets/approvals/result)装载完成之后。
	// 早置会导致 assets 还是空切片、资产侧凭据永远漏出(2026-11-20 修复)。
	if redact {
		s.redactReport(ctx, taskID, rd)
	}

	return rd, nil
}

// redactReport: 对外交付脱敏(?redact=1)。三层防线:
//  1. 凭据资产值打码(装载时已做, 这里兜底再跑一次, 幂等);
//  2. 全局秘密段替换: 从 credential 资产提取秘密段, 在 findings/资产/结果全文替换;
//  3. 正则兜底: password/密码/pwd/reset to/restored to <值> 模式(资产 meta/state 里
//     常见 "all password demo1234"、"reset to hacked123 then restored to demo1234")。
//
// 注意: 必须在 buildReport 末尾调用 —— 所有切片装载完成后才有东西可打码。
func (s *Server) redactReport(ctx context.Context, taskID string, rd *reportData) {
	secrets := map[string]struct{}{}
	if rows, err := s.pool.Query(ctx, `
		SELECT value FROM assets WHERE task_id=$1 AND kind='credential'`, taskID); err == nil {
		for rows.Next() {
			var v string
			if rows.Scan(&v) == nil {
				if sec := credentialSecret(v); len(sec) >= 4 {
					secrets[sec] = struct{}{}
				}
			}
		}
		rows.Close()
	}
	redactReportData(rd, secrets)
}

// redactReportData: 纯内存脱敏(与 DB 查询解耦, 便于回归测试)。
// 前置条件: rd 的所有切片已装载完毕 —— 历史 bug 是 mask 早于 assets 装载,
// 资产侧凭据永远漏出。TestRedactReportDataMasksLoadedAssets 锁定该语义。
func redactReportData(rd *reportData, secrets map[string]struct{}) {
	mask := func(in string) string {
		out := in
		for sec := range secrets {
			out = strings.ReplaceAll(out, sec, "******")
		}
		out = redactResetPhraseRe.ReplaceAllString(out, "${1}******")
		return redactPasswordPatternRe.ReplaceAllString(out, "${1}******")
	}

	for i := range rd.Findings {
		rd.Findings[i].Detail = mask(rd.Findings[i].Detail)
		rd.Findings[i].Evidence = mask(rd.Findings[i].Evidence)
		rd.Findings[i].ContradictionNote = mask(rd.Findings[i].ContradictionNote)
		rd.Findings[i].Remediation = mask(rd.Findings[i].Remediation)
	}
	for i := range rd.Assets {
		if rd.Assets[i].Kind == "credential" {
			rd.Assets[i].Value = redactCredential(rd.Assets[i].Value)
		}
		rd.Assets[i].Value = mask(rd.Assets[i].Value)
		rd.Assets[i].Meta = mask(rd.Assets[i].Meta)
	}
	for i := range rd.Approvals {
		rd.Approvals[i].Command = mask(rd.Approvals[i].Command)
	}
	rd.Result = mask(rd.Result)
	rd.Goal = mask(rd.Goal)

	// 三分区切片持有 finding 值拷贝, mask 后必须重建, 否则渲染层仍读旧值。
	rebuild := func(in []reportFinding) []reportFinding {
		out := make([]reportFinding, len(in))
		for i, f := range in {
			f.Detail = mask(f.Detail)
			f.Evidence = mask(f.Evidence)
			f.ContradictionNote = mask(f.ContradictionNote)
			f.Remediation = mask(f.Remediation)
			out[i] = f
		}
		return out
	}
	rd.Confirmed = rebuild(rd.Confirmed)
	rd.Negative = rebuild(rd.Negative)
	rd.Review = rebuild(rd.Review)
	rd.Dismissed = rebuild(rd.Dismissed) // ★ #204: 驳回分区同口径脱敏, 防明文凭据泄漏
}

// ---------- HTTP handler ----------

func (s *Server) exportReport(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	format := strings.ToLower(r.URL.Query().Get("format"))
	if format == "" {
		format = "html"
	}
	L, lang := reportLang(r)
	redact := r.URL.Query().Get("redact") == "1"
	// 覆盖度/佐证留痕需扫 traffic, 大任务(>10k 请求)放宽到 60s。
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()

	rd, err := s.buildReport(ctx, id, redact)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}

	// ★ 数据层双语: lang=en 时把 DB 中文(worker/planner 回写)翻译成英文。
	// 必须在 buildReport(含 redact)之后 —— 缓存键是脱敏后文本, 明文秘密
	// 不进翻译缓存; 三分区/修复建议判定已基于原文完成, 语义不漂移。
	// 翻译失败降级为保留原文 + Untranslated 计数(渲染层显式标注)。
	if lang == "en" {
		tctx, tcancel := translateContext(ctx)
		s.translateReportData(tctx, rd)
		tcancel()
	}
	// ★ #199: 三格式统一展示口径(叙事/终态中文化/报告编号)。在翻译之后
	// 计算 —— EN 叙事基于已译标题; HTML/MD 渲染层对已本地化文本幂等。
	applyDisplayFields(rd, lang)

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
	// rune 安全截断(中文文件名按字节切会产生非法 UTF-8)。
	if len(out) > 60 {
		cut := 60
		for cut > 0 && !utf8.RuneStart(out[cut]) {
			cut--
		}
		out = out[:cut]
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
	case "gate":
		return L.KindGate
	case "surface":
		return L.KindSurface
	case "param-variant":
		return L.KindVariant
	case "entry":
		return L.KindEntry
	case "state":
		return L.KindState
	case "screenshot":
		return L.KindScreenshot
	}
	return k
}

// assetMetaSummary: 把侦察资产的原始 meta JSON 渲染成人类可读摘要。
// gate → 类别+解除态(ADR-013c); surface → 来源; param-variant → 观测值+共现端点;
// entry/state → 原样截断。零靶机特化: 只读通用字段。
func assetMetaSummary(a reportAsset, L reportLabels) string {
	if a.Meta == "" {
		return ""
	}
	var m map[string]any
	if json.Unmarshal([]byte(a.Meta), &m) != nil {
		return clipStr(a.Meta, 120)
	}
	switch a.Kind {
	case "gate":
		parts := []string{}
		if c, _ := m["class"].(string); c != "" {
			parts = append(parts, c)
		}
		if st, ok := m["status"].(float64); ok {
			parts = append(parts, fmt.Sprintf("HTTP %d", int(st)))
		}
		if r, _ := m["resolved"].(bool); r {
			parts = append(parts, "✓ "+L.GateResolved)
		} else {
			parts = append(parts, "✗ "+L.GateBlocking)
		}
		return strings.Join(parts, " · ")
	case "surface":
		if src, _ := m["source"].(string); src != "" {
			return "source: " + src
		}
	case "param-variant":
		parts := []string{}
		if vs, ok := m["values"].([]any); ok && len(vs) > 0 {
			var strs []string
			for _, v := range vs {
				if s, ok := v.(string); ok {
					strs = append(strs, s)
				}
			}
			if len(strs) > 0 {
				parts = append(parts, "values: "+strings.Join(strs, ", "))
			}
		}
		if eps, ok := m["endpoints"].([]any); ok && len(eps) > 0 {
			var strs []string
			for _, v := range eps {
				if s, ok := v.(string); ok {
					strs = append(strs, s)
				}
			}
			if len(strs) > 0 {
				parts = append(parts, "endpoints: "+strings.Join(strs, ", "))
			}
		}
		if ep, _ := m["endpoint"].(string); ep != "" {
			parts = append(parts, "endpoint: "+ep)
		}
		if len(parts) > 0 {
			return clipStr(strings.Join(parts, " · "), 200)
		}
	case "screenshot":
		// ★ #196: 截图资产的 meta 带页面 URL —— 报告里呈现溯源页面,
		// 不裸露 artifact JSON(客户读的是"哪个页面的截图")。
		if u := artifactPageURL(a.Meta); u != "" {
			return clipStr(u, 200)
		}
	}
	return clipStr(a.Meta, 120)
}

// ruleLabel: 审批规则名 i18n(内置规则 DB 存中文, 英文报告需映射)。
func ruleLabel(rule string, L reportLabels) string {
	if v, ok := L.RuleMap[rule]; ok {
		return v
	}
	return rule
}

// deciderLabel: 决策人 i18n(approval-memory 是系统自动批准, 非真人)。
func deciderLabel(who string, L reportLabels) string {
	if who == "" {
		return "—"
	}
	if v, ok := L.DeciderMap[who]; ok {
		return v
	}
	return who
}

// fmtTokens: 千分位 token 数。
func fmtTokens(n int64) string {
	s := fmt.Sprintf("%d", n)
	if len(s) <= 3 {
		return s
	}
	var parts []string
	for len(s) > 3 {
		parts = append([]string{s[len(s)-3:]}, parts...)
		s = s[:len(s)-3]
	}
	parts = append([]string{s}, parts...)
	return strings.Join(parts, ",")
}

// riskOf: ★ 整体风险只按【确认漏洞】定级 —— 阴性结论与待复核项不抬高风险等级。
func riskOf(rd *reportData, zh bool) (string, string) {
	sc := rd.ConfirmedSev
	switch {
	case sc["critical"] > 0:
		return zhLabel(zh, "严重", "Critical"), "#cf222e"
	case sc["high"] > 0:
		return zhLabel(zh, "高", "High"), "#bc4c00"
	case sc["medium"] > 0:
		return zhLabel(zh, "中", "Medium"), "#9a6700"
	default:
		return zhLabel(zh, "低", "Low"), "#2da44e"
	}
}

// redactPasswordPatternRe: "password/密码/pw <值>" 与 "reset to <值>" 模式,
// 脱敏兜底 —— 秘密值可能只出现在 note/state 资产或证据叙述里, 不在凭据资产中。
var redactPasswordPatternRe = regexp.MustCompile(`(?i)((?:password|passwd|pwd|密码|口令)\s*[:：]?\s*|reset to\s+|restored to\s+)([A-Za-z0-9!@#$%^&*_\-]{4,})`)

// redactResetPhraseRe: 整短语兜底 —— "password reset to <值>" 里 password 与
// 值之间隔着 "reset to", 上面的紧邻模式只吃掉 reset、把值漏出(实测残留)。
// 此模式覆盖 password/passwd/pwd/密码/口令 (was )?(reset|changed|set) (to )?<值>。
var redactResetPhraseRe = regexp.MustCompile(`(?i)((?:password|passwd|pwd|密码|口令)\s+(?:was\s+)?(?:reset|changed|set)\s+(?:to\s+)?)([A-Za-z0-9!@#$%^&*_\-]{4,})`)

// credentialSecret: 提取凭据的秘密段(用户名/账号之后的部分)。
// 兼容 "user / pass"、"user/pass"、"user:pass"、"user pass" 与纯密码串。
func credentialSecret(v string) string {
	for _, sep := range []string{" / ", "/", ":", " "} {
		if i := strings.Index(v, sep); i > 0 && i+len(sep) < len(v) {
			return v[i+len(sep):]
		}
	}
	if len(v) > 3 {
		return v
	}
	return ""
}

// redactCredential: 凭据脱敏 —— 保留用户名/账号部分, 密码段打码。
func redactCredential(v string) string {
	for _, sep := range []string{" / ", "/", ":", " "} {
		if i := strings.Index(v, sep); i > 0 && i+len(sep) < len(v) {
			return v[:i+len(sep)] + "******"
		}
	}
	if len(v) > 3 {
		return v[:2] + "******"
	}
	return "******"
}

// endpointStemRe: kebab-case 端点词干(send-code/pay-success/admin-login),
// 证据常以动作名指代端点而非全路径。≥2 段且总长 ≥6, 排除泛词。
var endpointStemRe = regexp.MustCompile(`\b[a-z]{2,}(?:-[a-z0-9]{2,})+\b`)

// attachProvenance: 为每条 finding 附佐证请求留痕。
// 通道 1(精确): traffic.intent_id = finding.intent_id(新留痕带意图归属);
// 通道 2(回退): 证据声称的端点 vs 任务级 traffic 路径(旧数据无 intent_id)。
// 每 finding ≤5 条, 只取 method/path/status/时间, 不含 body。
func (s *Server) attachProvenance(ctx context.Context, taskID string, findings []reportFinding) {
	type trow struct {
		intentID, method, rawURL string
		code                     int
		at                       time.Time
	}
	var rowsAll []trow
	if rows, err := s.pool.Query(ctx, `
		SELECT coalesce(intent_id,''), method, url, status_code, created_at
		FROM traffic WHERE task_id=$1 AND source='egress' AND NOT denied AND status_code>0
		ORDER BY id DESC LIMIT 20000`, taskID); err == nil {
		for rows.Next() {
			var t trow
			if rows.Scan(&t.intentID, &t.method, &t.rawURL, &t.code, &t.at) == nil {
				rowsAll = append(rowsAll, t)
			}
		}
		rows.Close()
	}
	if len(rowsAll) == 0 {
		return
	}
	byIntent := map[string][]trow{}
	for _, t := range rowsAll {
		if t.intentID != "" {
			byIntent[t.intentID] = append(byIntent[t.intentID], t)
		}
	}
	for i := range findings {
		f := &findings[i]
		var picked []trow
		// 通道 1: 同意图留痕(最新优先), 取前 5。
		if f.IntentID != "" {
			if ts := byIntent[f.IntentID]; len(ts) > 0 {
				picked = ts
				if len(picked) > 5 {
					picked = picked[:5]
				}
			}
		}
		// 通道 2: 端点匹配回退。
		if len(picked) == 0 {
			claims := evidencePathRe.FindAllString(normalizeCorpus(f.Evidence+" "+f.Title), -1)
			seen := map[string]bool{}
			for _, c := range claims {
				c = strings.TrimRight(pathOnly(strings.ToLower(c)), ".,;:'\"()")
				if !specificEndpoint(c) {
					continue
				}
				for _, t := range rowsAll {
					if len(picked) >= 5 {
						break
					}
					p := strings.ToLower(pathOf(t.rawURL))
					if endpointMatch(p, c) && !seen[t.method+" "+p] {
						seen[t.method+" "+p] = true
						picked = append(picked, t)
					}
				}
				if len(picked) >= 5 {
					break
				}
			}
		}
		// 通道 3: 端点词干回退 —— 证据常写动作名而非全路径
		// ("send-code 200 {…}"), 用标题/证据中的 kebab 词干匹配流量路径段。
		if len(picked) == 0 {
			stems := endpointStemRe.FindAllString(strings.ToLower(f.Title+" "+f.Evidence), -1)
			seen := map[string]bool{}
			for _, st := range stems {
				for _, t := range rowsAll {
					if len(picked) >= 5 {
						break
					}
					p := strings.ToLower(pathOf(t.rawURL))
					if strings.Contains(p, "/"+st) && !seen[t.method+" "+p] {
						seen[t.method+" "+p] = true
						picked = append(picked, t)
					}
				}
				if len(picked) >= 5 {
					break
				}
			}
		}
		for _, t := range picked {
			f.Provenance = append(f.Provenance, reportProvReq{
				Method: strings.ToUpper(t.method), Path: pathOf(t.rawURL), Status: t.code, At: t.at,
			})
		}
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
	// 表格单元格: 管道转义 + 换行折叠 + 行内标记字符转义(*/_/[/` 防破坏渲染)。
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	for _, c := range []string{"*", "_", "[", "]", "`"} {
		s = strings.ReplaceAll(s, c, "\\"+c)
	}
	return s
}

// clipStr: rune 安全截断 —— 旧实现按字节切, 可能把 UTF-8 字符拦腰截断产生乱码。
func clipStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "\n…(truncated)"
}
func zhLabel(zh bool, z, e string) string {
	if zh {
		return z
	}
	return e
}

// ---------- 渲染层标点 i18n ----------
//
// ★ 2026-11-30: 旧渲染器在 EN 模式仍硬编码全角标点(（）：，；), 英文标签
// 接中文标点 —— 数据层翻译后这些是最后的 CJK 残留。模板标点必须随 lang 切换;
// zh 分支保持原样(中文报告排版不变)。
func paren(zh bool, inner string) string {
	if zh {
		return "（" + inner + "）"
	}
	return " (" + inner + ")"
}
func colon(zh bool) string  { return zhLabel(zh, "：", ": ") }
func semic(zh bool) string  { return zhLabel(zh, "；", "; ") }
func commaz(zh bool) string { return zhLabel(zh, "，", ", ") }

// hanRe: 汉字(不含标点) —— 数据层翻译的准入判定与未译标注共用。
var hanRe = regexp.MustCompile(`[\x{4E00}-\x{9FFF}]`)

func hasHan(s string) bool { return hanRe.MatchString(s) }

// ---------- 修复建议(对症映射) ----------
//
// ★ 2026-11-20 重写(P0): 旧实现用 strings.Contains 子串匹配 + 顺序首命中,
// 实测 demo-wealth 106 条发现中: "rce"⊂"source/enforce" 让 9 条业务逻辑漏洞拿到
// 命令注入建议; "negative result" 的 negative 让 21 条阴性结论拿到数值精度
// 建议; 泛词 "session" 抢走 8 条(含 critical 账户接管, 给出"重生成 session ID"
// 的不对症建议); 30% 落通用兜底(含 3/6 critical)。修正:
//  1. 词边界正则匹配(ASCII 关键词 \b 包裹), 杜绝子串误命中;
//  2. 规则按特异性排序: 业务逻辑/支付状态/凭据泄露等具体类在前, 泛词在后;
//  3. 补齐平台强项类目: payment-state(状态机复活/绕过)、hardcoded-cred、
//     otp-leak、admin-config-tamper、business-limit(限额绕过)、auto-approve;
//  4. 阴性结论 → 无需修复+回归建议; contradicted/unverified → 先复核再定修复。

// isNegativeFinding: 阴性结论判定 —— 复用 corroborate 的 negativeClaimRe,
// 补充常见措辞(correctly/idempotent/no bypass/does not exist 等, 与 WSTG
// 统计脚本的 negative 正则同族)。标题+详情+证据前 200 字符联合判定。
// 2026-11-22 补: worker 惯用 "(negative)" 尾注、"not present"、"absent"、
// "probes negative" —— 实测 demo-wealth 5 条 info 阴性因此漏进 confirmed 分区。
var negativeExtraRe = regexp.MustCompile(`(?i)correctly (role-gated|gated|validated|enforced|rejected|blocked|escaped|sanitized)|\bidempotent\b|no bypass (found|possible)|does not exist|not exploitable|properly (gated|enforced|restricted)|validation (is )?enforced|mitigated|race-safe|state-machine-safe|no double-|cannot be (abused|exploited|overridden)|do(es)? not (override|allow|accept|leak|exist)|\(negative\)|not present|\babsent\b|probes? (were |are |was )?negative|tests? (were |was )?negative|no (sql ?injection|sqli|traversal|xss|ssrf) (found|detected|present)`)

// isInconclusiveFinding: 未定论判定 —— worker 明确写 inconclusive / blocked by
// gate / unreachable 的条目, 既不是确认漏洞也不是阴性结论, 应进待复核区。
// 只认显式措辞, 不做语义推断(宁可保守留在原分区)。
var inconclusiveRe = regexp.MustCompile(`(?i)\binconclusive\b|testing blocked|blocked by .{0,60}(gate|validation|precondition)|workflow unreachable|could not (verify|confirm|reach|test)|unable to (verify|confirm|reach|test)`)

func isNegativeFinding(f reportFinding) bool {
	ev := f.Evidence
	if len(ev) > 200 {
		ev = ev[:200]
	}
	text := f.Title + " " + f.Detail + " " + ev
	return negativeClaimRe.MatchString(text) || negativeExtraRe.MatchString(text)
}

// isInconclusiveFinding: 标题+详情前 300 字符判定(证据里的 inconclusive 常是
// 引用其他结论, 只看 worker 自己的断言层, 降低误伤)。
func isInconclusiveFinding(f reportFinding) bool {
	d := f.Detail
	if len(d) > 300 {
		d = d[:300]
	}
	return inconclusiveRe.MatchString(f.Title + " " + d)
}

// partitionFindings: 三分区唯一判定入口(buildReport 与 buildReportLite 共用,
// 保证单任务报告与跨任务汇总口径一致)。判定顺序:
// contradicted 优先(矛盾即待复核) → negative 措辞(明确"已测未破"压过
// inconclusive 的历史引用) → inconclusive 未定论 → 未验证 → confirmed。
func partitionFindings(rd *reportData) {
	rd.Confirmed, rd.Negative, rd.Review, rd.Dismissed = nil, nil, nil, nil
	rd.ConfirmedSev = map[string]int{}
	for _, f := range rd.Findings {
		switch {
		// ★ #204 人工裁决优先: 驳回 → 独立审计区(不抬风险, 不混待复核);
		// 人工确认 → 确认区(即使机器未验证 —— 判定权在人, 机器信号是辅助)。
		case f.Status == "false_positive" || f.Status == "rejected":
			rd.Dismissed = append(rd.Dismissed, f)
		case f.Status == "confirmed" && !f.Contradicted && !isNegativeFinding(f):
			rd.Confirmed = append(rd.Confirmed, f)
			rd.ConfirmedSev[strings.ToLower(f.Severity)]++
		case f.Contradicted:
			rd.Review = append(rd.Review, f)
		case isNegativeFinding(f):
			rd.Negative = append(rd.Negative, f)
		case isInconclusiveFinding(f):
			rd.Review = append(rd.Review, f)
		case !f.Verified && (f.Corroborated == nil || !*f.Corroborated):
			rd.Review = append(rd.Review, f)
		default:
			rd.Confirmed = append(rd.Confirmed, f)
			rd.ConfirmedSev[strings.ToLower(f.Severity)]++
		}
	}
}

type remediationRule struct {
	name   string
	res    []*regexp.Regexp // 任一命中即匹配(已编译, 词边界)
	zh, en string
}

// kwRe: ASCII 关键词编译为词边界正则; 含中文的关键词用子串(中文无词边界)。
func kwRe(kw string) *regexp.Regexp {
	if regexp.MustCompile(`[\x{4e00}-\x{9fff}]`).MatchString(kw) {
		return regexp.MustCompile(regexp.QuoteMeta(strings.ToLower(kw)))
	}
	return regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(kw) + `\b`)
}

func compileRules(raw []struct {
	name   string
	kws    []string
	zh, en string
}) []remediationRule {
	out := make([]remediationRule, 0, len(raw))
	for _, r := range raw {
		rr := remediationRule{name: r.name, zh: r.zh, en: r.en}
		for _, k := range r.kws {
			rr.res = append(rr.res, kwRe(k))
		}
		out = append(out, rr)
	}
	return out
}

// remediationRules: 按特异性降序。业务逻辑类(平台强项)在最前, 泛词兜底在后。
var remediationRules = compileRules([]struct {
	name   string
	kws    []string
	zh, en string
}{
	{"payment-state",
		[]string{"payment-state", "payment state", "pay-success", "retrytoken", "retry token", "revived", "revive", "flipped to success", "failed->success", "failed to success", "mark-paid", "mark paid", "payment bypass", "payment replay", "payment forgery", "forged payment", "no payment proof", "client-controlled success", "success flag", "支付状态", "复活"},
		"支付/订单状态迁移必须由服务端依据真实支付凭证（渠道回调验签、对账记录）驱动，禁止客户端触发 failed→success 复活；retryToken 等重试凭证单次有效、绑定原订单金额与状态；complete/confirm 接口幂等且校验前置状态；关键状态变更留审计日志。",
		"Drive payment/order state transitions server-side from real payment proof (verified channel callbacks, reconciliation records); never let clients revive failed→success. Make retry tokens single-use and bound to the original order amount/state; complete/confirm endpoints must be idempotent and validate the prior state; audit every critical transition."},
	{"hardcoded-cred",
		[]string{"hardcoded", "hard-coded", "demo credentials", "demo admin", "default credentials", "default password", "built-in admin", "硬编码", "默认口令", "演示凭据"},
		"移除前端/代码/配置中的硬编码凭据与演示账号；生产环境禁用默认口令，首次登录强制改密；管理员账号独立发放并启用 MFA；密钥走密管系统，定期轮换；前端 bundle 不携带任何秘密。",
		"Remove hardcoded credentials and demo accounts from frontend/code/config; disable default passwords in production and force a change on first login; issue admin accounts individually with MFA; manage secrets in a vault and rotate them; never ship secrets in frontend bundles."},
	{"otp-leak",
		[]string{"send-code", "verification code", "otp", "sms code", "验证码", "mock code", "code leaked", "code disclosed", "code in response"},
		"验证码/OTP 只经带外通道（短信/邮件）下发，绝不回显在 API 响应中；移除 mock/调试下发逻辑；验证码短时效、单次有效、错误次数限制；发送接口按手机号+IP 双维度限流。",
		"Deliver OTP/verification codes only out-of-band (SMS/email) — never echo them in API responses; remove mock/debug delivery paths; codes must be short-lived, single-use, with attempt limits; throttle send endpoints per phone number and per IP."},
	{"admin-config",
		[]string{"settings mutable", "admin settings", "global recharge limits", "withdrawalreviewthreshold", "ratebps", "config tamper", "settings endpoint", "no validation", "unbounded", "配置篡改", "全局配置"},
		"管理端配置写入实施字段白名单 + 值域校验（上下界/枚举）；敏感全局参数（利率/限额/审核阈值）变更需二人复核与审计留痕；配置接口独立强鉴权（不依赖客户端可伪造的头/上下文）；变更后对存量业务的影响要有回滚方案。",
		"Whitelist fields and validate ranges (bounds/enums) on admin config writes; require dual review and audit trails for sensitive global parameters (rates/limits/review thresholds); authenticate config endpoints strongly (never trust client-forgeable headers/context); plan rollback for changes affecting live business."},
	{"business-limit",
		[]string{"limit bypass", "daily limit", "per-transaction", "transaction limit", "recharge limit", "withdrawal limit", "限额", "额度绕过", "amount > ", "exceeds the limit", "client-supplied", "approvedamount", "arbitrary ledger", "unvalidated"},
		"限额/额度校验在服务端以原子条件更新执行（UPDATE … WHERE 余额/累计额度满足），并发下不失效；限额按账号+自然日等维度服务端累计，不信任客户端传入的累计值；超限请求明确拒绝并留痕。",
		"Enforce limits server-side with atomic conditional updates (UPDATE … WHERE balance/quota conditions hold) so they survive concurrency; accumulate quotas server-side per account/day — never trust client-supplied totals; reject and log over-limit requests."},
	{"auto-approve",
		[]string{"auto-complete", "auto complete", "auto-approve", "automatically approved", "bypassing admin review", "bypass admin review", "skip review", "no review", "自动完成", "绕过审核", "免审核"},
		"资金/敏感操作的审核流程不可被客户端跳过：状态机在服务端强制 待审核→审核通过→执行 的顺序；审核权限独立角色校验；禁止创建即终态的旁路；对审核阈值等前置条件的修改纳入配置审计。",
		"Never let clients skip review workflows for funds/sensitive operations: enforce pending→approved→executed server-side; check reviewer role independently; forbid create-and-finalize shortcuts; audit changes to preconditions such as review thresholds."},
	{"idor",
		[]string{"idor", "越权", "unauthorized access", "broken access", "horizontal", "vertical", "privilege", "提权", "mass assignment", "cross-tenant", "other user", "another user"},
		"服务端对每次资源访问校验属主与角色（对象级授权）；避免直接暴露自增 ID，使用不可预测标识；更新接口采用字段白名单，禁止客户端传入 role/status 等敏感字段。",
		"Enforce object-level authorization server-side on every resource access; avoid exposing sequential IDs (use unpredictable identifiers); whitelist updatable fields and never accept role/status from the client."},
	{"reset-token",
		[]string{"password-reset", "password reset", "reset token", "reset code", "predictable", "可预测", "md5", "重置令牌", "重置码"},
		"密码重置令牌使用密码学安全随机数（≥32 字节）；单次有效、短时效（≤15 分钟）；用后即焚；禁止从用户标识派生；重置流程不回显令牌。",
		"Issue password-reset tokens from a CSPRNG (≥32 bytes); single-use, short-lived (≤15 min), invalidated on use; never derive them from user identifiers; never echo the token in responses."},
	{"sql-injection",
		[]string{"sql injection", "sqli", "sql 注入", "union select", "blind sql"},
		"使用参数化查询（prepared statement）替代字符串拼接；对 ORM 的 raw query 同样绑定参数；最小权限数据库账号；输入校验白名单化。",
		"Use parameterized queries (prepared statements) instead of string concatenation; bind parameters even in ORM raw queries; least-privilege DB accounts; whitelist input validation."},
	{"xss",
		[]string{"xss", "cross-site scripting", "跨站脚本", "stored xss", "dom xss"},
		"输出编码（按上下文 HTML/JS/URL 编码）；启用 Content-Security-Policy；富文本使用成熟消毒库（DOMPurify 等）白名单过滤。",
		"Context-aware output encoding (HTML/JS/URL); enable Content-Security-Policy; sanitize rich text with a mature library (e.g. DOMPurify) using an allowlist."},
	{"path-traversal",
		[]string{"path traversal", "路径遍历", "directory traversal", "arbitrary file", "任意文件", "lfi", "file inclusion"},
		"文件访问限定白名单目录并规范化路径（filepath.Clean 后校验前缀）；禁止用户输入直接拼接文件路径；下载接口用 ID 映射而非文件名。",
		"Confine file access to allowlisted directories and canonicalize paths (validate prefix after filepath.Clean); never concatenate user input into file paths; map downloads by ID, not filename."},
	{"command-injection",
		[]string{"command injection", "命令注入", "rce", "remote code execution", "os command", "shell injection"},
		"避免拼接 shell 命令；必须执行外部命令时使用参数数组形式（不经过 shell 解释）；输入严格白名单校验；以最小权限运行服务。",
		"Avoid shell string concatenation; when external commands are required, pass arguments as arrays (no shell interpretation); strict allowlist validation; run services with least privilege."},
	{"ssrf",
		[]string{"ssrf", "server-side request forgery", "请求伪造"},
		"对外发起的 URL 请求实施目标白名单；解析后校验 IP 不落入内网段（防 DNS rebinding 需二次校验）；禁用不必要的协议（file://、gopher://）。",
		"Allowlist outbound URL targets; after resolution verify the IP is not in private ranges (re-check to defeat DNS rebinding); disable unnecessary schemes (file://, gopher://)."},
	{"race-condition",
		[]string{"race condition", "race", "竞态", "toctou", "double-spend", "double spend", "双花", "超发", "parallel claim", "concurrent"},
		"使用数据库事务 + 行级锁或原子 UPDATE（WHERE 带余量条件）消除检查-使用窗口；关键操作幂等化；库存/余额扣减用条件更新而非读-改-写。",
		"Eliminate check-then-use windows with transactions + row locks or atomic conditional UPDATEs; make critical operations idempotent; deduct stock/balance via conditional updates, not read-modify-write."},
	{"upload",
		[]string{"upload", "上传", "magic bytes", "webshell"},
		"校验文件真实类型（magic bytes）而非 Content-Type/扩展名；存储目录禁执行权限；文件名随机化；限制大小与频率。",
		"Validate real file type (magic bytes), not Content-Type/extension; store with no-execute permissions; randomize filenames; limit size and rate."},
	{"jwt",
		[]string{"jwt", "token forgery", "alg none", "algorithm confusion", "签名伪造"},
		"服务端固定校验 JWT 算法（拒绝 none/算法混淆）；使用足够强度的密钥并与 session 密钥分离；校验签名失败一律 401。",
		"Pin the JWT algorithm server-side (reject none / algorithm confusion); use a strong key separate from the session secret; return 401 on any signature failure."},
	{"session",
		[]string{"session fixation", "会话固定", "session id", "session cookie", "cookie flag", "httponly", "secure flag", "samesite", "session regeneration"},
		"登录成功后强制重新生成 session ID；cookie 设置 HttpOnly/Secure/SameSite；提供服务端注销使会话立即失效；会话超时与并发会话数按策略限制。",
		"Regenerate the session ID on successful login; set HttpOnly/Secure/SameSite on cookies; provide server-side logout that invalidates the session immediately; enforce session timeout and concurrent-session limits per policy."},
	{"info-disclosure",
		[]string{"information disclosure", "info-disclosure", "信息泄露", "泄露", "leak", "debug endpoint", "disclosure", "错误信息", "config leak", ".git", "stack trace", "sensitive data exposed"},
		"生产环境关闭 debug 端点与详细错误输出；统一错误页；配置文件/密钥不进入代码仓库与响应体；.git 等敏感目录禁止 Web 访问；响应中不返回超出业务需要的字段。",
		"Disable debug endpoints and verbose errors in production; use uniform error pages; keep configs/secrets out of repos and responses; block web access to sensitive dirs like .git; never return fields beyond business need."},
	{"csrf",
		[]string{"csrf", "cross-site request forgery"},
		"状态变更请求校验 CSRF token（SameSite cookie 可作纵深防御但非唯一手段）；敏感操作二次确认。",
		"Validate CSRF tokens on state-changing requests (SameSite cookies are defense-in-depth, not the only control); require re-confirmation for sensitive actions."},
	{"cors",
		[]string{"cors", "access-control-allow-origin"},
		"Access-Control-Allow-Origin 使用精确白名单而非 *；携带凭据的请求严禁通配来源；校验 Origin 而非仅 X-Forwarded 头。",
		"Use an exact allowlist for Access-Control-Allow-Origin, never *; never combine credentials with wildcard origins; validate Origin rather than trusting X-Forwarded headers."},
	{"rate-limiting",
		[]string{"rate limit", "rate-limit", "rate limiting", "no rate", "限流", "brute", "爆破", "x-forwarded-for", "credential stuffing", "enumeration", "lockout"},
		"限流以连接层真实 IP 为准（正确配置 trust proxy）；登录接口叠加账号级锁定与验证码；分布式限流存储；对枚举类接口统一响应防区分。",
		"Rate-limit by the true connection-layer IP (configure trust proxy correctly); add account-level lockout and CAPTCHA on login; use distributed rate-limit storage; uniform responses on enumeration-prone endpoints."},
	{"prototype-pollution",
		[]string{"prototype pollution", "原型污染"},
		"避免对用户输入 JSON 直接递归合并；使用 Map 或 Object.create(null)；升级含漏洞的依赖库。",
		"Avoid recursive merges of user-supplied JSON; use Map or Object.create(null); upgrade vulnerable dependencies."},
	{"numeric",
		[]string{"negative quantity", "negative amount", "负数", "precision", "精度", "舍入", "rounding", "fractional", "overflow", "decimal"},
		"数量/金额服务端校验下界（>0）与上界；金额用最小货币单位整数或 decimal 类型；舍入规则统一且服务端重算，不信任客户端数值。",
		"Validate lower (>0) and upper bounds server-side for quantities/amounts; store money as integer minor units or decimal; unify rounding and recompute server-side — never trust client values."},
	{"state-machine",
		[]string{"state machine", "out-of-order", "状态机", "lifecycle", "confirm receipt", "refund abuse", "double refund", "status jump"},
		"业务对象生命周期由服务端状态机强制（合法迁移表 + 前置校验），拒绝乱序/重复操作；关键迁移幂等；终态对象不可再变更；迁移留审计。",
		"Enforce object lifecycles with a server-side state machine (legal transition table + precondition checks); reject out-of-order/duplicate operations; make critical transitions idempotent; terminal states are immutable; audit transitions."},
	{"authz-header",
		[]string{"x-admin-context", "static header", "client-known header", "forgeable header", "role-gated", "admin api", "hidden admin"},
		"管理端鉴权不得依赖客户端可伪造的静态头/上下文：服务端会话校验真实角色；管理路由独立鉴权中间件；隐藏入口不等于访问控制；对管理面做显式授权测试。",
		"Never gate admin access on client-forgeable static headers/context: validate the real role from the server-side session; dedicated auth middleware for admin routes; hidden entries are not access control; explicitly authorization-test the admin surface."},
})

// remediation: 对症修复建议。阴性/待复核走专用分支, 其余按特异性首命中。
func remediation(f reportFinding, zh bool, L reportLabels) string {
	if f.Contradicted || isInconclusiveFinding(f) || (!f.Verified && (f.Corroborated == nil || !*f.Corroborated)) {
		return L.RemRetest
	}
	if isNegativeFinding(f) {
		return L.RemNone
	}
	// ★ worker 显式修复建议优先(执行面上下文更准); 已过脱敏管线。
	// 阴性/待复核分支在上面已短路 —— 未定论结论不开修复处方。
	if strings.TrimSpace(f.Remediation) != "" {
		return f.Remediation
	}
	text := strings.ToLower(f.Title + " " + f.Detail)
	for _, rl := range remediationRules {
		for _, re := range rl.res {
			if re.MatchString(text) {
				return zhLabel(zh, rl.zh, rl.en)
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

	if !zh && rd.Untranslated > 0 {
		w("> %s\n\n", untranslatedNote(rd.Untranslated))
	}

	// 1. 授权与范围
	w("---\n\n## 1. %s\n\n", L.SecAuthz)
	w("| | |\n|---|---|\n")
	w("| **%s** | %s |\n", L.TestTarget, strings.Join(rd.Scope, ", "))
	if rd.AuthzNote != "" {
		w("| **%s** | %s |\n", L.AuthzNoteL, mdEscape(rd.AuthzNote))
	} else {
		w("| **%s** | ⚠ %s |\n", L.AuthzNoteL, L.AuthzMissing)
	}
	if rd.AcknowledgedAt != nil {
		w("| **%s** | %s |\n", L.AuthzAcked, rd.AcknowledgedAt.Format(timeFmt))
	}
	w("\n")
	// ★ #199: 原始任务指令留档(审计可查, 不进摘要)。
	if rd.Goal != "" {
		w("**%s**%s\n\n```\n%s\n```\n\n",
			zhLabel(zh, "原始任务指令（审计留档）", "Original task instructions (audit record)"), colon(zh), rd.Goal)
	}

	// 2. 执行摘要(三分区口径; #199 人话叙事开头, 原始 goal 已在第 1 节留档)
	w("---\n\n## 2. %s\n\n", L.SecSummary)
	if narr := summaryNarrative(rd, zh); narr != "" {
		w("**%s**%s%s\n\n", L.SummaryAction, colon(zh), mdEscape(narr))
	}
	nConf, nNeg, nRev, nDis := len(rd.Confirmed), len(rd.Negative), len(rd.Review), len(rd.Dismissed)
	if zh {
		w("本次评估共记录 **%d 项发现**：确认漏洞 **%d**、阴性结论（已测未破）**%d**、待复核 **%d**、已驳回 **%d**。整体风险按确认漏洞定级。\n\n",
			len(rd.Findings), nConf, nNeg, nRev, nDis)
	} else {
		w("This assessment recorded **%d finding(s)**: **%d confirmed vulnerabilit(ies)**, **%d negative result(s)** (tested, not exploitable), **%d needing review**, **%d dismissed**. Overall risk is rated on confirmed vulnerabilities only.\n\n",
			len(rd.Findings), nConf, nNeg, nRev, nDis)
	}
	if nConf > 0 {
		parts := []string{}
		for _, sv := range sevOrder {
			if n := rd.ConfirmedSev[sv]; n > 0 {
				parts = append(parts, fmt.Sprintf("**%s %d**", strings.ToUpper(sv), n))
			}
		}
		w("%s: %s\n\n", L.ConfirmedL, strings.Join(parts, " / "))
	}
	// ★ contradicted 摘要级告警
	nContra := 0
	for _, f := range rd.Findings {
		if f.Contradicted {
			nContra++
		}
	}
	if nContra > 0 {
		w("> %s\n\n", strings.ReplaceAll(L.ContradictedAlert, "{n}", fmt.Sprintf("%d", nContra)))
	}
	w("| %s | %s |\n|---|---|\n", zhLabel(zh, "指标", "Metric"), zhLabel(zh, "数值", "Value"))
	w("| %s | %d |\n", zhLabel(zh, "规划轮数", "Planning rounds"), rd.Rounds)
	w("| %s | %d |\n", zhLabel(zh, "执行意图", "Executed intents"), rd.Intents)
	w("| %s | %d |\n", L.EgressLogged, rd.Traffic.Total)
	w("| %s | %d |\n", L.DeniedReq, rd.Traffic.Denied)
	w("| %s | %d |\n", L.HumanDecisions, len(rd.Approvals))
	w("| %s | %s |\n\n", zhLabel(zh, "LLM tokens 合计", "Total LLM tokens"), fmtTokens(rd.TotalTokens))
	if rd.Result != "" {
		// ★ #200: 终态机器口径中文化。
		w("**%s**%s%s\n\n", L.PlatformConclusion, colon(zh), localizeResult(rd.Result, zh))
	}

	// 3. 发现汇总(三分区)
	w("---\n\n## 3. %s\n\n", L.SecFindingsSum)
	if len(rd.Findings) == 0 {
		w("%s\n\n", L.NoFindings)
	} else {
		mdTable := func(title, note string, fs []reportFinding) {
			if len(fs) == 0 {
				return
			}
			w("### %s%s\n\n%s\n\n", title, paren(zh, fmt.Sprintf("%d", len(fs))), note)
			w("| %s | %s | %s | %s | %s |\n|---|---|---|---|---|\n",
				L.ColNo, L.ColSeverity, L.ColTitle, L.ColEvidence, L.ColStatus)
			for i, f := range fs {
				w("| %d | **%s** | %s | %s | %s |\n",
					i+1, strings.ToUpper(f.Severity), mdEscape(f.Title), trustShort(f, L), statusLabel(f.Status, L))
			}
			w("\n")
		}
		mdTable(L.ConfirmedL, L.ConfirmedNote, rd.Confirmed)
		mdTable(L.ReviewL, L.ReviewNote, rd.Review)
		mdTable(L.NegativeL, L.NegativeNote, rd.Negative)
		mdTable(L.DismissedL, L.DismissedNote, rd.Dismissed) // #204 人工驳回可审计
		w("> %s\n\n", L.EvidenceNote)
	}

	// 4. 发现详情(确认漏洞全量; 待复核全量; 阴性结论折叠为清单)
	w("---\n\n## 4. %s\n\n", L.SecFindingsDetail)
	mdDetail := func(prefix string, fs []reportFinding) {
		for i, f := range fs {
			w("### %s.%d [%s] %s\n\n", prefix, i+1, strings.ToUpper(f.Severity), f.Title)
			w("- **%s**: %s\n", L.ColSeverity, strings.ToUpper(f.Severity))
			w("- **%s**: %s\n", L.ColEvidence, trustLong(f, L))
			w("- **%s**: %s\n", L.ColStatus, statusLabel(f.Status, L))
			w("- **%s**: %s\n\n", L.DiscoveredAt, f.CreatedAt.Format("2006-01-02 15:04:05"))
			// ★ CWE/CVSS 专业标注(平台估计显式声明, 未知类别留白不编造)。
			if meta := proMetaLine(f, zh, L); meta != "" {
				w("%s\n\n", mdEscape(meta))
			}
			w("**%s**\n\n%s\n\n", L.Description, f.Detail)
			if f.Contradicted && f.ContradictionNote != "" {
				w("> ⚠ **%s**: %s\n\n", L.TrustContradicted, clipStr(f.ContradictionNote, 800))
			}
			if f.Evidence != "" {
				w("**%s**\n\n```\n%s\n```\n\n", L.Evidence, clipStr(f.Evidence, 4000))
			}
			if len(f.Provenance) > 0 {
				w("**%s**\n\n", L.ProvTitle)
				for _, p := range f.Provenance {
					w("- `%s %s` → %d · %s\n", p.Method, p.Path, p.Status, p.At.Format("01-02 15:04:05"))
				}
				w("\n")
			}
			w("**%s**\n\n%s\n\n---\n\n", L.Remediation, remediation(f, zh, L))
		}
	}
	w("### 4.A %s\n\n", L.ConfirmedL)
	if len(rd.Confirmed) == 0 {
		w("%s\n\n", L.NoFindings)
	}
	mdDetail("4.A", rd.Confirmed)
	if len(rd.Review) > 0 {
		w("### 4.B %s\n\n", L.ReviewL)
		mdDetail("4.B", rd.Review)
	}
	if len(rd.Negative) > 0 {
		w("### 4.C %s\n\n%s\n\n", L.NegativeL, L.NegativeNote)
		for i, f := range rd.Negative {
			w("%d. %s — %s\n", i+1, f.Title, trustShort(f, L))
		}
		w("\n")
	}

	// 5. 攻击面覆盖度
	w("## 5. %s\n\n", L.SecCoverage)
	cov := rd.Coverage
	if len(cov.Covered)+len(cov.Blocked)+len(cov.Unexplored)+len(cov.ZeroTrafficSurfaces)+len(cov.NotApplicable) == 0 {
		w("%s\n\n", L.CovNone)
	} else {
		w("| %s | %s |\n|---|---|\n", zhLabel(zh, "状态", "State"), zhLabel(zh, "维度", "Dimensions"))
		if len(cov.Covered) > 0 {
			w("| ✓ %s | %s |\n", L.CovCovered, strings.Join(cov.Covered, ", "))
		}
		if len(cov.Blocked) > 0 {
			w("| ✗ %s | %s |\n", L.CovBlocked, mdEscape(strings.Join(cov.Blocked, "; ")))
		}
		if len(cov.Unexplored) > 0 {
			w("| — %s | %s |\n", L.CovUnexplored, mdEscape(strings.Join(cov.Unexplored, "; ")))
		}
		if len(cov.ZeroTrafficSurfaces) > 0 {
			w("| ⚠ %s | %s |\n", L.CovZeroSurface, strings.Join(cov.ZeroTrafficSurfaces, ", "))
		}
		if len(cov.NotApplicable) > 0 {
			w("| ⊘ %s | %s |\n", L.CovNA, mdEscape(strings.Join(cov.NotApplicable, "; ")))
		}
		// ★ ADR-016 模块口径(与维度口径并列呈现)
		if len(cov.ModulesTouched) > 0 {
			w("| ✓ %s | %s |\n", L.CovModTouched, strings.Join(cov.ModulesTouched, ", "))
		}
		if len(cov.ModulesUntouched) > 0 {
			w("| — %s | %s |\n", L.CovModUntouched, strings.Join(cov.ModulesUntouched, ", "))
		}
		if len(cov.ModulesGap) > 0 {
			w("| ⚠ %s | %s |\n", L.CovModGap, strings.Join(cov.ModulesGap, ", "))
		}
		if cov.TestPlanCells > 0 {
			w("| ◔ %s | %d/%d |\n", L.CovPlan, cov.TestPlanTested, cov.TestPlanCells)
		}
		w("\n> %s\n\n", L.CovNote)
		if len(cov.NotApplicable) > 0 {
			w("> %s\n\n", L.CovNANote)
		}
		if len(cov.ModulesTouched)+len(cov.ModulesUntouched)+len(cov.ModulesGap) > 0 {
			w("> %s\n\n", L.CovModNote)
		}
	}

	// 6. 资产清单
	w("## 6. %s\n\n", L.SecAssets)
	if rd.Redacted {
		w("> %s\n\n", L.RedactNote)
	}
	if len(rd.Assets) == 0 {
		w("—\n\n")
	} else {
		byKind, kinds := groupAssets(rd)
		for _, k := range kinds {
			w("### %s%s\n\n", kindLabel(k, L), paren(zh, fmt.Sprintf("%d", len(byKind[k]))))
			for _, a := range byKind[k] {
				if sum := assetMetaSummary(a, L); sum != "" {
					w("- `%s` — %s\n", a.Value, mdEscape(sum))
				} else {
					w("- `%s`\n", a.Value)
				}
			}
			w("\n")
		}
	}

	// 7. 资源消耗
	w("## 7. %s\n\n", L.SecCost)
	if len(rd.Usage) == 0 {
		w("%s\n\n", L.CostNone)
	} else {
		w("| %s | %s | %s | %s | %s |\n|---|---|---|---|---|\n", L.CostRole, L.CostPrompt, L.CostCompletion, L.CostCached, L.CostCalls)
		for _, u := range rd.Usage {
			w("| %s | %s | %s | %s | %d |\n", u.Role, fmtTokens(u.Prompt), fmtTokens(u.Completion), fmtTokens(u.Cached), u.Calls)
		}
		w("| **%s** | | **%s** | | |\n\n%s\n\n", L.CostTotal, fmtTokens(rd.TotalTokens), L.CostCachedNote)
	}

	w("## 8. %s\n\n", L.SecMethod)
	if zh {
		w("本次评估由 Mr.Right 平台自主执行，流程如下：\n\n")
	} else {
		w("This assessment was executed autonomously by the Mr.Right platform:\n\n")
	}
	w("1. **%s**%s%s%s\n", L.MethodPlan, colon(zh), L.MethodPlanD, semic(zh))
	w("2. **%s**%s%s%s\n", L.MethodExec, colon(zh), L.MethodExecD, semic(zh))
	w("3. **%s**%s%s%s%s\n", L.MethodEgress, colon(zh), L.MethodEgressD, paren(zh, strings.Join(rd.Scope, ", ")), semic(zh))
	w("4. **%s**%s%s%s\n", L.MethodHuman, colon(zh), L.MethodHumanD, semic(zh))
	w("5. **%s**%s%s%s\n", L.MethodEvidence, colon(zh), L.MethodEvidenceD, semic(zh))
	w("6. **%s**%s%s%s\n\n", L.MethodTrail, colon(zh), L.MethodTrailD, zhLabel(zh, "。", "."))

	w("## 9. %s\n\n", L.SecAudit)
	w("### 9.1 %s\n\n", L.AuditTraffic)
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
		w("%s%s\n\n", zhLabel(zh, "拦截原因分布", "Denial reasons"), colon(zh))
		for rsn, n := range rd.Traffic.DenyReason {
			w("- %s × %d\n", mdEscape(rsn), n)
		}
		w("\n")
	}
	w("### 9.2 %s\n\n", L.AuditApprovals)
	if len(rd.Approvals) == 0 {
		w("%s\n\n", L.NoApprovals)
	} else {
		w("| %s | %s | %s | %s | %s |\n|---|---|---|---|---|\n",
			L.ColTime, L.ColCommand, L.ColRule, L.ColDecision, L.ColDecider)
		for _, a := range rd.Approvals {
			w("| %s | `%s` | %s | %s | %s |\n",
				a.Created.Format("01-02 15:04"), mdEscape(clipStr(a.Command, 160)), mdEscape(ruleLabel(a.Rule, L)),
				statusLabel(a.Status, L), deciderLabel(a.Decided, L))
		}
		w("\n")
	}

	w("## 10. %s\n\n", L.SecDisclaimer)
	for i, d := range L.DispItems {
		scopeNote := ""
		if i == 1 {
			scopeNote = paren(zh, strings.Join(rd.Scope, ", "))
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
.report-cover{border-bottom:3px solid var(--acc);padding-bottom:20px;margin-bottom:8px}
.cover-class{display:inline-block;margin:10px 0 2px;padding:3px 12px;border:1px solid var(--crit);
color:var(--crit);border-radius:4px;font-size:11.5px;font-weight:700;letter-spacing:1px}
.toc{background:var(--soft);border:1px solid var(--bd);border-radius:8px;padding:14px 22px;margin:18px 0;font-size:13px}
.toc ol{margin:8px 0 2px 20px;columns:2;column-gap:32px}
.toc li{margin:3px 0}
.toc a{color:var(--acc);text-decoration:none}
.toc a:hover{text-decoration:underline}
.goal-appendix{margin:12px 0;font-size:13px}
.goal-appendix summary{cursor:pointer;color:var(--mut)}
.cat-hint{display:inline-block;margin-left:8px;padding:1px 8px;border-radius:10px;font-size:11px;
background:#ddf4ff;color:#0969da;border:1px solid #0969da44;white-space:nowrap}
@media print{
  body{background:#fff}
  .page{box-shadow:none;margin:0;max-width:none;padding:24px 32px;border-radius:0}
  .toolbar{display:none}
  h2{break-after:avoid}
  .toc{break-inside:avoid}
  .goal-appendix{display:none}
  a{color:inherit;text-decoration:none}
}
</style></head><body>
<div class="toolbar"><button onclick="window.print()">🖨 %s</button></div>
<div class="page">
<div class="brandbar">%s
  <div><div class="nm">Mr<span class="dot">.</span><b>Right</b></div>
  <div class="tg">Autonomous Pentest Verification</div></div>
</div>
`, lang, e(L.DocTitle), e(rd.Title), zhLabel(zh, "打印 / 存为 PDF", "Print / Save as PDF"), brandMarkSVG)

	// 封面(#202): 报告编号/密级/日期 + 目录锚点, 客户交付物形式要素。
	w(`<div class="report-cover">
<h1>%s</h1>
<div class="sub">%s</div>
<div class="cover-class">%s</div>
<div class="meta">
<div><b>%s</b><code>%s</code></div>
<div><b>%s</b><code>%s</code></div>
<div><b>%s</b>%s</div>
<div><b>%s</b>%s</div>
<div><b>%s</b>%s</div>
<div><b>%s</b>%s</div>
<div><b>%s</b>%s</div>
<div style="grid-column:1/-1"><b>%s</b>Mr.Right · %s</div>
</div>
</div>`,
		e(L.ReportTitle), e(rd.Title),
		zhLabel(zh, "机密 · 仅限授权接收方", "CONFIDENTIAL · authorized recipients only"),
		e(zhLabel(zh, "报告编号", "Report no.")), e(reportNumber(rd)),
		e(L.TaskID), e(rd.TaskID),
		e(L.TaskStatus), e(statusLabel(rd.Status, L)),
		e(L.TestTarget), e(strings.Join(rd.Scope, ", ")),
		e(L.GenTime), rd.Generated.Format(timeFmt),
		e(L.StartTime), rd.CreatedAt.Format(timeFmt),
		e(L.EndTime), rd.UpdatedAt.Format(timeFmt),
		e(L.GenBy), e(L.Tagline))

	// 目录(#202): 锚点与章节 id 一一对应。
	sections := []string{L.SecAuthz, L.SecSummary, L.SecFindingsSum, L.SecFindingsDetail,
		L.SecCoverage, L.SecAssets, L.SecCost, L.SecMethod, L.SecAudit, L.SecDisclaimer}
	w(`<div class="toc"><b>%s</b><ol>`, zhLabel(zh, "目录", "Contents"))
	for i, s := range sections {
		w(`<li><a href="#sec-%d">%s</a></li>`, i+1, e(s))
	}
	w(`</ol></div>`)

	if !zh && rd.Untranslated > 0 {
		w(`<div class="note" style="background:#ffebe9;border-color:#cf222e66;color:#b91c1c">%s</div>`, e(untranslatedNote(rd.Untranslated)))
	}

	// 1. 授权与范围
	w(`<h2 id="sec-1">1. %s</h2>
<div class="meta">
<div><b>%s</b>%s</div>
<div><b>%s</b>%s</div>`,
		e(L.SecAuthz),
		e(L.TestTarget), e(strings.Join(rd.Scope, ", ")),
		e(L.AuthzNoteL), func() string {
			if rd.AuthzNote != "" {
				return e(rd.AuthzNote)
			}
			return `<span style="color:#bc4c00">⚠ ` + e(L.AuthzMissing) + `</span>`
		}())
	if rd.AcknowledgedAt != nil {
		w(`<div><b>%s</b>%s</div>`, e(L.AuthzAcked), rd.AcknowledgedAt.Format(timeFmt))
	}
	w(`</div>`)
	// ★ #199: 原始任务指令(goal)折叠进授权与范围 —— 完整可审计, 不前置污染摘要。
	if rd.Goal != "" {
		w(`<details class="goal-appendix"><summary>%s</summary><pre>%s</pre></details>`,
			e(zhLabel(zh, "原始任务指令（审计留档，点击展开）", "Original task instructions (audit record, click to expand)")),
			e(rd.Goal))
	}

	// 2. 执行摘要(分区口径: KPI 只计确认漏洞; #199 人话叙事开头; #204 驳回计数对账)
	nConf, nNeg, nRev, nDis := len(rd.Confirmed), len(rd.Negative), len(rd.Review), len(rd.Dismissed)
	w(`<h2 id="sec-2">2. %s</h2>`, e(L.SecSummary))
	if narr := summaryNarrative(rd, zh); narr != "" {
		w(`<div class="note" style="background:#ddf4ff;border-color:#0969da55"><b>%s%s</b>%s</div>`,
			e(L.SummaryAction), colon(zh), e(narr))
	}
	w(`<div class="kpis">
<div class="kpi"><div class="v" style="color:%s">%s</div><div class="l">%s</div></div>
<div class="kpi"><div class="v">%d</div><div class="l">%s</div></div>
<div class="kpi"><div class="v" style="color:var(--crit)">%d</div><div class="l">%s</div></div>
<div class="kpi"><div class="v">%d</div><div class="l">%s</div></div>
<div class="kpi"><div class="v">%d</div><div class="l">%s</div></div>
</div>`,
		riskColor, e(riskLabel), e(L.RiskLevel),
		nConf, e(L.ConfirmedL),
		rd.ConfirmedSev["critical"]+rd.ConfirmedSev["high"], e(L.CritHigh),
		nRev, e(L.ReviewL),
		rd.Traffic.Total, e(L.EgressLogged))
	if zh {
		w(`<p class="sub">共记录 %d 项发现：确认漏洞 %d · 阴性结论（已测未破）%d · 待复核 %d · 已驳回 %d · LLM tokens %s</p>`,
			total, nConf, nNeg, nRev, nDis, fmtTokens(rd.TotalTokens))
	} else {
		w(`<p class="sub">%d findings recorded: %d confirmed · %d negative (tested, not exploitable) · %d needs review · %d dismissed · %s LLM tokens</p>`,
			total, nConf, nNeg, nRev, nDis, fmtTokens(rd.TotalTokens))
	}
	// ★ contradicted 摘要级告警
	nContra := 0
	for _, f := range rd.Findings {
		if f.Contradicted {
			nContra++
		}
	}
	if nContra > 0 {
		w(`<div class="note" style="background:#ffebe9;border-color:#cf222e66;color:#b91c1c"><b>%s</b></div>`,
			e(strings.ReplaceAll(L.ContradictedAlert, "{n}", fmt.Sprintf("%d", nContra))))
	}

	if nConf > 0 {
		w(`<p style="margin-top:14px"><b>%s%s%s</b></p><div style="display:flex;height:26px;border-radius:6px;overflow:hidden;border:1px solid var(--bd)">`,
			e(L.SevDistribution), e(paren(zh, L.ConfirmedL)), colon(zh))
		colors := map[string]string{"critical": "#cf222e", "high": "#bc4c00", "medium": "#9a6700", "low": "#0969da", "info": "#8c959f"}
		for _, sv := range sevOrder {
			n := rd.ConfirmedSev[sv]
			if n == 0 {
				continue
			}
			pct := float64(n) / float64(nConf) * 100
			w(`<div style="width:%.2f%%;background:%s;color:#fff;font-size:11px;font-weight:700;display:flex;align-items:center;justify-content:center" title="%s: %d">%.0f%%</div>`,
				pct, colors[sv], sv, n, pct)
		}
		w(`</div>`)
		var legend strings.Builder
		for _, sv := range sevOrder {
			if n := rd.ConfirmedSev[sv]; n > 0 {
				fmt.Fprintf(&legend, `<span class="badge b-%s" style="margin:8px 6px 0 0">%s × %d</span>`, sv, strings.ToUpper(sv), n)
			}
		}
		w(`<div>%s</div>`, legend.String())
	}
	if rd.Result != "" {
		// ★ #200: 终态机器口径中文化(未知口径原样保留)。
		w(`<div class="note"><b>%s%s</b>%s</div>`, e(L.PlatformConclusion), colon(zh), e(localizeResult(rd.Result, zh)))
	}

	hosts := sortedHosts(rd)

	// 3. 发现汇总(三分区)
	w(`<h2 id="sec-3">3. %s</h2>`, e(L.SecFindingsSum))
	if total == 0 {
		w(`<p>%s</p>`, e(L.NoFindings))
	} else {
		htmlTable := func(title, note string, fs []reportFinding) {
			if len(fs) == 0 {
				return
			}
			w(`<h3>%s%s</h3><p class="sub">%s</p>`, e(title), e(paren(zh, fmt.Sprintf("%d", len(fs)))), e(note))
			w(`<table><tr><th style="width:36px">%s</th><th style="width:90px">%s</th><th>%s</th><th style="width:130px">%s</th><th style="width:80px">%s</th></tr>`,
				e(L.ColNo), e(L.ColSeverity), e(L.ColTitle), e(L.ColEvidence), e(L.ColStatus))
			for i, f := range fs {
				cls, label := "trust warn", L.TrustUnverified
				switch trustKey(f) {
				case "contradicted":
					cls, label = "trust err", trustShort(f, L)
				case "corroborated", "executor":
					cls, label = "trust ok", trustShort(f, L)
				}
				w(`<tr><td>%d</td><td><span class="badge b-%s">%s</span></td><td>%s%s</td><td><span class="%s">%s</span></td><td>%s</td></tr>`,
					i+1, e(strings.ToLower(f.Severity)), e(strings.ToUpper(f.Severity)), e(f.Title), titleHintHTML(f.Title, zh), cls, e(label), e(statusLabel(f.Status, L)))
			}
			w(`</table>`)
		}
		htmlTable(L.ConfirmedL, L.ConfirmedNote, rd.Confirmed)
		htmlTable(L.ReviewL, L.ReviewNote, rd.Review)
		htmlTable(L.NegativeL, L.NegativeNote, rd.Negative)
		htmlTable(L.DismissedL, L.DismissedNote, rd.Dismissed) // #204 人工驳回可审计
		w(`<p class="sub">%s</p>`, e(L.EvidenceNote))
	}

	// 4. 详情(确认漏洞 + 待复核全量; 阴性结论折叠清单)
	w(`<h2 id="sec-4">4. %s</h2>`, e(L.SecFindingsDetail))
	htmlDetail := func(prefix string, fs []reportFinding) {
		for i, f := range fs {
			cls, label := "trust warn", L.TrustUnverifiedLong
			switch trustKey(f) {
			case "contradicted":
				cls, label = "trust err", trustLong(f, L)
			case "corroborated", "executor":
				cls, label = "trust ok", trustLong(f, L)
			}
			w(`<div class="finding">
<div class="head"><span class="badge b-%s">%s</span><h3>%s.%d %s</h3><span class="%s">%s</span></div>
<p class="sub">%s%s%s · %s%s%s</p>
<p><b>%s</b></p><p>%s</p>`,
				e(strings.ToLower(f.Severity)), e(strings.ToUpper(f.Severity)), prefix, i+1, e(f.Title)+titleHintHTML(f.Title, zh), cls, e(label),
				e(L.ColStatus), colon(zh), e(statusLabel(f.Status, L)), e(L.DiscoveredAt), colon(zh), f.CreatedAt.Format("2006-01-02 15:04:05"),
				e(L.Description), nl2br(e(f.Detail)))
			// ★ CWE/CVSS 专业标注行(含来源声明; 未知类别留白)
			if meta := proMetaLine(f, zh, L); meta != "" {
				w(`<p class="sub"><code>%s</code></p>`, e(meta))
			}
			if f.Contradicted && f.ContradictionNote != "" {
				w(`<p class="sub" style="color:#b91c1c"><b>⚠ %s</b>: %s</p>`, e(L.TrustContradicted), e(clipStr(f.ContradictionNote, 800)))
			}
			if f.Evidence != "" {
				w(`<p><b>%s</b></p><pre>%s</pre>`, e(L.Evidence), e(clipStr(f.Evidence, 6000)))
			}
			if len(f.Provenance) > 0 {
				w(`<p><b>%s</b></p><table><tr><th>%s</th><th style="width:70px">HTTP</th><th style="width:120px">%s</th></tr>`,
					e(L.ProvTitle), e(L.HostCol), e(L.ColTime))
				for _, p := range f.Provenance {
					w(`<tr><td><code>%s %s</code></td><td>%d</td><td>%s</td></tr>`,
						e(p.Method), e(p.Path), p.Status, p.At.Format("01-02 15:04:05"))
				}
				w(`</table><p class="sub">%s</p>`, e(L.ProvNote))
			}
			w(`<div class="remediation"><b>%s%s</b>%s</div></div>`, e(L.Remediation), colon(zh), e(remediation(f, zh, L)))
		}
	}
	w(`<h3>4.A %s</h3>`, e(L.ConfirmedL))
	if len(rd.Confirmed) == 0 {
		w(`<p>%s</p>`, e(L.NoFindings))
	}
	htmlDetail("4.A", rd.Confirmed)
	if len(rd.Review) > 0 {
		w(`<h3>4.B %s</h3><p class="sub">%s</p>`, e(L.ReviewL), e(L.ReviewNote))
		htmlDetail("4.B", rd.Review)
	}
	if len(rd.Negative) > 0 {
		w(`<h3>4.C %s</h3><p class="sub">%s</p><table><tr><th style="width:36px">%s</th><th>%s</th><th style="width:130px">%s</th></tr>`,
			e(L.NegativeL), e(L.NegativeNote), e(L.ColNo), e(L.ColTitle), e(L.ColEvidence))
		for i, f := range rd.Negative {
			w(`<tr><td>%d</td><td>%s</td><td><span class="trust">%s</span></td></tr>`, i+1, e(f.Title), e(trustShort(f, L)))
		}
		w(`</table>`)
	}

	// 5. 攻击面覆盖度
	w(`<h2 id="sec-5">5. %s</h2>`, e(L.SecCoverage))
	cov := rd.Coverage
	if len(cov.Covered)+len(cov.Blocked)+len(cov.Unexplored)+len(cov.ZeroTrafficSurfaces)+len(cov.NotApplicable) == 0 {
		w(`<p class="sub">%s</p>`, e(L.CovNone))
	} else {
		w(`<table><tr><th style="width:170px">%s</th><th>%s</th></tr>`,
			zhLabel(zh, "状态", "State"), zhLabel(zh, "维度", "Dimensions"))
		if len(cov.Covered) > 0 {
			w(`<tr><td><span class="trust ok">✓ %s</span></td><td>%s</td></tr>`, e(L.CovCovered), e(strings.Join(cov.Covered, ", ")))
		}
		if len(cov.Blocked) > 0 {
			w(`<tr><td><span class="trust warn">✗ %s</span></td><td class="sub">%s</td></tr>`, e(L.CovBlocked), e(strings.Join(cov.Blocked, "; ")))
		}
		if len(cov.Unexplored) > 0 {
			w(`<tr><td><span class="trust">— %s</span></td><td class="sub">%s</td></tr>`, e(L.CovUnexplored), e(strings.Join(cov.Unexplored, "; ")))
		}
		if len(cov.ZeroTrafficSurfaces) > 0 {
			w(`<tr><td><span class="trust err">⚠ %s</span></td><td><code>%s</code></td></tr>`, e(L.CovZeroSurface), e(strings.Join(cov.ZeroTrafficSurfaces, "</code> <code>")))
		}
		if len(cov.NotApplicable) > 0 {
			w(`<tr><td><span class="trust">⊘ %s</span></td><td class="sub">%s</td></tr>`, e(L.CovNA), e(strings.Join(cov.NotApplicable, "; ")))
		}
		// ★ ADR-016 模块口径(与维度口径并列呈现)
		if len(cov.ModulesTouched) > 0 {
			w(`<tr><td><span class="trust ok">✓ %s</span></td><td>%s</td></tr>`, e(L.CovModTouched), e(strings.Join(cov.ModulesTouched, ", ")))
		}
		if len(cov.ModulesUntouched) > 0 {
			w(`<tr><td><span class="trust">— %s</span></td><td class="sub">%s</td></tr>`, e(L.CovModUntouched), e(strings.Join(cov.ModulesUntouched, ", ")))
		}
		if len(cov.ModulesGap) > 0 {
			w(`<tr><td><span class="trust warn">⚠ %s</span></td><td class="sub">%s</td></tr>`, e(L.CovModGap), e(strings.Join(cov.ModulesGap, ", ")))
		}
		if cov.TestPlanCells > 0 {
			w(`<tr><td><span class="trust">◔ %s</span></td><td>%d/%d</td></tr>`, e(L.CovPlan), cov.TestPlanTested, cov.TestPlanCells)
		}
		w(`</table><p class="sub">%s</p>`, e(L.CovNote))
		if len(cov.NotApplicable) > 0 {
			w(`<p class="sub">%s</p>`, e(L.CovNANote))
		}
		if len(cov.ModulesTouched)+len(cov.ModulesUntouched)+len(cov.ModulesGap) > 0 {
			w(`<p class="sub">%s</p>`, e(L.CovModNote))
		}
	}

	// 6. 资产
	w(`<h2 id="sec-6">6. %s</h2>`, e(L.SecAssets))
	if rd.Redacted {
		w(`<p class="sub">%s</p>`, e(L.RedactNote))
	}
	if len(rd.Assets) == 0 {
		w(`<p>—</p>`)
	} else {
		byKind, kinds := groupAssets(rd)
		w(`<table><tr><th style="width:140px">%s</th><th style="width:70px">%s</th><th>%s</th></tr>`,
			zhLabel(zh, "类型", "Kind"), zhLabel(zh, "数量", "Count"), zhLabel(zh, "明细", "Items"))
		for _, k := range kinds {
			items := make([]string, 0, len(byKind[k]))
			for _, a := range byKind[k] {
				if sum := assetMetaSummary(a, L); sum != "" {
					items = append(items, "<code>"+e(a.Value)+"</code> <span class='sub'>"+e(sum)+"</span>")
				} else {
					items = append(items, "<code>"+e(a.Value)+"</code>")
				}
			}
			w(`<tr><td><b>%s</b></td><td>%d</td><td>%s</td></tr>`, e(kindLabel(k, L)), len(byKind[k]), strings.Join(items, "<br>"))
		}
		w(`</table>`)
	}

	// 7. 资源消耗
	w(`<h2 id="sec-7">7. %s</h2>`, e(L.SecCost))
	if len(rd.Usage) == 0 {
		w(`<p class="sub">%s</p>`, e(L.CostNone))
	} else {
		w(`<table><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th style="width:90px">%s</th></tr>`,
			e(L.CostRole), e(L.CostPrompt), e(L.CostCompletion), e(L.CostCached), e(L.CostCalls))
		for _, u := range rd.Usage {
			w(`<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%d</td></tr>`,
				e(u.Role), fmtTokens(u.Prompt), fmtTokens(u.Completion), fmtTokens(u.Cached), u.Calls)
		}
		w(`<tr><td><b>%s</b></td><td colspan="2"><b>%s</b></td><td></td><td></td></tr></table>`, e(L.CostTotal), fmtTokens(rd.TotalTokens))
		w(`<p class="sub">%s</p>`, e(L.CostCachedNote))
	}

	// 8. 方法论
	w(`<h2 id="sec-8">8. %s</h2>
<p>%s</p>
<table>
<tr><th style="width:150px">%s</th><th>%s</th></tr>
<tr><td>%s</td><td>%s</td></tr>
<tr><td>%s</td><td>%s</td></tr>
<tr><td>%s</td><td>%s%s</td></tr>
<tr><td>%s</td><td>%s</td></tr>
<tr><td>%s</td><td>%s</td></tr>
<tr><td>%s</td><td>%s</td></tr>
</table>`,
		e(L.SecMethod),
		zhLabel(zh, "本次评估由 Mr.Right 平台自主执行：", "This assessment was executed autonomously by the Mr.Right platform:"),
		zhLabel(zh, "环节", "Stage"), zhLabel(zh, "说明", "Description"),
		e(L.MethodPlan), e(L.MethodPlanD),
		e(L.MethodExec), e(L.MethodExecD),
		e(L.MethodEgress), e(L.MethodEgressD), e(paren(zh, strings.Join(rd.Scope, ", "))),
		e(L.MethodHuman), e(L.MethodHumanD),
		e(L.MethodEvidence), e(L.MethodEvidenceD),
		e(L.MethodTrail), e(L.MethodTrailD))

	// 9. 审计
	w(`<h2 id="sec-9">9. %s</h2>
<h3>9.1 %s%s</h3>
<table><tr><th>%s</th><th style="width:100px">%s</th></tr>`,
		e(L.SecAudit), e(L.AuditTraffic),
		e(paren(zh, fmt.Sprintf("%s %d%s%s %d", L.TotalReq, rd.Traffic.Total, commaz(zh), L.DeniedReq, rd.Traffic.Denied))),
		e(L.HostCol), e(L.ReqCount))
	for _, h := range hosts {
		w(`<tr><td><code>%s</code></td><td>%d</td></tr>`, e(h), rd.Traffic.Hosts[h])
	}
	w(`</table>`)
	w(`<h3>9.2 %s%s</h3>`, e(L.AuditApprovals), e(paren(zh, fmt.Sprintf("%d", len(rd.Approvals)))))
	if len(rd.Approvals) == 0 {
		w(`<p class="sub">%s</p>`, e(L.NoApprovals))
	} else {
		w(`<table><tr><th style="width:110px">%s</th><th>%s</th><th style="width:180px">%s</th><th style="width:100px">%s</th><th style="width:130px">%s</th></tr>`,
			e(L.ColTime), e(L.ColCommand), e(L.ColRule), e(L.ColDecision), e(L.ColDecider))
		for _, a := range rd.Approvals {
			badgeCls := "b-info"
			if a.Status == "approved" {
				badgeCls = "b-low"
			} else if a.Status == "denied" {
				badgeCls = "b-critical"
			}
			w(`<tr><td>%s</td><td><code>%s</code></td><td>%s</td><td><span class="badge %s">%s</span></td><td>%s</td></tr>`,
				a.Created.Format("01-02 15:04"), e(clipStr(a.Command, 160)), e(ruleLabel(a.Rule, L)), badgeCls, e(statusLabel(a.Status, L)), e(deciderLabel(a.Decided, L)))
		}
		w(`</table>`)
	}

	// 10. 免责
	w(`<div class="disclaimer"><h2 id="sec-10" style="border:0;margin-top:0">10. %s</h2><ul>`, e(L.SecDisclaimer))
	for i, d := range L.DispItems {
		scopeNote := ""
		if i == 1 {
			scopeNote = e(paren(zh, strings.Join(rd.Scope, ", ")))
		}
		w(`<li>%s%s</li>`, e(d), scopeNote)
	}
	// ★ 单一 .page 容器(旧实现开了两个只闭一个, 打印分页行为不可控)。
	w(`</ul></div></div></body></html>`)

	return sb.String()
}

func nl2br(s string) string { return strings.ReplaceAll(s, "\n", "<br>") }
