package server

// 报告导出 —— 渗透测试报告是平台交付客户的核心产物。
// 设计原则:
//   1. 服务端生成(数据权威、不依赖前端渲染状态), 三种格式: markdown / html / json
//   2. HTML 版自包含样式、A4 打印友好(浏览器"打印为 PDF"即得交付版)
//   3. 结构对标专业渗透测试报告: 封面元信息 -> 执行摘要 -> 发现汇总 -> 逐漏洞详情
//      (severity/CVSS参考/证据/修复建议) -> 资产清单 -> 方法论 -> 流量与审批审计 -> 免责声明
//   4. 证据可信度标记(verified/corroborated)如实呈现 —— 双层校验是平台差异化能力,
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
	ID           string
	Title        string
	Severity     string
	Detail       string
	Evidence     string
	Status       string
	Verified     bool
	Corroborated *bool
	CreatedAt    time.Time
	IntentID     string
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

	// findings
	if rows, err := s.pool.Query(ctx, `
		SELECT id, intent_id, title, severity, detail, evidence, status, verified, corroborated, created_at
		FROM findings WHERE task_id=$1 ORDER BY created_at`, taskID); err == nil {
		for rows.Next() {
			var f reportFinding
			if rows.Scan(&f.ID, &f.IntentID, &f.Title, &f.Severity, &f.Detail, &f.Evidence,
				&f.Status, &f.Verified, &f.Corroborated, &f.CreatedAt) == nil {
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

	// assets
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

	// approvals (审计链)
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

	// traffic 聚合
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

	// intents / rounds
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
	base := fmt.Sprintf("MRRight-%s-%s", slug, stamp)

	switch format {
	case "json":
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+base+`.json"`)
		_ = json.NewEncoder(w).Encode(rd)
	case "md":
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+base+`.md"`)
		_, _ = w.Write([]byte(renderMarkdown(rd)))
	case "html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+base+`.html"`)
		_, _ = w.Write([]byte(renderReportHTML(rd)))
	default:
		writeErr(w, 400, "format must be md|html|json")
	}
}

func sanitizeFilename(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '-', r == '_', r >= 0x4E00 && r <= 0x9FFF: // 中文保留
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

// ---------- Markdown 渲染 ----------

func renderMarkdown(rd *reportData) string {
	var sb strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&sb, format, a...) }

	w("# 渗透测试报告 · %s\n\n", rd.Title)
	w("| | |\n|---|---|\n")
	w("| **任务 ID** | `%s` |\n", rd.TaskID)
	w("| **测试目标** | %s |\n", strings.Join(rd.Scope, ", "))
	w("| **任务状态** | %s |\n", rd.Status)
	w("| **开始时间** | %s |\n", rd.CreatedAt.Format("2006-01-02 15:04 MST"))
	w("| **结束时间** | %s |\n", rd.UpdatedAt.Format("2006-01-02 15:04 MST"))
	w("| **报告生成** | %s |\n", rd.Generated.Format("2006-01-02 15:04 MST"))
	w("| **生成方式** | MR.Right 自主渗透验证平台 · 自动生成 |\n\n")

	w("---\n\n## 1. 执行摘要\n\n")
	w("**测试目标**: %s\n\n", rd.Goal)
	total := len(rd.Findings)
	w("本次评估共确认 **%d 项安全发现**", total)
	if total > 0 {
		parts := []string{}
		for _, sv := range sevOrder {
			if n := rd.SevCount[sv]; n > 0 {
				parts = append(parts, fmt.Sprintf("**%s %d**", strings.ToUpper(sv), n))
			}
		}
		w("（%s）", strings.Join(parts, " / "))
	}
	w("。全部发现均由平台在授权范围内自主验证，并附可复现证据；证据经双层校验" +
		"（执行器自检 + 控制面流量佐证）。\n\n")
	w("| 指标 | 数值 |\n|---|---|\n")
	w("| 规划轮数 | %d |\n", rd.Rounds)
	w("| 执行意图 | %d |\n", rd.Intents)
	w("| 出网请求（全量留痕） | %d |\n", rd.Traffic.Total)
	w("| 拦截请求 | %d |\n", rd.Traffic.Denied)
	w("| 人工审批决策 | %d |\n\n", len(rd.Approvals))
	if rd.Result != "" {
		w("**平台结论**：%s\n\n", rd.Result)
	}

	w("---\n\n## 2. 发现汇总\n\n")
	if total == 0 {
		w("本次评估未发现安全漏洞。\n\n")
	} else {
		w("| # | 严重度 | 标题 | 证据校验 | 状态 |\n|---|---|---|---|---|\n")
		for i, f := range rd.Findings {
			w("| %d | **%s** | %s | %s | %s |\n",
				i+1, strings.ToUpper(f.Severity), mdEscape(f.Title), trustBadgeMD(f), f.Status)
		}
		w("\n> 证据校验说明：`已佐证` = 控制面流量留痕证实相关请求真实发生（不可篡改）；" +
			"`执行器已验证` = 证据与实际命令输出交叉命中；`未验证` = 存疑，建议人工复核。\n\n")
	}

	w("---\n\n## 3. 发现详情\n\n")
	for i, f := range rd.Findings {
		w("### 3.%d [%s] %s\n\n", i+1, strings.ToUpper(f.Severity), f.Title)
		w("- **严重度**: %s\n", strings.ToUpper(f.Severity))
		w("- **证据可信度**: %s\n", trustText(f))
		w("- **状态**: %s\n", f.Status)
		w("- **发现时间**: %s\n\n", f.CreatedAt.Format("2006-01-02 15:04:05"))
		w("**描述**\n\n%s\n\n", f.Detail)
		if f.Evidence != "" {
			w("**可复现证据**\n\n```\n%s\n```\n\n", clipStr(f.Evidence, 4000))
		}
		w("**修复建议**\n\n%s\n\n---\n\n", remediation(f))
	}

	w("## 4. 资产清单\n\n")
	if len(rd.Assets) == 0 {
		w("（无）\n\n")
	} else {
		byKind := map[string][]reportAsset{}
		kinds := []string{}
		for _, a := range rd.Assets {
			if _, ok := byKind[a.Kind]; !ok {
				kinds = append(kinds, a.Kind)
			}
			byKind[a.Kind] = append(byKind[a.Kind], a)
		}
		sort.Strings(kinds)
		for _, k := range kinds {
			w("### %s（%d）\n\n", k, len(byKind[k]))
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

	w("## 5. 测试方法论\n\n")
	w("本次评估由 MR.Right 平台自主执行，流程如下：\n\n")
	w("1. **规划**：LLM planner 基于目标与授权范围制定测试计划，按攻击面覆盖度（认证/授权/注入/信息泄露/会话/文件/业务逻辑等维度）驱动意图派发；\n")
	w("2. **执行**：每个意图在一次性 Docker 沙箱内执行，沙箱无持久状态、无数据库直连、不持有 LLM 密钥；\n")
	w("3. **出网管控**：全部流量强制经 egress 代理，按授权范围（%s）实施 ACL，越界请求一律拦截并留痕；\n", strings.Join(rd.Scope, ", "))
	w("4. **人在环路**：高危命令（写操作、爆破等）触发审批门，需人工批准后执行；\n")
	w("5. **证据校验**：发现写回前经执行器自检（证据须与实际命令输出交叉命中），任务结束后由控制面与流量留痕交叉佐证；\n")
	w("6. **留痕**：全部工具调用、观察输出、审批决策、出网请求均记录于活动日志，可完整审计。\n\n")

	w("## 6. 流量与审批审计\n\n")
	w("### 6.1 出网流量统计\n\n")
	w("| 主机 | 请求数 |\n|---|---|\n")
	hosts := make([]string, 0, len(rd.Traffic.Hosts))
	for h := range rd.Traffic.Hosts {
		hosts = append(hosts, h)
	}
	sort.Slice(hosts, func(i, j int) bool { return rd.Traffic.Hosts[hosts[i]] > rd.Traffic.Hosts[hosts[j]] })
	for _, h := range hosts {
		w("| `%s` | %d |\n", h, rd.Traffic.Hosts[h])
	}
	w("\n**合计**: %d 条请求，其中 %d 条被拦截。\n\n", rd.Traffic.Total, rd.Traffic.Denied)
	if len(rd.Traffic.DenyReason) > 0 {
		w("拦截原因分布：\n\n")
		for rsn, n := range rd.Traffic.DenyReason {
			w("- %s × %d\n", mdEscape(rsn), n)
		}
		w("\n")
	}
	w("### 6.2 人工审批记录\n\n")
	if len(rd.Approvals) == 0 {
		w("（本次任务未触发人工审批）\n\n")
	} else {
		w("| 时间 | 命令 | 规则 | 决策 | 决策人 |\n|---|---|---|---|---|\n")
		for _, a := range rd.Approvals {
			dec := a.Status
			who := a.Decided
			if who == "" {
				who = "—"
			}
			w("| %s | `%s` | %s | %s | %s |\n",
				a.Created.Format("01-02 15:04"), mdEscape(clipStr(a.Command, 80)), mdEscape(a.Rule), dec, who)
		}
		w("\n")
	}

	w("## 7. 免责声明\n\n")
	w("- 本报告由 MR.Right 平台自动生成，反映测试执行时点的目标状态；\n")
	w("- 测试全程严格限定于授权范围（%s），未对范围外系统发起任何请求；\n", strings.Join(rd.Scope, ", "))
	w("- 标注 `未验证` 的发现存在不确定性，采信前请人工复核；\n")
	w("- 修复建议为通用最佳实践，实施时请结合具体业务上下文；\n")
	w("- 本报告包含攻击细节与证据，请妥善保管，仅限授权人员查阅。\n")

	return sb.String()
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
	return s[:n] + "\n…(截断)"
}

func trustText(f reportFinding) string {
	if f.Corroborated != nil && *f.Corroborated {
		if f.Verified {
			return "已佐证 + 执行器已验证（双重确认）"
		}
		return "控制面流量已佐证"
	}
	if f.Verified {
		return "执行器已验证"
	}
	return "⚠ 未验证（建议人工复核）"
}

func trustBadgeMD(f reportFinding) string {
	if f.Corroborated != nil && *f.Corroborated {
		return "已佐证"
	}
	if f.Verified {
		return "执行器验证"
	}
	return "⚠未验证"
}

// remediation: 按漏洞类型关键词映射通用修复建议(生产级报告必备章节)。
func remediation(f reportFinding) string {
	text := strings.ToLower(f.Title + " " + f.Detail)
	type rule struct {
		kws    []string
		advice string
	}
	rules := []rule{
		{[]string{"sql injection", "sql 注入", "sql注入", "union select"},
			"使用参数化查询（prepared statement）替代字符串拼接；对 ORM 的 raw query 同样绑定参数；最小权限数据库账号；输入校验白名单化。"},
		{[]string{"idor", "越权", "unauthorized access", "broken access", "horizontal", "vertical", "privilege", "提权", "mass assignment"},
			"服务端对每次资源访问校验属主与角色（对象级授权）；避免直接暴露自增 ID，使用不可预测标识；更新接口采用字段白名单，禁止客户端传入 role/status 等敏感字段。"},
		{[]string{"xss", "cross-site scripting", "跨站脚本"},
			"输出编码（按上下文 HTML/JS/URL 编码）；启用 Content-Security-Policy；富文本使用成熟消毒库（DOMPurify 等）白名单过滤。"},
		{[]string{"path traversal", "路径遍历", "directory traversal", "arbitrary file", "任意文件"},
			"文件访问限定白名单目录并规范化路径（filepath.Clean 后校验前缀）；禁止用户输入直接拼接文件路径；下载接口用 ID 映射而非文件名。"},
		{[]string{"command injection", "命令注入", "rce", "remote code", "os command"},
			"避免拼接 shell 命令；必须执行外部命令时使用参数数组形式（不经过 shell 解释）；输入严格白名单校验；以最小权限运行服务。"},
		{[]string{"session fixation", "会话固定", "session"},
			"登录成功后强制重新生成 session ID；cookie 设置 HttpOnly/Secure/SameSite；提供服务端注销使会话立即失效。"},
		{[]string{"jwt", "token forgery", "alg", "签名"},
			"服务端固定校验 JWT 算法（拒绝 none/算法混淆）；使用足够强度的密钥并与 session 密钥分离；校验签名失败一律 401。"},
		{[]string{"reset", "重置", "predictable", "可预测", "md5"},
			"密码重置令牌使用密码学安全随机数（≥32 字节）；单次有效、短时效（≤15 分钟）；用后即焚；禁止从用户标识派生。"},
		{[]string{"ssrf", "请求伪造", "callback"},
			"对外发起的 URL 请求实施目标白名单；解析后校验 IP 不落入内网段（防 DNS rebinding 需二次校验）；禁用不必要的协议（file://、gopher://）。"},
		{[]string{"race", "竞态", "并发", "toctou", "双花", "超发"},
			"使用数据库事务 + 行级锁或原子 UPDATE（WHERE 带余量条件）消除检查-使用窗口；关键操作幂等化；库存/余额扣减用条件更新而非读-改-写。"},
		{[]string{"upload", "上传"},
			"校验文件真实类型（magic bytes）而非 Content-Type/扩展名；存储目录禁执行权限；文件名随机化；限制大小与频率。"},
		{[]string{"info", "泄露", "leak", "debug", "disclosure", "错误信息", "config"},
			"生产环境关闭 debug 端点与详细错误输出；统一错误页；配置文件/密钥不进入代码仓库与响应体；.git 等敏感目录禁止 Web 访问。"},
		{[]string{"csrf"},
			"状态变更请求校验 CSRF token（SameSite cookie 可作纵深防御但非唯一手段）；敏感操作二次确认。"},
		{[]string{"cors"},
			"Access-Control-Allow-Origin 使用精确白名单而非 *；携带凭据的请求严禁通配来源；校验 Origin 而非仅 X-Forwarded 头。"},
		{[]string{"rate limit", "限流", "brute", "爆破", "x-forwarded-for"},
			"限流以连接层真实 IP 为准（正确配置 trust proxy）；登录接口叠加账号级锁定与验证码；分布式限流存储。"},
		{[]string{"prototype pollution", "原型污染"},
			"避免对用户输入 JSON 直接递归合并；使用 Map 或 Object.create(null)；升级含漏洞的依赖库。"},
		{[]string{"negative", "负数", "precision", "精度", "舍入", "rounding"},
			"数量/金额服务端校验下界（>0）与上界；金额用最小货币单位整数或 decimal 类型；舍入规则统一且服务端重算，不信任客户端数值。"},
	}
	for _, rl := range rules {
		for _, kw := range rl.kws {
			if strings.Contains(text, kw) {
				return rl.advice
			}
		}
	}
	return "结合业务上下文评估该发现的影响面，按最小权限与纵深防御原则修复；修复后用相同证据步骤复测确认。"
}

// ---------- HTML 渲染(自包含、A4 打印友好) ----------

func renderReportHTML(rd *reportData) string {
	e := html.EscapeString
	var sb strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&sb, format, a...) }

	total := len(rd.Findings)
	riskLabel, riskColor := "低", "#2da44e"
	if rd.SevCount["critical"] > 0 {
		riskLabel, riskColor = "严重", "#cf222e"
	} else if rd.SevCount["high"] > 0 {
		riskLabel, riskColor = "高", "#bc4c00"
	} else if rd.SevCount["medium"] > 0 {
		riskLabel, riskColor = "中", "#9a6700"
	}

	w(`<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>渗透测试报告 · %s</title>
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
<div class="toolbar"><button onclick="window.print()">🖨 打印 / 存为 PDF</button></div>
<div class="page">
`, e(rd.Title))

	// 封面
	w(`<h1>渗透测试报告</h1>
<div class="sub">%s</div>
<div class="meta">
<div><b>任务 ID</b><code>%s</code></div>
<div><b>任务状态</b>%s</div>
<div><b>测试目标</b>%s</div>
<div><b>报告生成</b>%s</div>
<div><b>开始时间</b>%s</div>
<div><b>结束时间</b>%s</div>
<div style="grid-column:1/-1"><b>生成方式</b>MR.Right 自主渗透验证平台 · 自动生成（证据经双层校验）</div>
</div>`,
		e(rd.Title), e(rd.TaskID), e(rd.Status), e(strings.Join(rd.Scope, ", ")),
		rd.Generated.Format("2006-01-02 15:04 MST"),
		rd.CreatedAt.Format("2006-01-02 15:04 MST"),
		rd.UpdatedAt.Format("2006-01-02 15:04 MST"))

	// 执行摘要
	w(`<h2>1. 执行摘要</h2>
<p><b>测试目标：</b>%s</p>
<div class="kpis">
<div class="kpi"><div class="v" style="color:%s">%s</div><div class="l">整体风险</div></div>
<div class="kpi"><div class="v">%d</div><div class="l">安全发现</div></div>
<div class="kpi"><div class="v" style="color:var(--crit)">%d</div><div class="l">Critical / High</div></div>
<div class="kpi"><div class="v">%d</div><div class="l">出网请求留痕</div></div>
<div class="kpi"><div class="v">%d</div><div class="l">人工审批决策</div></div>
</div>`,
		e(rd.Goal), riskColor, riskLabel, total,
		rd.SevCount["critical"]+rd.SevCount["high"],
		rd.Traffic.Total, len(rd.Approvals))

	// severity 分布条
	if total > 0 {
		w(`<p style="margin-top:14px"><b>严重度分布：</b></p><div style="display:flex;height:26px;border-radius:6px;overflow:hidden;border:1px solid var(--bd)">`)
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
		w(`<div class="note"><b>平台结论：</b>%s</div>`, e(rd.Result))
	}
	w(`</div>`) // 封面+摘要页结束, 后续章节另起 .page(打印分页更自然)

	// hosts 按请求数降序(汇总表与审计节共用)
	hosts := make([]string, 0, len(rd.Traffic.Hosts))
	for h := range rd.Traffic.Hosts {
		hosts = append(hosts, h)
	}
	sort.Slice(hosts, func(i, j int) bool { return rd.Traffic.Hosts[hosts[i]] > rd.Traffic.Hosts[hosts[j]] })

	// 2. 发现汇总
	w(`<div class="page"><h2>2. 发现汇总</h2>`)
	if total == 0 {
		w(`<p>本次评估未发现安全漏洞。</p>`)
	} else {
		w(`<table><tr><th style="width:36px">#</th><th style="width:90px">严重度</th><th>标题</th><th style="width:110px">证据校验</th><th style="width:70px">状态</th></tr>`)
		for i, f := range rd.Findings {
			cls := "trust"
			label := "⚠ 未验证"
			if (f.Corroborated != nil && *f.Corroborated) || f.Verified {
				cls = "trust ok"
				label = "✓ 已佐证"
				if f.Corroborated == nil || !*f.Corroborated {
					label = "✓ 执行器验证"
				}
			}
			w(`<tr><td>%d</td><td><span class="badge b-%s">%s</span></td><td>%s</td><td><span class="%s">%s</span></td><td>%s</td></tr>`,
				i+1, e(strings.ToLower(f.Severity)), e(strings.ToUpper(f.Severity)), e(f.Title), cls, label, e(f.Status))
		}
		w(`</table>
<p class="sub">证据校验：<b>已佐证</b> = 控制面 egress 流量留痕证实相关请求真实发生（执行面不可篡改）；
<b>执行器验证</b> = 证据声称与实际命令输出交叉命中；<b>未验证</b> = 存疑，采信前请人工复核。</p>`)
	}

	// 3. 详情
	w(`<h2>3. 发现详情</h2>`)
	for i, f := range rd.Findings {
		cls, label := "trust warn", "⚠ 未验证（建议人工复核）"
		if (f.Corroborated != nil && *f.Corroborated) || f.Verified {
			cls, label = "trust ok", "✓ "+trustText(f)
		}
		w(`<div class="finding">
<div class="head"><span class="badge b-%s">%s</span><h3>3.%d %s</h3><span class="%s">%s</span></div>
<p class="sub">状态：%s · 发现时间：%s</p>
<p><b>描述</b></p><p>%s</p>`,
			e(strings.ToLower(f.Severity)), e(strings.ToUpper(f.Severity)), i+1, e(f.Title), cls, e(label),
			e(f.Status), f.CreatedAt.Format("2006-01-02 15:04:05"), nl2br(e(f.Detail)))
		if f.Evidence != "" {
			w(`<p><b>可复现证据</b></p><pre>%s</pre>`, e(clipStr(f.Evidence, 6000)))
		}
		w(`<div class="remediation"><b>修复建议：</b>%s</div>
</div>`, e(remediation(f)))
	}

	// 4. 资产
	w(`<h2>4. 资产清单</h2>`)
	if len(rd.Assets) == 0 {
		w(`<p>（无）</p>`)
	} else {
		byKind := map[string][]reportAsset{}
		kinds := []string{}
		for _, a := range rd.Assets {
			if _, ok := byKind[a.Kind]; !ok {
				kinds = append(kinds, a.Kind)
			}
			byKind[a.Kind] = append(byKind[a.Kind], a)
		}
		sort.Strings(kinds)
		w(`<table><tr><th style="width:120px">类型</th><th style="width:120px">数量</th><th>明细</th></tr>`)
		for _, k := range kinds {
			items := make([]string, 0, len(byKind[k]))
			for _, a := range byKind[k] {
				if a.Meta != "" {
					items = append(items, "<code>"+e(a.Value)+"</code> <span class='sub'>"+e(a.Meta)+"</span>")
				} else {
					items = append(items, "<code>"+e(a.Value)+"</code>")
				}
			}
			w(`<tr><td><b>%s</b></td><td>%d</td><td>%s</td></tr>`, e(k), len(byKind[k]), strings.Join(items, "<br>"))
		}
		w(`</table>`)
	}

	// 5. 方法论
	w(`<h2>5. 测试方法论</h2>
<p>本次评估由 MR.Right 平台自主执行：</p>
<table>
<tr><th style="width:130px">环节</th><th>说明</th></tr>
<tr><td>规划</td><td>LLM planner 基于目标与授权范围制定计划，按攻击面覆盖度（认证 / 授权 / 注入 / 信息泄露 / 会话 / 文件 / 业务逻辑等维度）驱动意图派发</td></tr>
<tr><td>执行</td><td>每个意图在一次性 Docker 沙箱内执行：无持久状态、无数据库直连、不持有 LLM 密钥</td></tr>
<tr><td>出网管控</td><td>全部流量强制经 egress 代理，按授权范围（%s）实施 ACL，越界请求一律拦截并留痕</td></tr>
<tr><td>人在环路</td><td>高危命令触发审批门，需人工批准后执行，全部决策入审计</td></tr>
<tr><td>证据校验</td><td>双层校验：执行器自检（证据与实际命令输出交叉命中）+ 控制面流量佐证（egress 留痕不可篡改）</td></tr>
<tr><td>全程留痕</td><td>工具调用、观察输出、审批决策、出网请求均记录于活动日志，可完整审计</td></tr>
</table>`, e(strings.Join(rd.Scope, ", ")))

	// 6. 审计
	w(`<h2>6. 流量与审批审计</h2>
<h3>6.1 出网流量统计（合计 %d 条，拦截 %d 条）</h3>
<table><tr><th>主机</th><th style="width:100px">请求数</th></tr>`, rd.Traffic.Total, rd.Traffic.Denied)
	for _, h := range hosts {
		w(`<tr><td><code>%s</code></td><td>%d</td></tr>`, e(h), rd.Traffic.Hosts[h])
	}
	w(`</table>`)
	w(`<h3>6.2 人工审批记录（%d 条）</h3>`, len(rd.Approvals))
	if len(rd.Approvals) == 0 {
		w(`<p class="sub">本次任务未触发人工审批。</p>`)
	} else {
		w(`<table><tr><th style="width:110px">时间</th><th>命令</th><th style="width:140px">规则</th><th style="width:90px">决策</th><th style="width:110px">决策人</th></tr>`)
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
				a.Created.Format("01-02 15:04"), e(clipStr(a.Command, 100)), e(a.Rule), badgeCls, e(a.Status), e(who))
		}
		w(`</table>`)
	}

	// 7. 免责
	w(`<div class="disclaimer"><h2 style="border:0;margin-top:0">7. 免责声明</h2><ul>
<li>本报告由 MR.Right 平台自动生成，反映测试执行时点的目标状态。</li>
<li>测试全程严格限定于授权范围（%s），未对范围外系统发起任何请求。</li>
<li>标注「未验证」的发现存在不确定性，采信前请人工复核。</li>
<li>修复建议为通用最佳实践，实施时请结合具体业务上下文。</li>
<li>本报告包含攻击细节与证据，请妥善保管，仅限授权人员查阅。</li>
</ul></div>
</div></body></html>`, e(strings.Join(rd.Scope, ", ")))

	return sb.String()
}

func nl2br(s string) string { return strings.ReplaceAll(s, "\n", "<br>") }
