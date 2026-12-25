package server

// report_display.go —— 客户展示层 (#199/#200/#202/#203)。
// 报告是交付给客户的正式文档, 不是内部工单:
//   - 执行摘要以人话叙事开头; 操作员写给机器的作战指令(goal)折叠进授权与范围,
//     原文完整保留可审计, 但不前置污染摘要;
//   - 终态机器口径(partial coverage / planner returned / unresolved gaps)过
//     通用词表中文化; 未知口径原样保留, 不伪造翻译;
//   - 封面(报告编号/日期/密级) + 目录锚点 + 打印样式;
//   - worker 英文标题附通用漏洞类别中文短语(词表命中才加, 不伪造整句翻译)。
// 全部为通用机制, 零靶机特化。

import (
	"html"
	"regexp"
	"strings"
)

// ---------- 终态口径中文化 (#200) ----------

// dimensionZH: 攻击面维度通用中文对照(与 surfaceSemanticMap 同一套维度词)。
var dimensionZH = map[string]string{
	"authentication":      "认证",
	"session-security":    "会话安全",
	"idor-read":           "越权读取",
	"write-tamper":        "写入篡改",
	"privilege-escalation": "权限提升",
	"file-access":         "文件访问",
	"upload-content":      "上传内容",
	"info-disclosure":     "信息泄露",
	"injection":           "注入",
	"race-condition":      "竞态条件",
	"payment-state":       "支付状态",
	"numeric-precision":   "数值精度",
	"rate-limit":          "频率限制",
	"business-logic":      "业务逻辑",
	"csrf":                "跨站请求伪造",
	"xss":                 "跨站脚本",
	"ssrf":                "服务端请求伪造",
	"cors":                "跨域配置",
	"jwt":                 "JWT 校验",
}

// resultPhraseZH: 终态结论通用短语映射。只替换已知口径, 其余原样保留。
var resultPhraseZH = []struct{ en, zh string }{
	{"partial coverage:", "部分覆盖："},
	{"full coverage:", "完整覆盖："},
	{"planner returned done/no executable directions", "规划器判定已完成、无更多可执行方向"},
	{"planner returned done", "规划器判定已完成"},
	{"budget exhausted", "预算耗尽"},
	{"token budget exhausted", "token 预算耗尽"},
	{"max rounds reached", "达到最大规划轮数"},
	{"unresolved gaps:", "未覆盖缺口："},
	{"goal proven", "目标已验证达成"},
	{"stopped by operator", "操作员停止"},
}

// localizeResult: 中文报告把已知机器口径译成人话; zh=false 或未知口径原样返回。
// 维度名按通用词表对照; 词表外的维度保持原文(诚实, 不编造)。
func localizeResult(s string, zh bool) string {
	if !zh || s == "" {
		return s
	}
	for _, p := range resultPhraseZH {
		s = strings.ReplaceAll(s, p.en, p.zh)
	}
	// 维度名: 长词优先, 避免子串误替换(如 session-security 先于 security)。
	for _, dim := range []string{
		"privilege-escalation", "session-security", "numeric-precision",
		"payment-state", "race-condition", "info-disclosure", "business-logic",
		"upload-content", "write-tamper", "rate-limit", "file-access",
		"idor-read", "authentication", "injection", "csrf", "xss", "ssrf", "cors", "jwt",
	} {
		if zhName, ok := dimensionZH[dim]; ok {
			s = strings.ReplaceAll(s, dim, zhName)
		}
	}
	return s
}

// ---------- 标题类别中文短语 (#203) ----------

// titleCategoryRules: 通用漏洞类别词表(与 cweOf 同源语义)。
// 命中才附短语; 不是整句翻译, 不伪造未命中标题的含义。
var titleCategoryRules = []struct {
	re   *regexp.Regexp
	zh   string
}{
	{regexp.MustCompile(`(?i)\bidor\b|horizontal (privilege|access)|read other users|other users' (orders|data|profiles)`), "越权访问"},
	{regexp.MustCompile(`(?i)privilege escalation|vertical (privilege|access)|role.*(elevat|promot)|admin access without`), "权限提升"},
	{regexp.MustCompile(`(?i)sql injection|\bsqli\b`), "SQL 注入"},
	{regexp.MustCompile(`(?i)command injection|\brce\b|remote code execution`), "命令注入"},
	{regexp.MustCompile(`(?i)\bxss\b|cross.site scripting`), "跨站脚本"},
	{regexp.MustCompile(`(?i)\bcsrf\b|cross.site request forgery`), "跨站请求伪造"},
	{regexp.MustCompile(`(?i)\bssrf\b|server.side request forgery`), "服务端请求伪造"},
	{regexp.MustCompile(`(?i)ssti|template injection`), "模板注入"},
	{regexp.MustCompile(`(?i)path traversal|directory traversal|\.\./`), "路径遍历"},
	{regexp.MustCompile(`(?i)upload.*(webshell|executable|unrestricted|arbitrary)|unrestricted upload`), "危险文件上传"},
	{regexp.MustCompile(`(?i)race condition|double.(spend|credit)|toctou`), "竞态条件"},
	{regexp.MustCompile(`(?i)rate limit|credential stuffing|brute.?force`), "频率限制缺失"},
	{regexp.MustCompile(`(?i)\bjwt\b|alg.*(none|confusion)`), "JWT 校验缺陷"},
	{regexp.MustCompile(`(?i)\bcors\b`), "跨域配置缺陷"},
	{regexp.MustCompile(`(?i)hardcoded (credential|password|secret|admin)`), "硬编码凭据"},
	{regexp.MustCompile(`(?i)password reset|reset token`), "密码重置缺陷"},
	{regexp.MustCompile(`(?i)session (fixation|cookie)|secure.*samesite|cookie.*(secure|samesite)`), "会话安全缺陷"},
	{regexp.MustCompile(`(?i)mass.assignment`), "批量赋值"},
	{regexp.MustCompile(`(?i)introspection|schema (leak|disclosure)|information (disclosure|leak)`), "信息泄露"},
	{regexp.MustCompile(`(?i)payment|recharge|refund|balance.*(tamper|manipulat)|coupon`), "支付业务逻辑"},
	{regexp.MustCompile(`(?i)graphql.*(no auth|unauthenticated|without auth)|unauthenticated.*(query|mutation|endpoint|access)`), "未鉴权访问"},
}

// titleCategoryHint: 中文报告给英文标题附类别短语; 未命中或 en 返回 ""。
func titleCategoryHint(title string, zh bool) string {
	if !zh || title == "" {
		return ""
	}
	for _, r := range titleCategoryRules {
		if r.re.MatchString(title) {
			return r.zh
		}
	}
	return ""
}

// titleHintHTML: 类别短语的 HTML 徽章(已转义); 未命中返回 ""。
func titleHintHTML(title string, zh bool) string {
	hint := titleCategoryHint(title, zh)
	if hint == "" {
		return ""
	}
	return `<span class="cat-hint">` + html.EscapeString(hint) + `</span>`
}

// ---------- 报告编号 (#202) ----------

// reportNumber: 由任务 id 派生的确定性编号(同任务多次导出一致, 可引用)。
func reportNumber(rd *reportData) string {
	id := strings.ReplaceAll(rd.TaskID, "-", "")
	if len(id) > 8 {
		id = id[:8]
	}
	if id == "" {
		id = "00000000"
	}
	return "MRR-" + strings.ToUpper(id) + "-" + rd.Generated.Format("20060102")
}