package server

// facts_semantics.go —— 两项遗留修复(通用, 零 LLM, fail-closed):
//
// ① surface na → 攻击面维度语义映射: worker 凭真实 404 证据声明
//    "surface:/api/payment 不存在"后, payment-state 维度 gap 仍永久挂着
//    (关键词语料里没有 payment 动作)。面不存在 ⇒ 其语义对应的攻击维度
//    同样不适用。映射只认【确定性词形对应】(payment→payment-state 等),
//    且要求该面下全部真实流量均为失败(4xx/5xx/被拒) —— 任何一条真实
//    2xx 都否决映射(面存在); 零流量也否决(读不到证据 ≠ 面不存在)。
//    映射是派生关闭: 报告/控制台单列呈现, 原始声明与派生关系可审。
//
// ② 终态 gaps 随 established facts 刷新: modeler 早期写入的缺口文本
//    ("No authenticated admin session obtained")在事实链建立 admin
//    会话后仍永久挂在 p.Gaps → 终态 partial 文案陈旧、done-gate 被
//    假缺口卡死。对照事实语料做确定性文本匹配过滤; 原始声明保留,
//    派生"已解决"单列可审。事实 invalidated 后语料消失, 缺口自动复活。

import (
	"context"
	"sort"
	"strings"
)

// surfaceSemanticMap: 业务段词形 → 攻击面维度。只收语义明确的对应,
// 泛业务词(orders/users/items)不映射 —— 过度关闭会误伤其他靶机。
// 词形按【完整分词】匹配(payment 不命中 payments-extra 之外的兄弟面),
// 复数/常见变体显式列出, 不做模糊包含。
var surfaceSemanticMap = map[string][]string{
	"payment":     {"payment-state"},
	"payments":    {"payment-state"},
	"pay":         {"payment-state"},
	"checkout":    {"payment-state"},
	"billing":     {"payment-state"},
	"recharge":    {"payment-state"},
	"withdraw":    {"payment-state"},
	"withdrawal":  {"payment-state"},
	"refund":      {"payment-state"},
	"auth":        {"authentication", "session-security"},
	"login":       {"authentication", "session-security"},
	"signin":      {"authentication", "session-security"},
	"session":     {"session-security"},
	"sessions":    {"session-security"},
	"upload":      {"upload-content"},
	"uploads":     {"upload-content"},
	"attachment":  {"upload-content"},
	"attachments": {"upload-content"},
	"avatar":      {"upload-content"},
	"debug":       {"info-disclosure"},
	"env":         {"info-disclosure"},
	"backup":      {"info-disclosure"},
	"backups":     {"info-disclosure"},
	"admin":       {"privilege-escalation"},
}

// surfaceSemanticDims: surface 声明 → 语义对应的攻击面维度(去重排序)。
// 非 surface 声明/无词形对应返回 nil。只认已知维度(防未来词表漂移)。
func surfaceSemanticDims(dim string, knownDims map[string]bool) []string {
	if !strings.HasPrefix(dim, "surface:/") {
		return nil
	}
	segs := strings.Split(strings.Trim(strings.TrimPrefix(dim, "surface:"), "/"), "/")
	seen := map[string]bool{}
	var out []string
	for _, seg := range segs {
		for _, word := range strings.FieldsFunc(strings.ToLower(seg), func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
		}) {
			for _, d := range surfaceSemanticMap[word] {
				if knownDims[d] && !seen[d] {
					seen[d] = true
					out = append(out, d)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// surfaceTrafficAllFailed: 该面(含子路径)下的真实流量是否【全部失败】。
// fail-closed: 零流量返回 false(没有证据不映射); 任何真实 2xx 返回 false。
// 4xx/5xx/被拒都算失败 —— 与 dispositionContradicts 的"只有成功交互才
// 构成矛盾"同口径。
func surfaceTrafficAllFailed(dim string, requests []coverageRequest) bool {
	if !strings.HasPrefix(dim, "surface:/") {
		return false
	}
	sf := strings.TrimPrefix(dim, "surface:")
	n := 0
	for _, r := range requests {
		p := r.path()
		if p == "" || (p != sf && !strings.HasPrefix(p, sf+"/")) {
			continue
		}
		n++
		if !r.Denied && r.Status >= 200 && r.Status < 300 {
			return false
		}
	}
	return n > 0
}

// surfaceSemanticContradicted: 派生关闭的维度是否出现矛盾成功流量。
// 与 dispositionContradicts 的关键词口径同源 —— 支付语义的 2xx 可能
// 打在 /api/checkout 而非 payment 面下, 只查面内流量会漏。
func surfaceSemanticContradicted(dim string, kws []string, requests []coverageRequest) bool {
	for _, r := range requests {
		if r.Denied || r.Status < 200 || r.Status >= 300 {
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

// gapRoleRe 的确定性替代: 缺口文本里的角色词提取。只认明确的角色名
// (字母数字_-), 配合缺口措辞判定, 不做开放语义推断。
var gapNegationWords = []string{
	"no ", "not ", "missing", "without", "unavailable", "absent",
	"never", "failed to", "could not", "unable to", "lacks", "lack of",
}

// gapResolvedByFacts: 缺口文本是否已被事实语料解决。
// 判定(全部确定性, 按事实行匹配 —— 别的主体的事实不背书):
//  1. 缺口必须含否定措辞(no/missing/without/…) —— 陈述性备注不臆断;
//  2. 缺口必须提到一个【角色词】(admin/operator/staff/…);
//  3. 某条事实行内该角色词与【会话语义词】(session/token/credential/
//     login/authenticated)同现 —— 事实键值对天然满足(session.admin = …)。
//
// 空语料一律 false(fail-closed)。匹配不到角色词的缺口(如"no payment
// domain")不参与本过滤 —— 它们由 na 机制负责, 不在此臆断。
func gapResolvedByFacts(gap, factCorpus string) bool {
	g := strings.ToLower(strings.TrimSpace(gap))
	if g == "" || factCorpus == "" {
		return false
	}
	neg := false
	for _, w := range gapNegationWords {
		if strings.Contains(g, w) {
			neg = true
			break
		}
	}
	if !neg {
		return false
	}
	var roles []string
	for _, word := range strings.FieldsFunc(g, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_')
	}) {
		if len(word) >= 3 && gapRoleWord(word) {
			roles = append(roles, word)
		}
	}
	if len(roles) == 0 {
		return false
	}
	for _, line := range strings.Split(strings.ToLower(factCorpus), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		hasSem := false
		for _, sem := range []string{"session", "token", "credential", "login", "authenticated", "cookie", "password"} {
			if strings.Contains(line, sem) {
				hasSem = true
				break
			}
		}
		if !hasSem {
			continue
		}
		for _, role := range roles {
			if strings.Contains(line, role) {
				return true
			}
		}
	}
	return false
}

// gapRoleWord: 缺口文本里可视为角色名的词。通用角色词表 + 形态兜底
// (模型自定义角色名由事实语料命中保证, 这里只排除明显非角色词)。
func gapRoleWord(w string) bool {
	switch w {
	case "admin", "administrator", "operator", "staff", "manager", "root",
		"superuser", "superadmin", "user", "member", "customer", "guest",
		"moderator", "reviewer", "auditor", "support", "agent", "merchant",
		"tenant", "owner", "editor", "viewer", "analyst", "finance", "cashier":
		return true
	}
	return false
}

// filterResolvedPlanGaps: 从缺口列表里剔除已被事实语料解决的项。
// 返回新切片, 原列表不动(原始声明保留可审)。
func filterResolvedPlanGaps(gaps []string, factCorpus string) []string {
	var out []string
	for _, g := range gaps {
		if gapResolvedByFacts(g, factCorpus) {
			continue
		}
		out = append(out, g)
	}
	return out
}

// factCorpus: 事实语料(键+值+证据摘要, 小写)。供缺口刷新与语义判定共用。
func (s *Server) factCorpus(ctx context.Context, taskID string) string {
	var sb strings.Builder
	for _, f := range s.taskFacts(ctx, taskID, 64) {
		sb.WriteString(strings.ToLower(f.Key + " = " + f.Value + " " + f.Evidence))
		sb.WriteString("\n")
	}
	return sb.String()
}

// derivedSurfaceNA: 由 surface na 派生的维度关闭(dim → 来源声明)。
// 只派生【全部流量失败】的面; 维度关键词出现矛盾成功流量即否决
// (与显式声明的重开语义对称 —— 派生不是覆盖闸门的后门)。
func (s *Server) derivedSurfaceNA(ctx context.Context, na map[string]string, requests []coverageRequest) map[string]string {
	out := map[string]string{}
	known := knownDispositionDims()
	kwOf := map[string][]string{}
	for _, a := range attackSurface {
		kwOf[a.Dim] = a.Kws
	}
	for dim, reason := range na {
		if !strings.HasPrefix(dim, "surface:/") {
			continue
		}
		if !surfaceTrafficAllFailed(dim, requests) {
			continue
		}
		for _, d := range surfaceSemanticDims(dim, known) {
			if _, explicit := na[d]; explicit {
				continue // 显式声明优先, 不覆盖
			}
			if surfaceSemanticContradicted(d, kwOf[d], requests) {
				continue // 维度语义的成功流量存在 → 不派生
			}
			out[d] = "derived from " + dim + ": " + reason
		}
	}
	return out
}