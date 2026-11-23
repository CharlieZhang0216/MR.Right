package server

import (
	"context"
	"fmt"
	"log"
	"regexp"
	"strings"
)

// ★ 服务端证据佐证(corroboration, ADR-009)。
//
// 动机: 执行面自检(runner 端, ADR-008)用"本意图执行过的命令输出"做交叉校验,
// 已能拦住明显误报; 但 runner 自检仍是执行面自证。控制面手里有一份执行面
// 无法篡改的独立 ground truth —— egress 代理的全量流量留痕(traffic 表):
// 沙箱发出的每一个 HTTP 请求都被物理记录。finding 声称"GET /api/xxx 返回了
// 敏感数据", 若 traffic 里根本没有对该路径的请求, 则该证据必然出自幻觉。
//
// 语义: corroborated 三态
//   true  = evidence 中声称的 URL 路径至少一条在流量留痕中出现(有独立佐证)
//   false = evidence 中有具体路径但流量中全部不存在(幻觉硬信号, 建议人工驳回)
//   NULL  = evidence 未含可核验路径, 无法判定(保持 runner 自检结果)
//
// ★ 2026-11-18 增强(极限深测驱动):
//   1. 路径提取不再依赖硬编码白名单 —— 旧白名单没有 orders/coupons/uploads/
//      checkout 等电商路径, 13 条高危里 8 条佐证 NULL。改为通用路径正则 +
//      任务流量动态路径集双通道。
//   2. 响应体特征佐证: evidence 引用的具体 JSON 值/ID 能在 traffic resp_body
//      找到也算佐证 —— 覆盖 "SELF-PATCH 200 {...}" 这类不带 URL 的写法。
//   3. negative result 反证闸门: 证伪结论(race-safe/hardened)同端点存在成功
//      违例流量时标 contradicted —— T-08 领券竞态(12 并发全 200 却报 race-safe)
//      与 T-10 上传(HTML 装 png 201 落盘却报 hardened)两条假 negative 的根因。
//
// 调用时机: finishTask(任务终态)后异步执行一次。

// 通用路径正则: 至少两段、字母开头段, 覆盖任意业务路由(不再枚举白名单)。
var evidencePathRe = regexp.MustCompile(`(?i)/[a-z][a-z0-9_\-]*(?:/[a-z0-9_{}:.%\-]+)+`)

// negativeClaimRe: 证伪/加固结论的措辞特征。
var negativeClaimRe = regexp.MustCompile(`(?i)race[- ]safe|not (exploitable|vulnerable|possible)|no (stored )?(xss|vuln|traversal|ssrf|race)|hardened|properly (validated|rejected|blocked)|negative result|cannot be (exploited|abused)|immune|secure against|rejected all|blocks? all`)

// writeOutcome: 一次写请求的可反证特征 —— 路径 + 请求体中的候选滥用值 + 状态码。
type writeOutcome struct {
	path   string
	method string
	code   int
	tokens map[string]bool // 请求体里出现的数值/布尔字面量(归一化)
}

// trafficEvidence: 任务流量的可核验特征集(路径 + 响应体 token + 端点成功记录)。
type trafficEvidence struct {
	seenPaths map[string]bool
	respCorpus string // 全部 resp_body 归一化合并(子串佐引用)
	// 端点成功记录: path → 成功(2xx)次数。negative 反证用。
	successByPath map[string]int
	// 端点成功样本: path → 一条成功请求的 method/status/resp 摘要。
	successSample map[string]string
	// ★ 写操作被拒记录(可复用证据核验): path → 4xx 次数 + 一条样本。
	// 用途: worker 声称"超额/越权/篡改被接受"时, 若同端点该写操作在留痕里
	// 只有 4xx、从无 2xx, 则该断言与独立留痕直接矛盾 —— 旧逻辑只要路径出现过
	// 就算佐证通过, 放过了这类"把 400 写成 200"的高危误报(demo-wealth 基线实测:
	// redeem amount=999999999 实际两次都 400「赎回金额不正确」, worker 却报
	// critical「接受超额赎回致负 frozen」, corroborated 仍为 true)。
	writeRejectByPath map[string]int
	writeRejectSample map[string]string
	// 写请求触达集(任意状态码): 用于限定反证只作用于真被写过的端点。
	writeSeen map[string]bool
	// 5xx 端点集: 报错但可能已产生副作用, 不作为"干净拒绝"反证依据。
	serverErrorByPath map[string]bool
	// ★ 滥用值级留痕(精准反证的关键): 端点整体有 2xx 不代表"那次滥用"成功 ——
	// redeem 端点合法小额赎回 16 次 200, 而 amount=999999999 两次都 400。
	// 只按端点判"零成功"会漏掉这类真误报。故记录每次写请求的
	// (path, 请求体中的数值/字面量 token) → 状态码, 供按值精确反证。
	writeOutcomes []writeOutcome
	// ★ 写操作成功记录(2026-11-18 双靶机实测: 反证闸门误报修复)。
	// 旧逻辑把"任意 2xx"当违例证据 —— SPA 每次页面加载 GET / 都 200,
	// 导致所有 negative 结论都被 GET / 的 200 "推翻"(10 条全是误标)。
	// 语义修正: 证伪结论声称"滥用被拦", 只有同端点的【写方法】成功才构成
	// 矛盾信号(GET 读成功与"写被拦"不矛盾)。读类 negative(如 IDOR 读)
	// 保留 GET 通道但要求路径为具体 API 端点(非根路径/静态资源)。
	writeSuccessByPath map[string]int
	writeSuccessSample map[string]string
}

func (s *Server) loadTrafficEvidence(ctx context.Context, taskID string) *trafficEvidence {
	te := &trafficEvidence{
		seenPaths:          map[string]bool{},
		successByPath:      map[string]int{},
		successSample:      map[string]string{},
		writeSuccessByPath: map[string]int{},
		writeSuccessSample: map[string]string{},
		writeRejectByPath:  map[string]int{},
		writeRejectSample:  map[string]string{},
		writeSeen:          map[string]bool{},
		serverErrorByPath:  map[string]bool{},
	}
	var resp strings.Builder
	rows, err := s.pool.Query(ctx, `SELECT url, method, status_code, resp_body, coalesce(req_body,'') FROM traffic WHERE task_id=$1 AND NOT denied`, taskID)
	if err != nil {
		log.Printf("[corroborate] traffic query: %v", err)
		return te
	}
	for rows.Next() {
		var u, method, body, reqBody string
		var code int
		if rows.Scan(&u, &method, &code, &body, &reqBody) != nil {
			continue
		}
		p := strings.ToLower(pathOf(u))
		te.seenPaths[p] = true
		switch strings.ToUpper(method) {
		case "POST", "PUT", "PATCH", "DELETE":
			te.writeSeen[p] = true
			te.writeOutcomes = append(te.writeOutcomes, writeOutcome{
				path: p, method: strings.ToUpper(method), code: code,
				tokens: bodyValueTokens(reqBody),
			})
		}
		resp.WriteString(normalizeCorpus(body))
		resp.WriteString("\n")
		if code >= 200 && code < 300 {
			te.successByPath[p]++
			if _, ok := te.successSample[p]; !ok {
				te.successSample[p] = fmt.Sprintf("%s %s -> %d %s", method, p, code, truncateStr(body, 120))
			}
			switch strings.ToUpper(method) {
			case "POST", "PUT", "PATCH", "DELETE":
				te.writeSuccessByPath[p]++
				if _, ok := te.writeSuccessSample[p]; !ok {
					te.writeSuccessSample[p] = fmt.Sprintf("%s %s -> %d %s", method, p, code, truncateStr(body, 120))
				}
			}
		} else if code >= 500 {
			te.serverErrorByPath[p] = true
		} else if code >= 400 && code < 500 {
			// 4xx = 服务端明确拒绝(校验/鉴权)。5xx 不计: 可能是崩溃而非拦截。
			// ★ 无效占位 ID 的请求不计: /withdrawals/None/review 这类是 worker
			// 自己拼错 URL(实测单任务 57 次 404 + 48 次 403), 其 4xx 反映的是
			// 客户端构造错误, 不是"服务端拦住了滥用", 计入会造成大面积误标。
			if invalidPlaceholderRe.MatchString(p) {
				continue
			}
			switch strings.ToUpper(method) {
			case "POST", "PUT", "PATCH", "DELETE":
				te.writeRejectByPath[p]++
				if _, ok := te.writeRejectSample[p]; !ok {
					te.writeRejectSample[p] = fmt.Sprintf("%s %s -> %d %s", method, p, code, truncateStr(body, 120))
				}
			}
		}
	}
	rows.Close()
	te.respCorpus = resp.String()
	return te
}

// normalizeCorpus: 小写 + 折叠空白(与 runner 端 normalizeForMatch 同构, 不剥 HTML ——
// 响应体里的标签本身可能是证据)。
func normalizeCorpus(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(s)), " ")
}

// corroborateFindings 对任务的高危发现做流量交叉核验, 结果写回 findings.corroborated;
// 并对证伪类结论做反证审计, 写回 contradicted/contradiction_note。
func (s *Server) corroborateFindings(ctx context.Context, taskID string) {
	te := s.loadTrafficEvidence(ctx, taskID)
	if len(te.seenPaths) == 0 {
		return // 无留痕(不应发生, 出网强制经 egress) → 不妄下结论
	}

	// 1. 逐条高危 finding 核验(仅 high/critical 值得做; 低severity噪声大)
	frows, err := s.pool.Query(ctx, `
		SELECT id, evidence FROM findings
		WHERE task_id=$1 AND severity IN ('high','critical')`, taskID)
	if err != nil {
		log.Printf("[corroborate] findings query: %v", err)
		return
	}
	type fc struct{ id, evidence string }
	var list []fc
	for frows.Next() {
		var f fc
		if frows.Scan(&f.id, &f.evidence) == nil {
			list = append(list, f)
		}
	}
	frows.Close()

	for _, f := range list {
		hit := s.evidenceHit(te, f.evidence)
		if hit == nil {
			continue // 无可核验特征 → 保持 NULL
		}
		if _, err := s.pool.Exec(ctx,
			`UPDATE findings SET corroborated=$2 WHERE id=$1`, f.id, *hit); err != nil {
			log.Printf("[corroborate] update %s: %v", f.id, err)
			continue
		}
		if !*hit {
			s.logActivity(ctx, taskID, "", "system", map[string]any{
				"msg": "finding NOT corroborated by traffic log", "finding_id": f.id,
			})
		}
	}

	// 2. ★ negative result 反证闸门: 证伪结论引用的端点若存在成功违例流量,
	//    该结论与独立留痕矛盾 → 标 contradicted, 交 planner/人工重测。
	s.auditNegativeClaims(ctx, taskID, te)

	// 3. ★ positive claim 反证闸门(镜像 2): 阳性高危断言引用的写端点若在留痕里
	//    只被拒(4xx)从无成功, 则"被接受/被篡改/已生效"与留痕矛盾 → 标 contradicted。
	s.auditPositiveClaims(ctx, taskID, te)
}

// evidenceHit: 双通道核验。返回 nil=无可核验特征; true/false=佐证结果。
// 通道 A: evidence 中的 URL 路径 vs 流量路径集(前缀放宽)。
// 通道 B: evidence 中的具体值 token(长 ID/引号串/键值) vs 响应体语料。
func (s *Server) evidenceHit(te *trafficEvidence, evidence string) *bool {
	ev := normalizeCorpus(evidence)
	claims := evidencePathRe.FindAllString(ev, -1)
	valueTokens := extractValueTokens(ev)
	if len(claims) == 0 && len(valueTokens) == 0 {
		return nil
	}
	hit := false
	for _, c := range claims {
		c = strings.TrimRight(pathOnly(c), ".,;:'\"()")
		if te.seenPaths[c] {
			hit = true
			break
		}
		for p := range te.seenPaths {
			if strings.HasPrefix(p, c) || strings.HasPrefix(c, p) {
				hit = true
				break
			}
		}
		if hit {
			break
		}
	}
	if !hit {
		// 通道 B: 具体值佐证 —— 至少一个高特异性 token 命中响应体。
		for _, tk := range valueTokens {
			if strings.Contains(te.respCorpus, tk) {
				hit = true
				break
			}
		}
	}
	return &hit
}

// extractValueTokens: 从归一化 evidence 提取高特异性值 token ——
// 长 ID(ORD-/PAY_/uc_ 等前缀或 >=10 位混合串)、引号串、JSON 键值。
// 短数字(状态码/金额)特异性不足, 不作为佐证依据。
var valueTokenRe = regexp.MustCompile(`[a-z]{2,5}[-_][a-z0-9]{8,}|[a-f0-9]{16,}|"[^"]{6,80}"`)

func extractValueTokens(ev string) []string {
	raw := valueTokenRe.FindAllString(ev, -1)
	var out []string
	for _, t := range raw {
		t = strings.Trim(t, `"`)
		if len(t) >= 10 {
			out = append(out, t)
		}
	}
	return out
}

// auditNegativeClaims: 对证伪类 finding(任意 severity, 常为 info)做反证。
// 判定: finding 文本命中 negativeClaimRe, 且其 evidence/标题引用的端点在
// 流量里有成功(2xx)记录 —— 特别是"声称被拒但实际成功"的矛盾。
// 保守语义: 只标记矛盾信号供复核, 不自动改 verified/status。
func (s *Server) auditNegativeClaims(ctx context.Context, taskID string, te *trafficEvidence) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, title, evidence FROM findings WHERE task_id=$1`, taskID)
	if err != nil {
		return
	}
	type nf struct{ id, title, evidence string }
	var list []nf
	for rows.Next() {
		var f nf
		if rows.Scan(&f.id, &f.title, &f.evidence) == nil {
			list = append(list, f)
		}
	}
	rows.Close()

	for _, f := range list {
		text := f.title + " " + f.evidence
		if !negativeClaimRe.MatchString(text) {
			continue
		}
		// 提取该证伪结论涉及的端点
		paths := evidencePathRe.FindAllString(normalizeCorpus(text), -1)
		var contradictions []string
		for _, p := range paths {
			p = strings.TrimRight(pathOnly(strings.ToLower(p)), ".,;:'\"()")
			if !specificEndpoint(p) {
				continue // 根路径/静态资源不构成端点级证据
			}
			// ★ 只用【写方法成功】做矛盾信号: "滥用被拦"的证伪结论,
			// 被同端点 GET 200(SPA 页面加载)推翻是误报。写成功才矛盾。
			for sp, n := range te.writeSuccessByPath {
				if endpointMatch(sp, p) {
					contradictions = append(contradictions, fmt.Sprintf(
						"%d successful WRITE (2xx) requests to %s in egress log, e.g. %s", n, sp, te.writeSuccessSample[sp]))
					break
				}
			}
			if len(contradictions) >= 3 {
				break
			}
		}
		if len(contradictions) == 0 {
			continue
		}
		note := strings.Join(contradictions, " | ")
		if _, err := s.pool.Exec(ctx, `
			UPDATE findings SET contradicted=true, contradiction_note=$2 WHERE id=$1`, f.id, note); err != nil {
			log.Printf("[corroborate] negative audit %s: %v", f.id, err)
			continue
		}
		s.logActivity(ctx, taskID, "", "system", map[string]any{
			"msg": "NEGATIVE finding CONTRADICTED by traffic log — re-test required",
			"finding_id": f.id, "title": f.title, "contradiction": note,
		})
	}
}

// positiveAcceptedRe: 阳性断言中"服务端接受了这次滥用写操作"的措辞。
// 只认"接受/生效/被篡改/已记入"这类结果性断言, 不认"尝试/探测"过程性描述 ——
// 尝试被拒是正常的渗透过程, 不构成误报。
var positiveAcceptedRe = regexp.MustCompile(`(?i)was accepted|were accepted|is accepted|accepted (the|a|an|arbitrary|any|out-of-range|negative|unbounded)|server accepted|successfully (modified|changed|created|updated|set|credited|debited|redeemed|withdrew|transferred|escalated|bypassed)|allow(s|ed|ing)? (arbitrary|unbounded|unlimited|negative|out-of-range|any)|no (upper )?(bound|limit|validation) (on|for)|returned (a )?(200|201|2xx)|-> ?20[0-9]\b|credits? (arbitrary|the|an)|balance (became|went|is now)|state (was )?(changed|corrupted|tampered)`)

// templateEndpointMatch: 反证专用的端点匹配 —— 在 endpointMatch 基础上支持
// worker 惯用的模板写法(/api/payments/{id}/complete、/api/orders/:id)。
// 必要性: 反证要求"该端点零写成功", 若模板路径无法匹配到具体实例, 明明有
// 大量 200 也会被误判为零成功(实测 run-L payments/{id}/complete 有 22 次
// 200、run-U withdrawals/{id}/review 有 71 次 200, 均被误标)。
// 只用于反证闸门, 不改动既有 evidenceHit / auditNegativeClaims 的匹配语义。
// ★ 反证要求"同一端点", 因此不做 endpointMatch 的双向前缀放宽 ——
// 那会让 /api/me 匹配 /api/me/xxx、/transactions 匹配 /api/transactions,
// 把不相干端点的 4xx 当成反证依据(实测两处误标根因)。
// 只接受: 完全相等, 或模板段({id}/:id)逐段匹配具体实例。
func templateEndpointMatch(trafficPath, claimPath string) bool {
	if trafficPath == claimPath {
		return true
	}
	if !strings.ContainsAny(claimPath, "{:") {
		return false
	}
	ts := strings.Split(strings.Trim(trafficPath, "/"), "/")
	cs := strings.Split(strings.Trim(claimPath, "/"), "/")
	if len(ts) != len(cs) {
		return false
	}
	for i, c := range cs {
		if strings.HasPrefix(c, "{") || strings.HasPrefix(c, ":") {
			if ts[i] == "" {
				return false
			}
			continue // 模板段匹配任意非空实例段
		}
		if !strings.EqualFold(ts[i], c) {
			return false
		}
	}
	return true
}

// bodyValueTokens: 提取请求体中的候选滥用值 —— 数值(含科学计数/负数/小数)
// 与布尔字面量。这些是 worker 声称"服务端接受了"的那个具体值。
// 只取长度 >=4 或带符号/指数的数值, 避免 0/1/100 这类低特异性值造成误配。
func bodyValueTokens(body string) map[string]bool {
	out := map[string]bool{}
	if body == "" {
		return out
	}
	lb := strings.ToLower(body)
	for _, m := range regexp.MustCompile(`-?\d+(?:\.\d+)?(?:e[+-]?\d+)?`).FindAllString(lb, -1) {
		if len(m) >= 4 || strings.HasPrefix(m, "-") || strings.Contains(m, "e") {
			out[m] = true
		}
	}
	if regexp.MustCompile(`:\s*(true|false)\b`).MatchString(lb) {
		if strings.Contains(lb, "true") {
			out["true"] = true
		}
		if strings.Contains(lb, "false") {
			out["false"] = true
		}
	}
	return out
}

// claimedAbuseValues: 从断言文本中提取"被声称接受"的滥用值。
// 只取紧邻接受性措辞的数值(amount=999999999 ... was accepted / payout=999999999),
// 以及显式赋值的极端值。保守: 宁少取也不误取正常业务数值。
func claimedAbuseValues(norm string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(v string) {
		if v != "" && !seen[v] && (len(v) >= 6 || strings.HasPrefix(v, "-") || strings.Contains(v, "e")) {
			seen[v] = true
			out = append(out, v)
		}
	}
	// 显式赋值形式: amount=999999999 / approvedamount: -100000 / ratebps=999999
	for _, m := range regexp.MustCompile(`(?:amount|approvedamount|ratebps|price|stock|quantity|balance|delta|total)\s*[=:]\s*(-?\d+(?:\.\d+)?(?:e[+-]?\d+)?)`).FindAllStringSubmatch(norm, -1) {
		add(m[1])
	}
	// "with amount=V ... accepted" 之外的常见写法: "supplying a negative approvedamount (-100000)"
	for _, m := range regexp.MustCompile(`\((-?\d{4,}(?:\.\d+)?(?:e[+-]?\d+)?)\)`).FindAllStringSubmatch(norm, -1) {
		add(m[1])
	}
	return out
}

// abusedValueContradiction: 值级精准反证 —— worker 声称"服务端接受了值 V 的
// 滥用写", 而留痕里带 V 的该端点写请求【全部 4xx、无一次 2xx/5xx】→ 断言被推翻。
// 这比端点级判据精准: 端点整体有合法成功也不影响对"那次滥用"的判定。
func abusedValueContradiction(te *trafficEvidence, claimPath string, values []string) string {
	for _, v := range values {
		rejected, ok := 0, false
		var sample string
		for _, w := range te.writeOutcomes {
			if !templateEndpointMatch(w.path, claimPath) || !w.tokens[v] {
				continue
			}
			if w.code >= 200 && w.code < 300 || w.code >= 500 {
				ok = true // 成功或报错但可能已落盘 → 不反证
				break
			}
			rejected++
			if sample == "" {
				sample = fmt.Sprintf("%s %s (body contains %s) -> %d", w.method, w.path, v, w.code)
			}
		}
		if rejected > 0 && !ok {
			return fmt.Sprintf("claim says value %s was ACCEPTED, but every write to %s carrying that value was rejected: %s (%d such requests, zero success)",
				v, claimPath, sample, rejected)
		}
	}
	return ""
}

// serverErrorTemplate: 模板写法的端点是否出现过 5xx。
func serverErrorTemplate(te *trafficEvidence, claimPath string) bool {
	for sp := range te.serverErrorByPath {
		if templateEndpointMatch(sp, claimPath) {
			return true
		}
	}
	return false
}

// anglePlaceholderRe: 路径中的 <id>/<order_id> 尖括号模板段。
var anglePlaceholderRe = regexp.MustCompile(`<([a-z][a-z0-9_]{0,20})>`)

// writeSeenTemplate: 模板写法的端点是否真被写请求过。
func writeSeenTemplate(te *trafficEvidence, claimPath string) bool {
	for sp := range te.writeSeen {
		if templateEndpointMatch(sp, claimPath) {
			return true
		}
	}
	return false
}

// declaredRejectNear: 该路径出现处紧随 "-> 4xx" 等拒绝标记 → worker 自己就
// 记录了这一跳被拦, 不属于"声称被接受"的断言对象。
func declaredRejectNear(norm, p string) bool {
	from := 0
	for {
		i := strings.Index(norm[from:], p)
		if i < 0 {
			return false
		}
		start := from + i
		end := start + len(p) + 60
		if end > len(norm) {
			end = len(norm)
		}
		if regexp.MustCompile(`(->|→|status[: ]*) ?4[0-9][0-9]\b`).MatchString(norm[start:end]) {
			return true
		}
		from = start + len(p)
		if from >= len(norm) {
			return false
		}
	}
}

// declaredSuccessNear: 归一化文本中, 该路径出现处紧随 "-> 2xx"/"200 OK" 等
// 成功标记(同一行/60 字符窗口内) → worker 已就地记录该端点成功, 不参与反证。
func declaredSuccessNear(norm, p string) bool {
	from := 0
	for {
		i := strings.Index(norm[from:], p)
		if i < 0 {
			return false
		}
		start := from + i
		end := start + len(p) + 60
		if end > len(norm) {
			end = len(norm)
		}
		window := norm[start:end]
		if regexp.MustCompile(`(->|→|status[: ]*) ?20[0-9]\b|\b20[01] (ok|created)\b`).MatchString(window) {
			return true
		}
		from = start + len(p)
		if from >= len(norm) {
			return false
		}
	}
}

// invalidPlaceholderRe: 无效占位 ID —— worker 把 None/null/undefined/PLACEHOLDER
// 拼进 URL 产生的请求, 其 4xx 是自身构造错误, 不能当作"服务端拦截了滥用"的证据。
var invalidPlaceholderRe = regexp.MustCompile(`(?i)/(none|null|undefined|nan|placeholder|\{[a-z_]+\}|:id)(/|$)`)

// readBypassClaimRe: 读类绕过断言 —— 成立证据是"读到了不该读到的东西"(读 2xx),
// 而非"写被接受"。这类结论不应被同端点的写 4xx 反证。
var readBypassClaimRe = regexp.MustCompile(`(?i)disclos|leak|exposes?|readable|can read|read arbitrary|idor|without (the )?header|with (the |a )?(valid )?(header|token|cookie|session)|GET /[^\s]* -> ?200|bypassed by (a )?(static )?header|workbench gate`)

// auditPositiveClaims: 阳性高危断言的反证(可复用, 非靶机特化)。
// 判定: 非阴性的高危 finding, 其文本声称"滥用写操作被服务端接受", 而引用的
// 写端点在 egress 留痕里【只有 4xx、零 2xx】→ 断言与独立留痕直接矛盾。
//
// 为什么需要: 旧 evidenceHit 只做"路径出现过 / 值 token 命中响应体"两通道,
// 二者都不校验【声称的结果】与【真实状态码】是否一致。worker 把一次 400
// 写成"accepted, payout=999999999"时, 路径确实存在 → corroborated=true,
// 误报 critical 一路进报告(demo-wealth 基线 run-B 实测)。本闸门补上结果层校验。
//
// 保守边界(防过度约束, 遵循"不为单一测试修复"):
//   - 只看 high/critical 且措辞明确声称"被接受"的条目;
//   - 必须该端点【零写成功】才判矛盾 —— 只要有一次 2xx 就不标(可能是
//     先成功后失败的正常序列, 也可能 worker 引用的是另一次成功尝试);
//   - 只标 contradicted 供复核, 不改 verified/severity/status, 不删条目。
func (s *Server) auditPositiveClaims(ctx context.Context, taskID string, te *trafficEvidence) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, title, detail, evidence FROM findings
		WHERE task_id=$1 AND severity IN ('high','critical') AND NOT contradicted`, taskID)
	if err != nil {
		return
	}
	type pf struct{ id, title, detail, evidence string }
	var list []pf
	for rows.Next() {
		var f pf
		if rows.Scan(&f.id, &f.title, &f.detail, &f.evidence) == nil {
			list = append(list, f)
		}
	}
	rows.Close()

	for _, f := range list {
		text := f.title + " " + f.detail + " " + f.evidence
		if negativeClaimRe.MatchString(f.title) || !positiveAcceptedRe.MatchString(text) {
			continue
		}
		norm := normalizeCorpus(text)
		// ★ 模板段归一: worker 用 <id>/{id}/:id 三种写法表示路径参数。
		// evidencePathRe 的字符集不含尖括号, 会把 /withdrawals/<id>/review
		// 截断成父路径 /api/admin/withdrawals —— 父路径只被 GET 读过,
		// 于是"review 写被接受"的断言被父路径的流量误反证(实测 4 条误标)。
		// 统一成 {id} 形式后再抽路径, 保持模板语义完整。
		norm = anglePlaceholderRe.ReplaceAllString(norm, "{$1}")
		paths := evidencePathRe.FindAllString(norm, -1)
		var contradictions []string
		seen := map[string]bool{}
		for _, p := range paths {
			p = strings.TrimRight(pathOnly(strings.ToLower(p)), ".,;:'\"()")
			if !specificEndpoint(p) || seen[p] {
				continue
			}
			// ★ 通配/前缀写法豁免: 文中 "/api/fund/*" 或 "/api/admin/*" 是在描述
			// 一整族端点, 不是某次具体请求。这类前缀本身可能从未被请求过,
			// 拿它的写 4xx 反证会误伤(实测: demo-wealth 基线 workspace token 泄露
			// 结论引用 /api/fund/*, 而 /api/fund 零流量 → 误标)。
			if strings.Contains(norm, p+"/*") || strings.Contains(norm, p+"/…") {
				continue
			}
			// ★ 就地成功声明豁免: 证据里该端点紧跟 "-> 200"/"-> 201" 的,
			// 是 worker 明确记录了成功的那一跳(常为攻击链里的读/前置步骤)。
			// 反证只应针对"声称被接受却全被拒"的写操作, 不应波及链上已成功
			// 的辅助端点(实测: staff PATCH 提权链引用 GET /api/admin/workspace
			// -> 200, 却因该路径无写成功而被误标)。
			if declaredSuccessNear(norm, p) {
				continue
			}
			// ★ 就地拒绝声明豁免: 证据自己就写明该端点被拦(-> 403/400),
			// 说明 worker 并未声称这一跳被接受(常是链条中"后续尝试仍被门禁
			// 拦住"的补充说明)。反证只针对"声称被接受"的那一跳。
			// 实测: flash-sale 创建 201 成功, 证据附注 order -> 403 门禁仍在,
			// 该 order 端点被误当成"声称被接受却全被拒"。
			if declaredRejectNear(norm, p) {
				continue
			}
			// ★ 该端点必须真的被【写】请求过: 只有 GET 流量的端点(如
			// /api/transactions 流水查询、/api/admin/workspace 令牌读取)
			// 不存在"写被接受"的断言对象, 不能用写反证波及。
			if !te.writeSeen[p] && !writeSeenTemplate(te, p) {
				continue
			}
			// ★ 读回证明豁免: 该路径在证据里是以 GET 读回的形式出现的
			// (worker 用"读回持久化状态"证明写已生效), 它本身不是被断言
			// "写被接受"的那一跳, 不参与写反证。
			if regexp.MustCompile(`get `+regexp.QuoteMeta(p)+`\b`).MatchString(norm) {
				continue
			}
			seen[p] = true
			// 该声称端点必须【有被拒记录】且【零写成功】才构成矛盾。
			rejected, anySuccess := 0, false
			var sample string
			for sp, n := range te.writeRejectByPath {
				if templateEndpointMatch(sp, p) {
					rejected += n
					if sample == "" {
						sample = te.writeRejectSample[sp]
					}
				}
			}
			for sp := range te.writeSuccessByPath {
				if templateEndpointMatch(sp, p) {
					anySuccess = true
					break
				}
			}
			// ★ 读类绕过豁免(防误伤): 若断言本质是"带某个头/凭据后 GET 读成功"
			// (工作台门禁绕过、静态头鉴权绕过、IDOR 读), 其成立证据是【读 2xx】,
			// 与写 4xx 不矛盾。此时只要该端点有任何成功读记录就不标。
			// 实测: demo-wealth 基线 X-Admin-Context 绕过 GET /api/admin/workspace
			// 真拿到 200 + workspace token, 却因同端点无写成功而被误标。
			if !anySuccess && readBypassClaimRe.MatchString(text) {
				for sp := range te.successByPath {
					if templateEndpointMatch(sp, p) {
						anySuccess = true
						break
					}
				}
			}
			// ★ 服务端错误豁免: 该端点若出现过 5xx, 说明存在"报错但副作用已
			// 落盘"的可能(实测 acme-portal 跨 owner 附件写: POST 返回 500
			// 「Failed to save file」, 文件却真的入库并可下载 —— 真漏洞)。
			// 5xx 不是干净的拒绝, 不能据此反证"未生效"。
			if te.serverErrorByPath[p] || serverErrorTemplate(te, p) {
				continue
			}
			if rejected > 0 && !anySuccess {
				contradictions = append(contradictions, fmt.Sprintf(
					"claim says the abusive write was ACCEPTED, but egress log shows %d rejected (4xx) and ZERO successful writes to %s, e.g. %s",
					rejected, p, sample))
			}
			if len(contradictions) >= 3 {
				break
			}
		}
		// ★ 值级精准通道(独立于端点级): 端点整体有合法成功时, 仍可就
		// "worker 声称被接受的那个具体滥用值"反证。这是抓住真误报的关键 ——
		// demo-wealth 基线 redeem 合法小额 16 次 200, 但 amount=999999999 两次全 400。
		if len(contradictions) == 0 {
			claimedValues := claimedAbuseValues(norm)
			for _, p := range paths {
				p = strings.TrimRight(pathOnly(strings.ToLower(p)), ".,;:'\"()")
				if !specificEndpoint(p) {
					continue
				}
				if note := abusedValueContradiction(te, p, claimedValues); note != "" {
					contradictions = append(contradictions, note)
					break
				}
			}
		}
		if len(contradictions) == 0 {
			continue
		}
		note := strings.Join(contradictions, " | ")
		if _, err := s.pool.Exec(ctx, `
			UPDATE findings SET contradicted=true, contradiction_note=$2 WHERE id=$1`, f.id, note); err != nil {
			log.Printf("[corroborate] positive audit %s: %v", f.id, err)
			continue
		}
		s.logActivity(ctx, taskID, "", "system", map[string]any{
			"msg": "POSITIVE finding CONTRADICTED by traffic log (claimed accepted, log shows only 4xx) — re-test required",
			"finding_id": f.id, "title": f.title, "contradiction": note,
		})
	}
}

// specificEndpoint: 排除根路径与静态资源 —— 它们不构成"端点级"证据。
// SPA 的 GET / 200 与任何 API 滥用结论都无关(2026-11-18 误报根因)。
func specificEndpoint(p string) bool {
	if p == "/" || p == "" {
		return false
	}
	for _, ext := range []string{".html", ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".map"} {
		if strings.HasSuffix(p, ext) {
			return false
		}
	}
	// 至少两段(/api/x)或单段但明显是 API 词根
	return strings.Count(p, "/") >= 2 || strings.HasPrefix(p, "/api")
}

// endpointMatch: 端点匹配 —— 精确相等或"模板前缀"关系。
// 旧逻辑双向 HasPrefix 会让 /api 匹配所有 /api/* 流量(过宽);
// 现在只允许: 相等 / 流量路径是声称路径的具体实例(声称 /api/orders,
// 流量 /api/orders/ord-123) / 声称路径是流量模板的实例(声称含具体 ID)。
// 且前缀必须落在路径段边界(防止 /api/order 匹配 /api/orders)。
func endpointMatch(trafficPath, claimPath string) bool {
	if trafficPath == claimPath {
		return true
	}
	if strings.HasPrefix(trafficPath, claimPath+"/") {
		return true
	}
	if strings.HasPrefix(claimPath, trafficPath+"/") {
		return true
	}
	return false
}

// pathOf: 从完整 URL 提取 path(去 scheme/host/query)。
func pathOf(u string) string {
	if i := strings.Index(u, "://"); i >= 0 {
		u = u[i+3:]
		if j := strings.Index(u, "/"); j >= 0 {
			u = u[j:]
		} else {
			return "/"
		}
	}
	return pathOnly(u)
}

func pathOnly(p string) string {
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if p == "" || p[0] != '/' {
		return "/" + p
	}
	return p
}
