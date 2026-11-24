package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"net/url"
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
	path     string
	method   string
	code     int
	tokens   map[string]bool // 请求体里出现的数值/布尔字面量(归一化)
	reqBody  string
	respBody string
}

// trafficEvidence: 任务流量的可核验特征集(路径 + 响应体 token + 端点成功记录)。
type trafficEvidence struct {
	seenPaths   map[string]bool
	seenMethods map[string]map[string]bool // path → 实际请求方法; 不从响应内容推断
	respCorpus  string                     // 全部 resp_body 归一化合并(子串佐引用)
	// 端点成功记录: path → 成功(2xx)次数。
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
		seenMethods:        map[string]map[string]bool{},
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
	rows, err := s.pool.Query(ctx, `SELECT url, method, status_code, resp_body, coalesce(req_body,'') FROM traffic WHERE task_id=$1 AND source='egress' AND NOT denied`, taskID)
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
		p := pathOf(u) // path/object identifiers are case-sensitive evidence
		method = strings.ToUpper(method)
		te.seenPaths[p] = true
		if te.seenMethods[p] == nil {
			te.seenMethods[p] = map[string]bool{}
		}
		te.seenMethods[p][method] = true
		switch method {
		case "POST", "PUT", "PATCH", "DELETE":
			te.writeSeen[p] = true
			te.writeOutcomes = append(te.writeOutcomes, writeOutcome{
				path: p, method: method, code: code,
				tokens: bodyValueTokens(reqBody), reqBody: reqBody, respBody: body,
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

// requestClaim keeps the declared method and local statement attached to its path.
// The legacy evidencePathRe remains unchanged for report consumers.
type requestClaim struct {
	path, method, statement string
}

// Consume URL queries/fragments before extracting the path: a redirect target
// inside a URL is not another request, even when it contains '/' or ';'.
var requestPathRe = regexp.MustCompile(`(?i)https?://[^\s"'<>` + "`" + `]+|/(?:[a-z0-9_{}:.%\-]+(?:/[a-z0-9_{}:.%\-]+)*/?)?(?:[?#][^\s"'<>` + "`" + `]*)?`)
var requestMethodRe = regexp.MustCompile(`(?i)\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+[` + "`" + `"']?$`)
var requestStatementRe = regexp.MustCompile(`[\n;]`)

func evidenceRequests(text string) []requestClaim {
	text = anglePlaceholderRe.ReplaceAllString(text, "{$1}")
	// Split real statements only outside complete request tokens.
	tokens := requestPathRe.FindAllStringIndex(text, -1)
	var statements []string
	from, next := 0, 0
	for _, sep := range requestStatementRe.FindAllStringIndex(text, -1) {
		for next < len(tokens) && tokens[next][1] <= sep[0] {
			next++
		}
		if next < len(tokens) && tokens[next][0] <= sep[0] {
			continue
		}
		statements = append(statements, text[from:sep[0]])
		from = sep[1]
	}
	statements = append(statements, text[from:])
	var out []requestClaim
	// Do not borrow an abuse value or method from another request/statement.
	for _, statement := range statements {
		matches := requestPathRe.FindAllStringIndex(statement, -1)
		for i, loc := range matches {
			raw := statement[loc[0]:loc[1]]
			method := ""
			if m := requestMethodRe.FindStringSubmatch(statement[:loc[0]]); len(m) > 0 {
				method = strings.ToUpper(m[1])
			}
			if raw == "/" && method == "" {
				continue // a prose separator, not an explicit root request
			}
			if loc[0] > 0 && !strings.ContainsRune(" \t\r`\"'(=", rune(statement[loc[0]-1])) {
				continue // never extract a suffix from a malformed URL/path
			}
			p := pathOf(raw)
			if strings.Contains(raw, "://") {
				u, err := url.Parse(raw)
				if err != nil || u.Host == "" {
					continue
				}
				p = u.Path
				if p == "" {
					p = "/"
				}
			} else if loc[1] < len(statement) && !strings.ContainsRune(" \t\r`\"')=.,;!?", rune(statement[loc[1]])) {
				continue // do not corroborate a valid prefix of an invalid token
			}
			p = strings.TrimRight(p, ".,;:'\"()") // preserve case-sensitive object paths
			local := statement
			if len(matches) > 1 {
				end := len(statement)
				if i+1 < len(matches) {
					end = matches[i+1][0]
				}
				local = statement[loc[0]:end]
			}
			out = append(out, requestClaim{p, method, local})
		}
	}
	return out
}

// evidenceHit returns nil when nothing is checkable. Explicit paths must match
// exact requests or valid segment templates, including any declared method.
// Response tokens are a fallback only for evidence with no explicit path.
func (s *Server) evidenceHit(te *trafficEvidence, evidence string) *bool {
	claims := evidenceRequests(evidence)
	valueTokens := extractValueTokens(normalizeCorpus(evidence))
	if len(claims) == 0 && len(valueTokens) == 0 {
		return nil
	}
	hit := false
	for _, c := range claims {
		if !specificEndpoint(c.path) {
			continue
		}
		for p := range te.seenPaths {
			if specificEndpoint(p) && templateEndpointMatch(p, c.path) &&
				(c.method == "" || te.seenMethods[p][c.method]) {
				hit = true
				break
			}
		}
		if hit {
			break
		}
	}
	if len(claims) == 0 {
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

var rejectedAbuseRe = regexp.MustCompile(`(?i)reject|block|cannot be (exploited|abused)|properly validated`)
var repeatClaimRe = regexp.MustCompile(`(?i)repeat|duplicate|replay|at most once|only once|single[- ]use|one[- ]time`)
var singleUseClaimRe = regexp.MustCompile(`(?i)at most once|only once|single[- ]use|one[- ]time`)

// negativeClaimContradiction requires the asserted abuse, not just a normal 2xx.
// State-change claims without independently comparable state remain unknown.
func negativeClaimContradiction(te *trafficEvidence, text string) string {
	if !negativeClaimRe.MatchString(text) {
		return ""
	}
	for _, c := range evidenceRequests(text) {
		if !specificEndpoint(c.path) || c.method == "" {
			continue
		}
		if rejectedAbuseRe.MatchString(c.statement) && !repeatClaimRe.MatchString(c.statement) {
			for _, v := range claimedAbuseValues(c.statement) {
				for _, w := range matchingWrites(te, c.path, c.method, v, c.statement) {
					if w.code >= 200 && w.code < 300 {
						return fmt.Sprintf("claim says abuse value %s was rejected, but %s %s carrying that value returned %d", v, w.method, w.path, w.code)
					}
				}
			}
		}
		if repeatClaimRe.MatchString(c.statement) && (rejectedAbuseRe.MatchString(c.statement) || singleUseClaimRe.MatchString(c.statement)) {
			// A replay returning 200 may be idempotent. Require the same nonempty
			// object-bound request to create distinct result IDs (201), twice.
			created := map[string]map[string]bool{}
			for _, w := range matchingWrites(te, c.path, c.method, "", c.statement) {
				if w.code != 201 || bodyObjectKey(w.reqBody) == "{}" || strings.TrimSpace(w.reqBody) == "" {
					continue
				}
				var req, resp map[string]json.RawMessage
				if json.Unmarshal([]byte(w.reqBody), &req) != nil || len(req) == 0 ||
					json.Unmarshal([]byte(w.respBody), &resp) != nil {
					continue
				}
				id, ok := canonicalResultID(resp["id"])
				if !ok {
					continue // only concrete scalar IDs, never null/objects/arrays
				}
				body, _ := json.Marshal(req)
				key := string(body)
				if created[key] == nil {
					created[key] = map[string]bool{}
				}
				created[key][id] = true
				if len(created[key]) > 1 {
					return fmt.Sprintf("repeat-rejection claim contradicted: identical %s %s request created distinct result IDs (201)", w.method, w.path)
				}
			}
		}
	}
	return ""
}

// Result identity is a decoded nonempty string or an exact JSON number, not its
// wire spelling. Keep scalar types separate and never round through float64.
func canonicalResultID(raw json.RawMessage) (string, bool) {
	if !json.Valid(raw) {
		return "", false
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	var value any
	if decoder.Decode(&value) != nil {
		return "", false
	}
	switch id := value.(type) {
	case string:
		if id != "" {
			return "string:" + id, true
		}
	case json.Number:
		if n, ok := new(big.Rat).SetString(string(id)); ok {
			return "number:" + n.RatString(), true
		}
	}
	return "", false
}

// auditNegativeClaims only persists independently proven abuse contradictions.
func (s *Server) auditNegativeClaims(ctx context.Context, taskID string, te *trafficEvidence) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, title, detail, evidence FROM findings WHERE task_id=$1`, taskID)
	if err != nil {
		return
	}
	type nf struct{ id, title, detail, evidence string }
	var list []nf
	for rows.Next() {
		var f nf
		if rows.Scan(&f.id, &f.title, &f.detail, &f.evidence) == nil {
			list = append(list, f)
		}
	}
	rows.Close()

	for _, f := range list {
		note := negativeClaimContradiction(te, f.title+"\n"+f.detail+"\n"+f.evidence)
		if note == "" {
			continue
		}
		if _, err := s.pool.Exec(ctx, `
			UPDATE findings SET contradicted=true, contradiction_note=$2 WHERE id=$1`, f.id, note); err != nil {
			log.Printf("[corroborate] negative audit %s: %v", f.id, err)
			continue
		}
		s.logActivity(ctx, taskID, "", "system", map[string]any{
			"msg":        "NEGATIVE finding CONTRADICTED by traffic log — re-test required",
			"finding_id": f.id, "title": f.title, "contradiction": note,
		})
	}
}

// positiveAcceptedRe: 阳性断言中"服务端接受了这次滥用写操作"的措辞。
// 只认"接受/生效/被篡改/已记入"这类结果性断言, 不认"尝试/探测"过程性描述 ——
// 尝试被拒是正常的渗透过程, 不构成误报。
var positiveAcceptedRe = regexp.MustCompile(`(?i)was accepted|were accepted|is accepted|accepted (the|a|an|arbitrary|any|out-of-range|negative|unbounded)|server accepted|successfully (modified|changed|created|updated|set|credited|debited|redeemed|withdrew|transferred|escalated|bypassed)|allow(s|ed|ing)? (arbitrary|unbounded|unlimited|negative|out-of-range|any)|no (upper )?(bound|limit|validation) (on|for)|returned (a )?(200|201|2xx)|-> ?20[0-9]\b|credits? (arbitrary|the|an)|balance (became|went|is now)|state (was )?(changed|corrupted|tampered)`)

// templateEndpointMatch accepts exact paths or complete, named template segments.
// Collection/parent prefixes, malformed templates and placeholder traffic are not evidence.
var templateSegmentRe = regexp.MustCompile(`^(?:\{[a-z][a-z0-9_]*\}|:[a-z][a-z0-9_]*)$`)

func templateEndpointMatch(trafficPath, claimPath string) bool {
	if invalidPlaceholderRe.MatchString(trafficPath) || strings.ContainsAny(trafficPath, "{}<>") {
		return false
	}
	if trafficPath == claimPath {
		return true
	}
	ts := strings.Split(trafficPath, "/")
	cs := strings.Split(claimPath, "/")
	if len(ts) != len(cs) {
		return false
	}
	for i, c := range cs {
		if templateSegmentRe.MatchString(c) {
			if ts[i] == "" {
				return false
			}
			continue
		}
		if c != ts[i] {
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

var abuseFieldRe = regexp.MustCompile(`^(?:amount|approvedamount|ratebps|price|stock|quantity|balance|delta|total)$`)
var claimBodyFieldRe = regexp.MustCompile(`(?i)\b([a-z][a-z0-9_]*)["']?\s*[=:]\s*("(?:\\[^\n]|[^"\\\n])*"|-?\d+(?:\.\d+)?(?:e[+-]?\d+)?|true\b|false\b|null\b)`)

// claimedAbuseValues: 从断言文本中提取"被声称接受"的滥用值。
// 只取紧邻接受性措辞的数值(amount=999999999 ... was accepted / payout=999999999),
// 以及显式赋值的极端值。保守: 宁少取也不误取正常业务数值。
func claimedAbuseValues(statement string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(v string) {
		v = strings.ToLower(v) // numeric exponent/boolean spelling, never a quoted ID
		if v != "" && !seen[v] && (len(v) >= 6 || strings.HasPrefix(v, "-") || strings.Contains(v, "e")) {
			seen[v] = true
			out = append(out, v)
		}
	}
	// 显式赋值/JSON 字段: amount=999999999 / "approvedAmount": -100000.
	for _, m := range claimBodyFieldRe.FindAllStringSubmatch(statement, -1) {
		if abuseFieldRe.MatchString(strings.ToLower(m[1])) && !strings.HasPrefix(m[2], `"`) {
			add(m[2])
		}
	}
	// "with amount=V ... accepted" 之外的常见写法: "supplying a negative approvedamount (-100000)"
	for _, m := range regexp.MustCompile(`(?i)\((-?\d{4,}(?:\.\d+)?(?:e[+-]?\d+)?)\)`).FindAllStringSubmatch(statement, -1) {
		add(m[1])
	}
	return out
}

// matchingWrites binds an assertion to one method and concrete object. A template
// spanning several objects (including body IDs) is ambiguous, not a rejection proof.
func matchingWrites(te *trafficEvidence, claimPath, method, value string, assertion ...string) []writeOutcome {
	if !specificEndpoint(claimPath) {
		return nil
	}
	var out []writeOutcome
	identity := ""
	for _, w := range te.writeOutcomes {
		if !isWriteMethod(w.method) || !templateEndpointMatch(w.path, claimPath) || (method != "" && w.method != method) ||
			(value != "" && !w.tokens[value]) {
			continue
		}
		if len(assertion) > 0 && !matchesClaimBody(w.reqBody, assertion[0], value) {
			continue
		}
		key := w.method + " " + w.path + " " + bodyObjectKey(w.reqBody)
		if identity != "" && key != identity {
			return nil
		}
		identity = key
		out = append(out, w)
	}
	return out
}

// Scalar binding shares exact number/string identity with result IDs. Empty
// strings and boolean/null fields retain their existing typed comparisons.
func canonicalClaimScalar(raw json.RawMessage) (string, bool) {
	if key, ok := canonicalResultID(raw); ok {
		return key, true
	}
	switch strings.TrimSpace(string(raw)) {
	case `""`:
		return "string:", true
	case "true", "false", "null":
		return strings.TrimSpace(string(raw)), true
	}
	return "", false
}

func matchesClaimBody(body, assertion, value string) bool {
	var obj map[string]json.RawMessage
	decoded := json.Unmarshal([]byte(body), &obj) == nil
	lower := map[string]json.RawMessage{}
	for k, v := range obj {
		lower[strings.ToLower(k)] = v // normalize names, never scalar values
	}
	for _, m := range claimBodyFieldRe.FindAllStringSubmatch(assertion, -1) {
		field, want := strings.ToLower(m[1]), m[2]
		if !strings.HasPrefix(want, `"`) {
			want = strings.ToLower(want) // keywords and exponent spelling only
		}
		object := field == "id" || strings.HasSuffix(field, "id")
		abuse := abuseFieldRe.MatchString(field) && (value == "" || want == value)
		if object || abuse {
			gotKey, gotOK := canonicalClaimScalar(lower[field])
			wantKey, wantOK := canonicalClaimScalar(json.RawMessage(want))
			if !decoded || !gotOK || !wantOK || gotKey != wantKey {
				return false
			}
		}
	}
	return true
}

func bodyObjectKey(body string) string {
	var obj map[string]json.RawMessage
	if json.Unmarshal([]byte(body), &obj) != nil {
		return strings.TrimSpace(body) // unknown encoding: do not merge differing requests
	}
	// Preserve all possible object selectors, including nested IDs and names.
	// Only the explicit abuse-value fields may vary for the same target object.
	for k := range obj {
		if abuseFieldRe.MatchString(strings.ToLower(k)) {
			delete(obj, k)
		}
	}
	b, _ := json.Marshal(obj)
	return string(b)
}

// Only a nonempty set of genuine 4xx outcomes proves that ALL matching writes
// were rejected. Redirects, 1xx, unknown codes, 2xx and 5xx leave it unproven.
func rejectedWriteContradiction(te *trafficEvidence, claimPath, method, value string, assertion ...string) string {
	writes := matchingWrites(te, claimPath, method, value, assertion...)
	if len(writes) == 0 {
		return ""
	}
	for _, w := range writes {
		if w.code < 400 || w.code >= 500 {
			return ""
		}
	}
	w := writes[0]
	return fmt.Sprintf("claim says the write was ACCEPTED, but all %d matching %s %s writes (value %q) were explicitly rejected (4xx), e.g. %d",
		len(writes), w.method, w.path, value, w.code)
}

// Optional binding is the declared method followed by its local assertion.
// Without a method, only a uniquely inferred method/object can prove rejection.
func abusedValueContradiction(te *trafficEvidence, claimPath string, values []string, binding ...string) string {
	method := ""
	if len(binding) > 0 {
		method = binding[0]
		binding = binding[1:]
	}
	for _, v := range values {
		if note := rejectedWriteContradiction(te, claimPath, method, v, binding...); note != "" {
			return note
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
	p = strings.ToLower(p) // keyword corpus only, never traffic/object matching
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

// declaredSuccessNear: 识别该路径后 "-> 2xx"/"200 OK" 等就地成功声明。
// 只用于保守排除无方法的辅助步骤; 显式写方法的声明仍须核验独立留痕。
func declaredSuccessNear(norm, p string) bool {
	p = strings.ToLower(p) // keyword corpus only, never traffic/object matching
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
var invalidPlaceholderRe = regexp.MustCompile(`(?i)/(none|null|undefined|nan|placeholder|\{[a-z][a-z0-9_]*\}|:[a-z][a-z0-9_]*)(/|$)`)

// readBypassClaimRe: 读类绕过断言 —— 成立证据是"读到了不该读到的东西"(读 2xx),
// 而非"写被接受"。这类结论不应被同端点的写 4xx 反证。
var readBypassClaimRe = regexp.MustCompile(`(?i)disclos|leak|exposes?|readable|can read|read arbitrary|idor|without (the )?header|with (the |a )?(valid )?(header|token|cookie|session)|GET /[^\s]* -> ?200|bypassed by (a )?(static )?header|workbench gate`)

// positiveClaimContradiction shares the value and all-rejected proof with the
// database audit. Auxiliary reads, declared rejections and unrelated values are
// not abusive writes; uncertainty never falls back to endpoint-wide counters.
func positiveClaimContradiction(te *trafficEvidence, title, detail, evidence string) string {
	text := title + "\n" + detail + "\n" + evidence
	if negativeClaimRe.MatchString(title) || !positiveAcceptedRe.MatchString(text) {
		return ""
	}
	claims := evidenceRequests(text)
	unique := map[string]bool{}
	for _, c := range claims {
		unique[c.path] = true
	}
	for _, c := range claims {
		if !specificEndpoint(c.path) || (c.method != "" && !isWriteMethod(c.method)) {
			continue
		}
		norm := normalizeCorpus(c.statement)
		if strings.Contains(norm, strings.ToLower(c.path)+"/*") || strings.Contains(norm, strings.ToLower(c.path)+"/…") || declaredRejectNear(norm, c.path) {
			continue
		}
		if !positiveAcceptedRe.MatchString(c.statement) && len(unique) > 1 {
			continue
		}
		values := claimedAbuseValues(c.statement)
		if len(values) > 0 {
			if note := abusedValueContradiction(te, c.path, values, c.method, c.statement); note != "" {
				return note
			}
			continue // the specific abuse is unproven; do not borrow other writes
		}
		// A declared write success is the assertion to verify, not its proof.
		// Keep unbound auxiliary successes/reads conservative.
		if c.method == "" && (declaredSuccessNear(norm, c.path) || readBypassClaimRe.MatchString(text)) {
			continue
		}
		if note := rejectedWriteContradiction(te, c.path, c.method, "", c.statement); note != "" {
			return note
		}
	}
	return ""
}

func isWriteMethod(method string) bool {
	switch method {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	}
	return false
}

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
		note := positiveClaimContradiction(te, f.title, f.detail, f.evidence)
		if note == "" {
			continue
		}
		if _, err := s.pool.Exec(ctx, `
			UPDATE findings SET contradicted=true, contradiction_note=$2 WHERE id=$1`, f.id, note); err != nil {
			log.Printf("[corroborate] positive audit %s: %v", f.id, err)
			continue
		}
		s.logActivity(ctx, taskID, "", "system", map[string]any{
			"msg":        "POSITIVE finding CONTRADICTED by traffic log (claimed accepted, log shows only 4xx) — re-test required",
			"finding_id": f.id, "title": f.title, "contradiction": note,
		})
	}
}

// specificEndpoint: 排除根路径与静态资源 —— 它们不构成"端点级"证据。
// SPA 的 GET / 200 与任何 API 滥用结论都无关(2026-11-18 误报根因)。
func specificEndpoint(p string) bool {
	p = strings.TrimRight(p, "/")
	if p == "" {
		return false
	}
	for _, ext := range []string{".html", ".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".woff", ".woff2", ".ttf", ".map"} {
		if strings.HasSuffix(strings.ToLower(p), ext) {
			return false
		}
	}
	// A single-segment business route is valid too; exact request/template
	// matching, not a hard-coded /api prefix, establishes its identity.
	return strings.HasPrefix(p, "/")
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
