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

// trafficEvidence: 任务流量的可核验特征集(路径 + 响应体 token + 端点成功记录)。
type trafficEvidence struct {
	seenPaths map[string]bool
	respCorpus string // 全部 resp_body 归一化合并(子串佐引用)
	// 端点成功记录: path → 成功(2xx)次数。negative 反证用。
	successByPath map[string]int
	// 端点成功样本: path → 一条成功请求的 method/status/resp 摘要。
	successSample map[string]string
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
	}
	var resp strings.Builder
	rows, err := s.pool.Query(ctx, `SELECT url, method, status_code, resp_body FROM traffic WHERE task_id=$1 AND NOT denied`, taskID)
	if err != nil {
		log.Printf("[corroborate] traffic query: %v", err)
		return te
	}
	for rows.Next() {
		var u, method, body string
		var code int
		if rows.Scan(&u, &method, &code, &body) != nil {
			continue
		}
		p := strings.ToLower(pathOf(u))
		te.seenPaths[p] = true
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
