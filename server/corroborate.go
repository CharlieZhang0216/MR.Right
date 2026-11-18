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
}

func (s *Server) loadTrafficEvidence(ctx context.Context, taskID string) *trafficEvidence {
	te := &trafficEvidence{
		seenPaths:     map[string]bool{},
		successByPath: map[string]int{},
		successSample: map[string]string{},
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
			for sp, n := range te.successByPath {
				if sp == p || strings.HasPrefix(sp, p) || strings.HasPrefix(p, sp) {
					contradictions = append(contradictions, fmt.Sprintf(
						"%d successful (2xx) requests to %s in egress log, e.g. %s", n, sp, te.successSample[sp]))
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
