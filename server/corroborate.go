package server

import (
	"context"
	"log"
	"regexp"
	"strings"
)

// ★ Phase 2-B 服务端证据佐证(corroboration)。
//
// 动机: Phase 1 的证据自检(runner 端)用"本意图执行过的命令输出"做交叉校验,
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
// 调用时机: finishTask(任务终态)后异步执行一次。

var evidencePathRe = regexp.MustCompile(`(?i)/(?:api|auth|admin|store|stores|employee|employees|transfer|transfers|debug|export|profile|schedule|reset|login|logout|users?|static|assets?)[a-z0-9_./:{}\-]*`)

// corroborateFindings 对任务的高危发现做流量交叉核验, 结果写回 findings.corroborated。
func (s *Server) corroborateFindings(ctx context.Context, taskID string) {
	// 1. 流量留痕中出现过的路径集合
	seenPaths := map[string]bool{}
	rows, err := s.pool.Query(ctx, `SELECT url FROM traffic WHERE task_id=$1`, taskID)
	if err != nil {
		log.Printf("[corroborate] traffic query: %v", err)
		return
	}
	for rows.Next() {
		var u string
		if rows.Scan(&u) == nil {
			seenPaths[strings.ToLower(pathOf(u))] = true
		}
	}
	rows.Close()
	if len(seenPaths) == 0 {
		return // 无留痕(不应发生, 出网强制经 egress) → 不妄下结论
	}

	// 2. 逐条 finding 核验(仅 high/critical 值得做; 低severity噪声大)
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
		claims := evidencePathRe.FindAllString(f.evidence, -1)
		if len(claims) == 0 {
			continue // 无可核验路径 → 保持 NULL
		}
		// 归一化: 去查询串, 去掉尾部标点, 具体化 id(数字段保留)
		hit := false
		for _, c := range claims {
			c = strings.ToLower(pathOnly(c))
			c = strings.TrimRight(c, ".,;:'\"()")
			if seenPaths[c] {
				hit = true
				break
			}
			// 放宽: 流量路径以声称路径为前缀(参数化路径 /stores/:id vs /stores/2)
			for p := range seenPaths {
				if strings.HasPrefix(p, c) || strings.HasPrefix(c, p) {
					hit = true
					break
				}
			}
			if hit {
				break
			}
		}
		if _, err := s.pool.Exec(ctx,
			`UPDATE findings SET corroborated=$2 WHERE id=$1`, f.id, hit); err != nil {
			log.Printf("[corroborate] update %s: %v", f.id, err)
			continue
		}
		if !hit {
			s.logActivity(ctx, taskID, "", "system", map[string]any{
				"msg": "finding NOT corroborated by traffic log", "finding_id": f.id,
			})
		}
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
