package server

// 平台健康指标聚合(2026-11-18 可观测性改造)。
// 背景: /api/stats 只有总量计数, 无法回答"平台跑得好不好"——
// 预算耗尽率、salvage 回收率、证据三态漏斗、轮墙钟、审批等待、token 效率
// 这些过程质量指标此前只能人肉查 SQL。本文件把它们聚合成一个 API,
// 供前端 dashboard 的 KPI 卡片与图表消费。
// 全部只读聚合, 不改任何业务状态。

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"time"
)

func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	ctx := context.Background()
	m := map[string]any{}
	// ★ #201: 平台质量指标与任务列表同口径排除已归档(测试/演示)任务。
	// live 把 "FROM <table> [别名]" 重写为带 task_id 归档过滤的子查询(别名保留),
	// 正则容忍换行/多空格/末尾边界; 无 task_id 的派生表(如 sub)不在词表内, 原样保留。
	const liveTask = `SELECT id FROM tasks WHERE archived_at IS NULL`
	liveRe := regexp.MustCompile(`FROM (intents|findings|activity|approvals|llm_usage)(\s+[a-z]\b)?`)
	live := func(sql string) string {
		return liveRe.ReplaceAllStringFunc(sql, func(m string) string {
			parts := strings.Fields(m) // ["FROM", table] 或 ["FROM", table, alias]
			alias := ""
			if len(parts) > 2 {
				alias = " " + parts[2]
			}
			return "FROM (SELECT * FROM " + parts[1] + " WHERE task_id IN (" + liveTask + ")) " + parts[1] + alias
		})
	}

	// ---- 意图执行质量 ----
	var intentsTotal, intentsDone, intentsFailed, exhausted, salvaged, salvagedWithFindings int
	_ = s.pool.QueryRow(ctx, live(`SELECT count(*) FROM intents `)).Scan(&intentsTotal)
	_ = s.pool.QueryRow(ctx, live(`SELECT count(*) FROM intents WHERE status='done'`)).Scan(&intentsDone)
	_ = s.pool.QueryRow(ctx, live(`SELECT count(*) FROM intents WHERE status='failed'`)).Scan(&intentsFailed)
	// 预算耗尽: finish 写回的 summary 含 "budget exhausted"(salvage 版含 "(salvage report)")
	_ = s.pool.QueryRow(ctx, live(`SELECT count(*) FROM intents WHERE summary LIKE '%budget exhausted%'`)).Scan(&exhausted)
	_ = s.pool.QueryRow(ctx, live(`SELECT count(*) FROM intents WHERE summary LIKE '%salvage report%'`)).Scan(&salvaged)
	// salvage 真正救回东西: 耗尽且该意图名下有 finding
	_ = s.pool.QueryRow(ctx, live(`
		SELECT count(*) FROM intents i
		WHERE i.summary LIKE '%salvage report%'
		  AND EXISTS (SELECT 1 FROM findings f WHERE f.intent_id = i.id)`)).Scan(&salvagedWithFindings)
	m["intents_total"] = intentsTotal
	m["intents_done"] = intentsDone
	m["intents_failed"] = intentsFailed
	m["budget_exhausted"] = exhausted
	m["salvage_reports"] = salvaged
	m["salvage_with_findings"] = salvagedWithFindings
	m["exhaustion_rate"] = rate(exhausted, intentsDone+intentsFailed)
	m["salvage_save_rate"] = rate(salvagedWithFindings, salvaged)

	// ---- 证据三态漏斗: reported → verified(runner 自检) → corroborated(流量佐证) ----
	// contradicted 单独计数(证伪结论被流量推翻, 不属于漏斗而属于质量警报)。
	var fTotal, fVerified, fCorroborated, fContradicted, fHighVerified int
	_ = s.pool.QueryRow(ctx, live(`SELECT count(*) FROM findings`)).Scan(&fTotal)
	_ = s.pool.QueryRow(ctx, live(`SELECT count(*) FROM findings WHERE verified`)).Scan(&fVerified)
	_ = s.pool.QueryRow(ctx, live(`SELECT count(*) FROM findings WHERE corroborated`)).Scan(&fCorroborated)
	_ = s.pool.QueryRow(ctx, live(`SELECT count(*) FROM findings WHERE contradicted`)).Scan(&fContradicted)
	_ = s.pool.QueryRow(ctx, live(`SELECT count(*) FROM findings WHERE verified AND severity IN ('critical','high')`)).Scan(&fHighVerified)
	m["findings_total"] = fTotal
	m["findings_verified"] = fVerified
	m["findings_corroborated"] = fCorroborated
	m["findings_contradicted"] = fContradicted
	m["findings_high_verified"] = fHighVerified
	m["verify_rate"] = rate(fVerified, fTotal)
	m["corroborate_rate"] = rate(fCorroborated, fTotal)

	// ---- 轮墙钟: sandbox started/finished 事件配对(同任务按时间序) ----
	// payload->>'dur_ms' 由 runSandbox 写入; 直接取 finished 事件的 dur_ms。
	var roundAvgMs, roundMaxMs float64
	var rounds int
	_ = s.pool.QueryRow(ctx, live(`
		SELECT count(*), coalesce(avg((payload->>'dur_ms')::bigint),0), coalesce(max((payload->>'dur_ms')::bigint),0)
		FROM activity WHERE kind='system' AND payload->>'msg'='sandbox finished'`)).Scan(&rounds, &roundAvgMs, &roundMaxMs)
	m["rounds"] = rounds
	m["round_avg_ms"] = int64(roundAvgMs)
	m["round_max_ms"] = int64(roundMaxMs)

	// 意图平均执行时长(claimed→finish 的 updated_at 差不可靠, 用 activity 首末事件跨度)
	var intentAvgMs float64
	_ = s.pool.QueryRow(ctx, live(`
		SELECT coalesce(avg(span_ms),0) FROM (
		  SELECT extract(epoch FROM (max(created_at)-min(created_at)))*1000 AS span_ms
		  FROM activity WHERE intent_id<>'' GROUP BY task_id, intent_id
		  HAVING count(*)>1
		) q`)).Scan(&intentAvgMs)
	m["intent_avg_ms"] = int64(intentAvgMs)

	// ---- 审批效率 ----
	var apprTotal, apprPending, apprApproved, apprDenied int
	var apprWaitAvgMs float64
	_ = s.pool.QueryRow(ctx, live(`SELECT count(*) FROM approvals`)).Scan(&apprTotal)
	_ = s.pool.QueryRow(ctx, live(`SELECT count(*) FROM approvals WHERE status='pending'`)).Scan(&apprPending)
	_ = s.pool.QueryRow(ctx, live(`SELECT count(*) FROM approvals WHERE status='approved'`)).Scan(&apprApproved)
	_ = s.pool.QueryRow(ctx, live(`SELECT count(*) FROM approvals WHERE status='denied'`)).Scan(&apprDenied)
	_ = s.pool.QueryRow(ctx, live(`
		SELECT coalesce(avg(extract(epoch FROM (decided_at-created_at)))*1000,0)
		FROM approvals WHERE decided_at IS NOT NULL`)).Scan(&apprWaitAvgMs)
	m["approvals_total"] = apprTotal
	m["approvals_pending"] = apprPending
	m["approvals_approved"] = apprApproved
	m["approvals_denied"] = apprDenied
	m["approval_wait_avg_ms"] = int64(apprWaitAvgMs)

	// ---- token 效率: prompt/completion 比例 + 每 finding 成本 + 每轮消耗 ----
	var pt, ct, llmCalls int
	_ = s.pool.QueryRow(ctx, live(`
		SELECT coalesce(sum(prompt_tokens),0), coalesce(sum(completion_tokens),0), count(*)
		FROM llm_usage`)).Scan(&pt, &ct, &llmCalls)
	m["prompt_tokens"] = pt
	m["completion_tokens"] = ct
	m["llm_calls"] = llmCalls
	m["prompt_share"] = rate(pt, pt+ct) // prompt 占比: 上下文膨胀的直接信号
	if fTotal > 0 {
		m["tokens_per_finding"] = (pt + ct) / fTotal
	} else {
		m["tokens_per_finding"] = 0
	}
	if rounds > 0 {
		m["tokens_per_round"] = (pt + ct) / rounds
	} else {
		m["tokens_per_round"] = 0
	}

	// ---- 近 10 轮趋势(dashboard 迷你图): 每轮墙钟 / findings / token ----
	// sandbox finished 事件带 dur_ms 与时间戳; 轮次号取同任务此前最近一条 plan 事件;
	// findings/token 按 [finished_at - dur_ms, finished_at] 时间窗归属到该轮。
	type roundPoint struct {
		TaskID   string `json:"task_id"`
		Round    int    `json:"round"`
		DurMs    int64  `json:"dur_ms"`
		Findings int    `json:"findings"`
		Tokens   int    `json:"tokens"`
	}
	var trend []roundPoint
	rows, err := s.pool.Query(ctx, live(`
		SELECT task_id, coalesce((payload->>'dur_ms')::bigint,0), created_at
		FROM activity
		WHERE kind='system' AND payload->>'msg'='sandbox finished'
		ORDER BY id DESC LIMIT 10`))
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var p roundPoint
			var finishedAt time.Time
			if rows.Scan(&p.TaskID, &p.DurMs, &finishedAt) != nil {
				continue
			}
			startedAt := finishedAt.Add(-time.Duration(p.DurMs) * time.Millisecond)
			_ = s.pool.QueryRow(ctx, `
				SELECT coalesce((payload->>'round')::int,0) FROM activity
				WHERE task_id=$1 AND kind='plan' AND created_at<=$2
				ORDER BY id DESC LIMIT 1`, p.TaskID, finishedAt).Scan(&p.Round)
			_ = s.pool.QueryRow(ctx, `
				SELECT count(*) FROM findings WHERE task_id=$1 AND created_at BETWEEN $2 AND $3`,
				p.TaskID, startedAt, finishedAt).Scan(&p.Findings)
			_ = s.pool.QueryRow(ctx, `
				SELECT coalesce(sum(prompt_tokens+completion_tokens),0) FROM llm_usage
				WHERE task_id=$1 AND created_at BETWEEN $2 AND $3`,
				p.TaskID, startedAt, finishedAt).Scan(&p.Tokens)
			trend = append(trend, p)
		}
	}
	// 反转为时间正序
	for i, j := 0, len(trend)-1; i < j; i, j = i+1, j-1 {
		trend[i], trend[j] = trend[j], trend[i]
	}
	if trend == nil {
		trend = []roundPoint{}
	}
	m["round_trend"] = trend

	writeJSON(w, 200, m)
}

// rate: 安全除法, 返回 0~1 浮点(分母为 0 时返回 0)。
func rate(n, d int) float64 {
	if d <= 0 {
		return 0
	}
	return float64(n) / float64(d)
}
