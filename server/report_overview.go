package server

// report_overview.go —— 跨任务汇总报告(2026-11-20)。
//
// 动机: 单任务报告回答"这个靶机测出了什么"; 交付/复盘还需要回答
// "全部靶机加起来测了什么、覆盖了多少、烧了多少"。此前只能手写脚本
// 查 DB 拼 WSTG 统计。本端点把同一口径固化为平台能力:
//   GET /api/reports/overview?format=md|html|json&lang=zh|en&status=done
// 每任务一行: 确认漏洞/阴性/待复核、C/H、覆盖维度数、tokens、流量。
// 合计行 + 覆盖维度并集(哪些维度在至少一个任务里被覆盖)。
// 复用 buildReport 的三分区/覆盖判定, 不另造口径。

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

type overviewRow struct {
	TaskID      string    `json:"task_id"`
	Title       string    `json:"title"`
	Scope       []string  `json:"scope"`
	Status      string    `json:"status"`
	Confirmed   int       `json:"confirmed"`
	Negative    int       `json:"negative"`
	Review      int       `json:"review"`
	Dismissed   int       `json:"dismissed"`
	CritHigh    int       `json:"crit_high"`
	CoveredDims int       `json:"covered_dims"`
	TotalTokens int64     `json:"total_tokens"`
	Traffic     int       `json:"traffic"`
	Rounds      int       `json:"rounds"`
	CreatedAt   time.Time `json:"created_at"`
}

type overviewData struct {
	Generated    time.Time     `json:"generated_at"`
	StatusFilter string        `json:"status_filter"`
	Rows         []overviewRow `json:"rows"`
	// 合计
	Tasks       int   `json:"tasks"`
	Confirmed   int   `json:"confirmed"`
	Negative    int   `json:"negative"`
	Review      int   `json:"review"`
	Dismissed   int   `json:"dismissed"`
	CritHigh    int   `json:"crit_high"`
	TotalTokens int64 `json:"total_tokens"`
	Traffic     int   `json:"traffic"`
	// 覆盖维度并集: dim -> 覆盖它的任务数
	DimUnion map[string]int `json:"dim_union"`
}

func (s *Server) buildOverview(ctx context.Context, statusFilter string) (*overviewData, error) {
	od := &overviewData{Generated: time.Now(), StatusFilter: statusFilter, DimUnion: map[string]int{}}
	// ★ #201: 汇总与任务列表同口径 —— 已归档(测试/演示)任务不进客户交付汇总。
	q := `SELECT id FROM tasks WHERE archived_at IS NULL`
	args := []any{}
	if statusFilter != "" {
		q += ` AND status=$1`
		args = append(args, statusFilter)
	}
	q += ` ORDER BY created_at`
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()

	for _, id := range ids {
		// 汇总只需计数与覆盖, 不做佐证留痕/资产聚合 —— 用轻量查询。
		rd, err := s.buildReportLite(ctx, id)
		if err != nil {
			continue
		}
		row := overviewRow{
			TaskID: rd.TaskID, Title: rd.Title, Scope: rd.Scope, Status: rd.Status,
			Confirmed: len(rd.Confirmed), Negative: len(rd.Negative), Review: len(rd.Review),
			Dismissed:   len(rd.Dismissed),
			CritHigh:    rd.ConfirmedSev["critical"] + rd.ConfirmedSev["high"],
			CoveredDims: len(rd.Coverage.Covered), TotalTokens: rd.TotalTokens,
			Traffic: rd.Traffic.Total, Rounds: rd.Rounds, CreatedAt: rd.CreatedAt,
		}
		for _, d := range rd.Coverage.Covered {
			od.DimUnion[d]++
		}
		od.Rows = append(od.Rows, row)
		od.Tasks++
		od.Confirmed += row.Confirmed
		od.Negative += row.Negative
		od.Review += row.Review
		od.Dismissed += row.Dismissed
		od.CritHigh += row.CritHigh
		od.TotalTokens += row.TotalTokens
		od.Traffic += row.Traffic
	}
	return od, nil
}

// buildReportLite: 汇总专用轻量聚合 —— 三分区计数 + 覆盖 + tokens + 流量总数,
// 跳过资产/审批/佐证留痕(汇总不需要, 避免 N 任务 × 全量 traffic 扫描)。
func (s *Server) buildReportLite(ctx context.Context, taskID string) (*reportData, error) {
	rd := &reportData{
		TaskID: taskID, Generated: time.Now(),
		SevCount: map[string]int{}, ConfirmedSev: map[string]int{},
		Traffic: reportTrafficStat{Hosts: map[string]int{}, DenyReason: map[string]int{}},
	}
	var scopeB []byte
	err := s.pool.QueryRow(ctx, `
		SELECT title, goal, scope, status, coalesce(result,''), created_at, updated_at,
		       coalesce(authz_note,''), acknowledged_at
		FROM tasks WHERE id=$1`, taskID).
		Scan(&rd.Title, &rd.Goal, &scopeB, &rd.Status, &rd.Result, &rd.CreatedAt, &rd.UpdatedAt,
			&rd.AuthzNote, &rd.AcknowledgedAt)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(scopeB, &rd.Scope)

	if rows, err := s.pool.Query(ctx, `
		SELECT id, title, severity, detail, evidence, status, verified, corroborated, contradicted
		FROM findings WHERE task_id=$1`, taskID); err == nil {
		for rows.Next() {
			var f reportFinding
			// ★ #204: 装载 status —— 汇总分区必须与单任务报告同口径反映人工裁决
			// (驳回/人工确认), 否则客户拿到的汇总与单任务报告对不上。
			if rows.Scan(&f.ID, &f.Title, &f.Severity, &f.Detail, &f.Evidence,
				&f.Status, &f.Verified, &f.Corroborated, &f.Contradicted) == nil {
				rd.Findings = append(rd.Findings, f)
			}
		}
		rows.Close()
	}
	partitionFindings(rd) // 与单任务报告同一判定入口, 口径一致
	_ = s.pool.QueryRow(ctx, `SELECT count(*) FROM traffic WHERE task_id=$1`, taskID).Scan(&rd.Traffic.Total)
	_ = s.pool.QueryRow(ctx, `SELECT count(*), coalesce(max(round),0) FROM intents WHERE task_id=$1`, taskID).
		Scan(&rd.Intents, &rd.Rounds)
	_ = s.pool.QueryRow(ctx, `SELECT coalesce(sum(prompt_tokens+completion_tokens),0) FROM llm_usage WHERE task_id=$1`, taskID).
		Scan(&rd.TotalTokens)
	gaps, covered := s.coverageSplit(ctx, taskID)
	rd.Coverage.Covered = covered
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
	return rd, nil
}

func (s *Server) exportOverview(w http.ResponseWriter, r *http.Request) {
	format := strings.ToLower(r.URL.Query().Get("format"))
	if format == "" {
		format = "html"
	}
	L, lang := reportLang(r)
	statusFilter := r.URL.Query().Get("status")
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	od, err := s.buildOverview(ctx, statusFilter)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	stamp := od.Generated.Format("20060102-1504")
	base := fmt.Sprintf("MrRight-Overview-%s-%s", lang, stamp)
	switch format {
	case "json":
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+base+`.json"`)
		_ = json.NewEncoder(w).Encode(od)
	case "md":
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+base+`.md"`)
		_, _ = w.Write([]byte(renderOverviewMarkdown(od, L, lang)))
	case "html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+base+`.html"`)
		_, _ = w.Write([]byte(renderOverviewHTML(od, L, lang)))
	default:
		writeErr(w, 400, "format must be md|html|json")
	}
}

func renderOverviewMarkdown(od *overviewData, L reportLabels, lang string) string {
	zh := lang == "zh"
	var sb strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&sb, f, a...) }
	w("# %s\n\n", zhLabel(zh, "Mr.Right 跨任务汇总报告", "Mr.Right Cross-Task Overview"))
	w("%s: %s", zhLabel(zh, "生成时间", "Generated"), od.Generated.Format("2006-01-02 15:04 MST"))
	if od.StatusFilter != "" {
		w(" · %s: %s", zhLabel(zh, "状态筛选", "Status filter"), od.StatusFilter)
	}
	w("\n\n")
	w("| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n|---|---|---|---|---|---|---|---|---|---|\n",
		zhLabel(zh, "任务", "Task"), zhLabel(zh, "范围", "Scope"),
		L.ConfirmedL, L.NegativeL, L.ReviewL, L.DismissedL, "C/H",
		zhLabel(zh, "覆盖维度", "Covered dims"), "Tokens", zhLabel(zh, "流量", "Traffic"))
	for _, row := range od.Rows {
		w("| %s | %s | %d | %d | %d | %d | %d | %d | %s | %d |\n",
			mdEscape(row.Title), mdEscape(strings.Join(row.Scope, ", ")),
			row.Confirmed, row.Negative, row.Review, row.Dismissed, row.CritHigh,
			row.CoveredDims, fmtTokens(row.TotalTokens), row.Traffic)
	}
	w("| **%s** | | **%d** | **%d** | **%d** | **%d** | **%d** | | **%s** | **%d** |\n\n",
		zhLabel(zh, "合计", "Total"), od.Confirmed, od.Negative, od.Review, od.Dismissed, od.CritHigh,
		fmtTokens(od.TotalTokens), od.Traffic)

	w("## %s\n\n", zhLabel(zh, "覆盖维度并集（至少一个任务覆盖）", "Coverage union (covered by ≥1 task)"))
	dims := make([]string, 0, len(od.DimUnion))
	for d := range od.DimUnion {
		dims = append(dims, d)
	}
	sort.Slice(dims, func(i, j int) bool {
		if od.DimUnion[dims[i]] != od.DimUnion[dims[j]] {
			return od.DimUnion[dims[i]] > od.DimUnion[dims[j]]
		}
		return dims[i] < dims[j]
	})
	w("| %s | %s |\n|---|---|\n", zhLabel(zh, "维度", "Dimension"), zhLabel(zh, "覆盖任务数", "Tasks covering"))
	for _, d := range dims {
		w("| %s | %d/%d |\n", d, od.DimUnion[d], od.Tasks)
	}
	w("\n> %s\n", L.CovNote)
	return sb.String()
}

func renderOverviewHTML(od *overviewData, L reportLabels, lang string) string {
	zh := lang == "zh"
	e := html.EscapeString
	var sb strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&sb, f, a...) }
	w(`<!DOCTYPE html><html lang="%s"><head><meta charset="UTF-8"><title>%s</title><style>
body{font-family:-apple-system,"PingFang SC","Segoe UI",sans-serif;color:#1f2328;background:#eaeef2;font-size:14px;line-height:1.6}
.page{max-width:1000px;margin:24px auto;background:#fff;padding:40px 48px;border-radius:8px;box-shadow:0 1px 4px rgba(31,35,40,.12)}
h1{font-size:24px;margin-bottom:4px}h2{font-size:18px;margin:28px 0 12px;border-bottom:2px solid #d0d7de;padding-bottom:6px}
.sub{color:#57606a;font-size:13px}
table{width:100%%;border-collapse:collapse;font-size:13px;margin:10px 0}
th{background:#f6f8fa;text-align:left;padding:8px 10px;border:1px solid #d0d7de}
td{padding:8px 10px;border:1px solid #d0d7de;vertical-align:top}
td.num{text-align:right;font-family:ui-monospace,Menlo,monospace}
.toolbar{max-width:1000px;margin:16px auto 0;text-align:right}
.toolbar button{background:#0969da;color:#fff;border:0;border-radius:6px;padding:8px 18px;font-size:13px;cursor:pointer}
@media print{body{background:#fff}.page{box-shadow:none;margin:0;max-width:none}.toolbar{display:none}}
</style></head><body>
<div class="toolbar"><button onclick="window.print()">🖨 %s</button></div>
<div class="page"><h1>%s</h1><p class="sub">%s: %s`,
		lang, e(zhLabel(zh, "Mr.Right 跨任务汇总报告", "Mr.Right Cross-Task Overview")),
		zhLabel(zh, "打印 / 存为 PDF", "Print / Save as PDF"),
		e(zhLabel(zh, "Mr.Right 跨任务汇总报告", "Mr.Right Cross-Task Overview")),
		e(zhLabel(zh, "生成时间", "Generated")), od.Generated.Format("2006-01-02 15:04 MST"))
	if od.StatusFilter != "" {
		w(" · %s: %s", e(zhLabel(zh, "状态筛选", "Status filter")), e(od.StatusFilter))
	}
	w(`</p>`)
	w(`<table><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>C/H</th><th>%s</th><th>Tokens</th><th>%s</th></tr>`,
		e(zhLabel(zh, "任务", "Task")), e(zhLabel(zh, "范围", "Scope")),
		e(L.ConfirmedL), e(L.NegativeL), e(L.ReviewL), e(L.DismissedL),
		e(zhLabel(zh, "覆盖维度", "Covered dims")), e(zhLabel(zh, "流量", "Traffic")))
	for _, row := range od.Rows {
		w(`<tr><td>%s</td><td class="sub">%s</td><td class="num">%d</td><td class="num">%d</td><td class="num">%d</td><td class="num">%d</td><td class="num">%d</td><td class="num">%d</td><td class="num">%s</td><td class="num">%d</td></tr>`,
			e(row.Title), e(strings.Join(row.Scope, ", ")),
			row.Confirmed, row.Negative, row.Review, row.Dismissed, row.CritHigh,
			row.CoveredDims, fmtTokens(row.TotalTokens), row.Traffic)
	}
	w(`<tr><td><b>%s</b></td><td></td><td class="num"><b>%d</b></td><td class="num"><b>%d</b></td><td class="num"><b>%d</b></td><td class="num"><b>%d</b></td><td class="num"><b>%d</b></td><td></td><td class="num"><b>%s</b></td><td class="num"><b>%d</b></td></tr></table>`,
		e(zhLabel(zh, "合计", "Total")), od.Confirmed, od.Negative, od.Review, od.Dismissed, od.CritHigh,
		fmtTokens(od.TotalTokens), od.Traffic)

	w(`<h2>%s</h2>`, e(zhLabel(zh, "覆盖维度并集（至少一个任务覆盖）", "Coverage union (covered by ≥1 task)")))
	dims := make([]string, 0, len(od.DimUnion))
	for d := range od.DimUnion {
		dims = append(dims, d)
	}
	sort.Slice(dims, func(i, j int) bool {
		if od.DimUnion[dims[i]] != od.DimUnion[dims[j]] {
			return od.DimUnion[dims[i]] > od.DimUnion[dims[j]]
		}
		return dims[i] < dims[j]
	})
	w(`<table><tr><th>%s</th><th style="width:160px">%s</th></tr>`,
		e(zhLabel(zh, "维度", "Dimension")), e(zhLabel(zh, "覆盖任务数", "Tasks covering")))
	for _, d := range dims {
		w(`<tr><td>%s</td><td class="num">%d/%d</td></tr>`, e(d), od.DimUnion[d], od.Tasks)
	}
	w(`</table><p class="sub">%s</p></div></body></html>`, e(L.CovNote))
	return sb.String()
}
