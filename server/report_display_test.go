package server

// report_display_test.go —— 客户展示层契约 (#199/#200/#202/#203)。
// 目标: 报告是「交付给客户的正式文档」, 不是内部工单 ——
//  1. 执行摘要不得前置原始任务 goal(含给机器的操作指令); goal 折叠进授权与范围;
//  2. 终态机器口径(partial coverage / planner returned / unresolved gaps)必须中文化;
//  3. 报告有封面(编号/日期/密级)、目录锚点、打印样式;
//  4. worker 英文标题在中文报告附通用类别中文短语(不伪造翻译, 未命中保持原题)。
// 先红后绿: 本文件先于实现提交时编译失败, 属预期红。

import (
	"strconv"
	"strings"
	"testing"
)

// displayRD: 模拟真实客户场景 —— goal 是操作员写给 LLM 的作战指令,
// Result 是英文机器口径。展示层必须把两者都处理成客户可读。
func displayRD() *reportData {
	rd := enPunctCleanRD()
	rd.Goal = "对目标做灰盒渗透。所有 curl 必须带 :3000 端口。读 app.js 摸清前端调用的全部端点。" +
		"测试重点(按业务价值排序): 1. 认证与会话 2. 授权 3. 资金与业务逻辑。不要局限于此清单。"
	rd.Result = "partial coverage: planner returned done/no executable directions; unresolved gaps: info-disclosure, injection, payment-state"
	return rd
}

// DS-01: 执行摘要不得原样前置作战指令式 goal; 摘要以人话叙事开头。
func TestSummaryNoRawOperatorInstructions(t *testing.T) {
	rd := displayRD()
	for _, tc := range []struct {
		name, out string
	}{
		{"zh-html", renderReportHTML(rd, labelsZH, "zh")},
		{"zh-md", renderMarkdown(rd, labelsZH, "zh")},
	} {
		// 摘要章节内不得出现操作指令关键词。
		sec := summarySection(tc.out)
		for _, bad := range []string{"所有 curl 必须", "摸清", "不要局限于此清单", "按业务价值排序"} {
			if strings.Contains(sec, bad) {
				t.Errorf("%s summary must not carry operator instructions (%q)", tc.name, bad)
			}
		}
		// 人话叙事必须在摘要里。
		if !strings.Contains(sec, "优先处置") && !strings.Contains(sec, "未发现确认漏洞") {
			t.Errorf("%s summary must lead with human narrative", tc.name)
		}
	}
}

// DS-02: 原始 goal 完整保留在授权与范围章节(折叠), 审计不丢。
func TestGoalPreservedInAuthzSection(t *testing.T) {
	rd := displayRD()
	h := renderReportHTML(rd, labelsZH, "zh")
	if !strings.Contains(h, "所有 curl 必须带 :3000 端口") {
		t.Error("original goal must remain auditable somewhere in the report")
	}
	if !strings.Contains(h, "<details") {
		t.Error("goal must be collapsed in a details element, not front-and-center")
	}
	md := renderMarkdown(rd, labelsZH, "zh")
	if !strings.Contains(md, "所有 curl 必须带 :3000 端口") {
		t.Error("markdown must also preserve the original goal")
	}
	// goal 在 MD 中必须位于授权章节(第 1 节), 不在摘要(第 2 节)。
	iAuthz := strings.Index(md, "## 1.")
	iSum := strings.Index(md, "## 2.")
	iGoal := strings.Index(md, "所有 curl 必须")
	if !(iAuthz >= 0 && iGoal > iAuthz && iGoal < iSum) {
		t.Error("markdown goal must live inside section 1 (authorization), before section 2")
	}
}

// DS-03: 终态机器口径中文化; 英文报告保持英文; 未知口径原样保留(不伪造)。
func TestMachineResultLocalized(t *testing.T) {
	rd := displayRD()
	h := renderReportHTML(rd, labelsZH, "zh")
	for _, bad := range []string{"partial coverage:", "planner returned", "unresolved gaps:"} {
		if strings.Contains(h, bad) {
			t.Errorf("zh report must not expose machine phrasing %q", bad)
		}
	}
	for _, want := range []string{"部分覆盖", "规划器", "未覆盖缺口"} {
		if !strings.Contains(h, want) {
			t.Errorf("zh report missing localized conclusion %q", want)
		}
	}
	en := renderReportHTML(rd, labelsEN, "en")
	if !strings.Contains(en, "partial coverage") {
		t.Error("en report keeps the original machine phrasing")
	}
	// 未知口径不得被吞掉或伪造。
	if got := localizeResult("something entirely novel", true); got != "something entirely novel" {
		t.Errorf("unknown result must pass through, got %q", got)
	}
	// 维度名中文化。
	if got := localizeResult("unresolved gaps: payment-state, injection", true); !strings.Contains(got, "支付状态") || !strings.Contains(got, "注入") {
		t.Errorf("dimension names must be localized, got %q", got)
	}
}

// DS-04: 封面要素 —— 报告编号/生成日期/密级/目标; 目录锚点可跳转。
func TestCoverAndTOC(t *testing.T) {
	rd := displayRD()
	h := renderReportHTML(rd, labelsZH, "zh")
	for _, want := range []string{"report-cover", "MRR-", "机密", "目录"} {
		if !strings.Contains(h, want) {
			t.Errorf("cover missing %q", want)
		}
	}
	// 目录锚点与章节 id 对应。
	for i := 1; i <= 10; i++ {
		anchor := `href="#sec-` + itoa(i) + `"`
		id := `id="sec-` + itoa(i) + `"`
		if !strings.Contains(h, anchor) || !strings.Contains(h, id) {
			t.Errorf("TOC anchor/target mismatch for section %d", i)
		}
	}
	// 打印样式存在(PDF 导出友好)。
	if !strings.Contains(h, "@media print") {
		t.Error("print stylesheet required for PDF export")
	}
	// 报告编号确定性: 同任务两次渲染一致。
	h2 := renderReportHTML(rd, labelsZH, "zh")
	if reportNumber(rd) != reportNumber(rd) || !strings.Contains(h2, reportNumber(rd)) {
		t.Error("report number must be deterministic per task")
	}
}

// DS-05: 英文标题在中文报告附类别中文短语; 未命中不伪造; EN 报告不加中文。
func TestTitleCategoryHint(t *testing.T) {
	rd := displayRD()
	rd.Findings[0].Title = "IDOR: read other users' orders by id tampering"
	rd.Confirmed[0] = rd.Findings[0]
	h := renderReportHTML(rd, labelsZH, "zh")
	if !strings.Contains(h, "越权") {
		t.Error("zh report must attach a Chinese category hint for IDOR titles")
	}
	en := renderReportHTML(rd, labelsEN, "en")
	if strings.Contains(en, "越权") {
		t.Error("en report must not carry Chinese hints")
	}
	// 未命中标题保持原样, 不伪造翻译。
	if got := titleCategoryHint("Something odd happened on the thing", true); got != "" {
		t.Errorf("unmatched title must have no hint, got %q", got)
	}
	if got := titleCategoryHint("SQL injection in search parameter", true); got == "" {
		t.Error("sqli title must map to a category hint")
	}
}

// summarySection: 提取执行摘要章节正文(跳过目录锚点, 到下一章节为止)。
func summarySection(out string) string {
	markers := []string{`id="sec-2"`, "## 2."}
	for _, m := range markers {
		if i := strings.Index(out, m); i >= 0 {
			rest := out[i:]
			for _, end := range []string{`id="sec-3"`, "## 3."} {
				if j := strings.Index(rest, end); j > 0 {
					return rest[:j]
				}
			}
			return rest
		}
	}
	return out
}

func itoa(i int) string {
	return strconv.Itoa(i)
}
// DS-06: 展示层派生字段三格式一致 —— JSON 消费方拿到与 HTML/MD 同口径的
// 人话叙事/本地化终态/报告编号; 原文保留在 result_raw(审计不丢)。
func TestApplyDisplayFieldsConsistency(t *testing.T) {
	rd := displayRD()
	applyDisplayFields(rd, "zh")
	if rd.SummaryNarrative == "" || !strings.Contains(rd.SummaryNarrative, "优先处置") {
		t.Errorf("zh narrative missing, got %q", rd.SummaryNarrative)
	}
	if strings.Contains(rd.Result, "partial coverage") || !strings.Contains(rd.Result, "部分覆盖") {
		t.Errorf("result must be localized for zh, got %q", rd.Result)
	}
	if !strings.Contains(rd.ResultRaw, "partial coverage") {
		t.Errorf("raw machine result must be preserved, got %q", rd.ResultRaw)
	}
	if !strings.HasPrefix(rd.ReportNumber, "MRR-") {
		t.Errorf("report number missing, got %q", rd.ReportNumber)
	}
	// HTML/MD 渲染层对已本地化文本幂等(不双重处理)。
	h := renderReportHTML(rd, labelsZH, "zh")
	if !strings.Contains(h, rd.SummaryNarrative) && !strings.Contains(h, "优先处置") {
		t.Error("html must carry the same narrative")
	}
	// EN: 叙事英文, result 保持原文, raw 与 result 一致。
	rd2 := displayRD()
	applyDisplayFields(rd2, "en")
	if cjkReportRe.MatchString(rd2.SummaryNarrative) {
		t.Errorf("en narrative must not contain CJK, got %q", rd2.SummaryNarrative)
	}
	if rd2.Result != rd2.ResultRaw {
		t.Errorf("en result must stay verbatim, got %q vs %q", rd2.Result, rd2.ResultRaw)
	}
}

// DS-07 (#204): 人工裁决必须在报告中生效 —— false_positive 不进确认漏洞
// (不抬风险), confirmed 即使机器未验证也进确认区(人工判定优先);
// 两者都从待复核区移出。驳回保留在报告里可审计, 不是删除。
func TestHumanVerdictPartition(t *testing.T) {
	mk := func(title, sev, status string, verified bool) reportFinding {
		return reportFinding{Title: title, Severity: sev, Status: status, Verified: verified}
	}
	rd := &reportData{
		SevCount: map[string]int{}, ConfirmedSev: map[string]int{},
		Findings: []reportFinding{
			mk("Real RCE", "critical", "open", true),
			mk("Bogus rate-limit claim", "medium", "false_positive", true),   // 人工驳回: 证据显示限流存在
			mk("Manually confirmed SQLi", "high", "confirmed", false),        // 人工确认: 机器未验证也采信
			mk("Unverified guess", "high", "open", false),                    // 仍待复核
			mk("Admin API correctly role-gated (negative result)", "info", "open", true),
		},
	}
	partitionFindings(rd)
	if len(rd.Confirmed) != 2 {
		t.Fatalf("confirmed must include human-confirmed and exclude dismissed, got %d", len(rd.Confirmed))
	}
	if rd.ConfirmedSev["high"] != 1 || rd.ConfirmedSev["critical"] != 1 {
		t.Fatalf("confirmed sev wrong: %v", rd.ConfirmedSev)
	}
	if len(rd.Dismissed) != 1 || rd.Dismissed[0].Title != "Bogus rate-limit claim" {
		t.Fatalf("dismissed partition wrong: %+v", rd.Dismissed)
	}
	if len(rd.Review) != 1 || rd.Review[0].Title != "Unverified guess" {
		t.Fatalf("review must only keep the open unverified one, got %+v", rd.Review)
	}
	if len(rd.Negative) != 1 {
		t.Fatalf("negative: %d", len(rd.Negative))
	}
	// 三格式都要呈现驳回区(可审计, 不静默丢弃)。
	h := renderReportHTML(rd, labelsZH, "zh")
	if !strings.Contains(h, "已驳回") || !strings.Contains(h, "Bogus rate-limit claim") {
		t.Error("html must render the dismissed partition")
	}
	md := renderMarkdown(rd, labelsZH, "zh")
	if !strings.Contains(md, "已驳回") || !strings.Contains(md, "Bogus rate-limit claim") {
		t.Error("markdown must render the dismissed partition")
	}
	en := renderReportHTML(rd, labelsEN, "en")
	if !strings.Contains(en, "Dismissed") {
		t.Error("en report must label the dismissed partition")
	}
	// 状态标签: confirmed/false_positive 不得裸英文漏进中文报告。
	if !strings.Contains(h, "已确认") {
		t.Error("zh status label for confirmed missing")
	}
	// ★ 摘要对账: 确认+阴性+待复核+驳回 必须等于总发现数(5), 驳回不得静默消失。
	// 本样本: confirmed 2 / negative 1 / review 1 / dismissed 1 = 5。
	if !strings.Contains(h, "已驳回 1") || !strings.Contains(md, "已驳回 **1**") {
		t.Error("summary must account for the dismissed count so partitions reconcile to total")
	}
	if !strings.Contains(en, "1 dismissed") {
		t.Error("en summary must account for dismissed count")
	}
}
