package server

// report_test.go —— 报告模块回归测试(2026-11-20)。
// 背景: 1011 行渲染 + 关键词修复建议库此前零测试, 实测 demo-wealth 106 条发现
// 暴露子串误配(rce⊂source / negative⊂negative result)、阴性混排、英文残留。
// 本测试固化修正后的行为, 防止回退。

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

func boolPtr(b bool) *bool { return &b }

// ---------- 修复建议对症(词边界 + 特异性排序) ----------

func TestRemediationNoSubstringMisfire(t *testing.T) {
	cases := []struct {
		name    string
		f       reportFinding
		wantNot string // 不应出现的旧误配建议片段
		wantHas string // 应命中的对症建议片段
	}{
		{
			// 旧: "rce"⊂"enforce" → 命令注入建议。新: 应命中 auto-approve。
			name: "enforce_not_rce",
			f: reportFinding{
				Title:    "Customer withdrawals auto-complete and debit balance immediately, bypassing admin review",
				Detail:   "The review threshold is enforced server-side but the create endpoint finalizes instantly.",
				Verified: true,
			},
			wantNot: "shell",
			wantHas: "审核",
		},
		{
			// 旧: "negative result" 的 negative → 数值精度建议。新: 阴性分支。
			name: "negative_result_not_numeric",
			f: reportFinding{
				Title:    "Admin API correctly role-gated against customer forged context (negative result)",
				Detail:   "All forged contexts rejected.",
				Verified: true,
			},
			wantNot: "decimal",
			wantHas: "无需修复",
		},
		{
			// 旧: 泛词 session 抢走 critical 账户接管。新: otp-leak 优先。
			name: "account_takeover_otp_not_session",
			f: reportFinding{
				Title:    "Account takeover via password-reset code leaked in send-code response",
				Detail:   "The send-code endpoint returns the verification code in the response body; session is unrelated.",
				Verified: true,
			},
			wantNot: "重新生成 session",
			wantHas: "验证码",
		},
		{
			name: "payment_state_revive",
			f: reportFinding{
				Title:    "Payment-state bypass: failed recharge revived to success via retryToken credits full amount",
				Detail:   "failed->success flip without payment proof.",
				Verified: true,
			},
			wantHas: "支付",
		},
		{
			name: "hardcoded_demo_admin",
			f: reportFinding{
				Title:    "Hardcoded demo admin credentials in frontend grant full admin access",
				Detail:   "admin.js ships demo admin password.",
				Verified: true,
			},
			wantHas: "硬编码",
		},
		{
			name: "contradicted_goes_retest",
			f: reportFinding{
				Title:        "Upload hardened (negative result)",
				Contradicted: true, Verified: true,
			},
			wantHas: "复核",
		},
		{
			name: "unverified_goes_retest",
			f: reportFinding{
				Title:    "Possible SQL injection in search",
				Verified: false,
			},
			wantHas: "复核",
		},
		{
			// inconclusive 即使 verified 也先复核, 不给对症修复(未定论≠实锤)
			name: "inconclusive_goes_retest",
			f: reportFinding{
				Title:    "Recharge complete-variant bypass testing inconclusive (card creation gate)",
				Detail:   "Blocked by card creation gate; could not verify the complete variant.",
				Verified: true,
			},
			wantHas: "复核",
		},
	}
	L := labelsZH
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := remediation(c.f, true, L)
			if c.wantNot != "" && strings.Contains(got, c.wantNot) {
				t.Errorf("misfire: got %q, must not contain %q", got, c.wantNot)
			}
			if c.wantHas != "" && !strings.Contains(got, c.wantHas) {
				t.Errorf("got %q, want contain %q", got, c.wantHas)
			}
		})
	}
}

func TestRemediationWordBoundary(t *testing.T) {
	// "source"/"enforce"/"resource" 不得触发 rce; "race-safe" 不得触发 race 修复
	// (它是阴性措辞, 走阴性分支)。
	re := kwRe("rce")
	for _, s := range []string{"source code", "enforced", "resource", "divorce"} {
		if re.MatchString(s) {
			t.Errorf("rce boundary misfire on %q", s)
		}
	}
	if !re.MatchString("RCE via upload") {
		t.Error("rce should match standalone RCE")
	}
}

// ---------- 阴性判定 ----------

func TestIsNegativeFinding(t *testing.T) {
	neg := []string{
		"Admin API surface correctly role-gated (negative result)",
		"Recharge completion is idempotent (no double-credit via parallel completes)",
		"Stored XSS not exploitable — output escaped",
		"Injection vectors consistently mitigated",
		"Validation enforced on all amount fields",
		"No bypass found after 40 attempts",
		"Hidden endpoint does not exist",
		// 2026-11-22: worker 惯用尾注/措辞, 曾漏进 confirmed(demo-wealth 实测 5 条)
		"SQL injection not present on products/transactions/transfers params (negative)",
		"Path traversal endpoints absent (negative)",
		"Time-based SQLi probes negative on products/transactions/transfers/risk",
	}
	for _, ti := range neg {
		if !isNegativeFinding(reportFinding{Title: ti}) {
			t.Errorf("should be negative: %q", ti)
		}
	}
	pos := []string{
		"Daily recharge limit bypass via race condition",
		"Account takeover via password-reset code leaked",
		"IDOR: read other users' orders by id tampering",
	}
	for _, ti := range pos {
		if isNegativeFinding(reportFinding{Title: ti}) {
			t.Errorf("should NOT be negative: %q", ti)
		}
	}
}

// ---------- 三分区与风险定级 ----------

func TestPartitionAndRisk(t *testing.T) {
	rd := &reportData{
		SevCount: map[string]int{}, ConfirmedSev: map[string]int{},
		Findings: []reportFinding{
			{Title: "RCE critical", Severity: "critical", Verified: true},
			{Title: "Admin API correctly role-gated (negative result)", Severity: "info", Verified: true},
			{Title: "Race-safe claim", Severity: "info", Verified: true, Contradicted: true},
			{Title: "Unverified guess", Severity: "high", Verified: false},
			// inconclusive 未定论: 即使 verified 也进待复核, 不算确认漏洞
			{Title: "Recharge complete-variant bypass testing inconclusive (card creation gate)", Severity: "info", Verified: true},
			// 阴性措辞压过详情里对历史 inconclusive 的引用
			{Title: "Withdrawal review approve is idempotent/race-safe (negative result)", Severity: "info", Verified: true,
				Detail: "Previously the fund-review workbench was 'inconclusive'. Now reachable; approve is idempotent."},
		},
	}
	partitionFindings(rd)
	if len(rd.Confirmed) != 1 || len(rd.Negative) != 2 || len(rd.Review) != 3 {
		t.Fatalf("partition: conf=%d neg=%d rev=%d, want 1/2/3", len(rd.Confirmed), len(rd.Negative), len(rd.Review))
	}
	// 风险只按确认漏洞: 1 critical → 严重; 待复核的 high 不抬级。
	label, _ := riskOf(rd, true)
	if label != "严重" {
		t.Errorf("risk=%q, want 严重", label)
	}
	// 全阴性/待复核时风险=低(旧实现会被 info 之外的未验证 high 抬级)。
	rd2 := &reportData{ConfirmedSev: map[string]int{}, SevCount: map[string]int{"high": 3}}
	if l, _ := riskOf(rd2, true); l != "低" {
		t.Errorf("risk with no confirmed=%q, want 低", l)
	}
}

// ---------- 凭据脱敏 ----------

func TestRedactCredential(t *testing.T) {
	cases := map[string]string{
		"13800000001 / demo1234": "13800000001 / ******",
		"13800000001/demo1234":   "13800000001/******",
		"admin:pass":             "admin:******",
		"secret":                 "se******",
	}
	for in, want := range cases {
		if got := redactCredential(in); got != want {
			t.Errorf("redact(%q)=%q, want %q", in, got, want)
		}
	}
}

func TestCredentialSecret(t *testing.T) {
	cases := map[string]string{
		"13800000001 / demo1234": "demo1234",
		"13800000001/demo1234":   "demo1234",
		"admin:pass":             "pass",
		"13800000002 demo1234":   "demo1234",
	}
	for in, want := range cases {
		if got := credentialSecret(in); got != want {
			t.Errorf("secret(%q)=%q, want %q", in, got, want)
		}
	}
}

// ---------- rune 安全截断 ----------

func TestClipStrRuneSafe(t *testing.T) {
	s := "中文证据内容abcdef"
	got := clipStr(s, 7) // 7 字节落在"文"(3字节)中间
	if !strings.HasPrefix(s, strings.TrimSuffix(got, "\n…(truncated)")) {
		t.Errorf("clip broke UTF-8: %q", got)
	}
	for _, r := range got {
		if r == '\uFFFD' {
			t.Errorf("replacement char in %q", got)
		}
	}
}

func TestSanitizeFilenameRuneSafe(t *testing.T) {
	long := strings.Repeat("靶机渗透测试报告", 20)
	out := sanitizeFilename(long)
	if len(out) > 60 {
		t.Errorf("len=%d > 60", len(out))
	}
	for _, r := range out {
		if r == '\uFFFD' {
			t.Error("replacement char in filename")
		}
	}
}

// ---------- 双语纯净 ----------

func TestEnglishLabelsNoCJK(t *testing.T) {
	// 英文标签结构体自身不得含中文(证据正文里的靶机响应除外)。
	check := func(name, s string) {
		for _, r := range s {
			if r >= 0x4E00 && r <= 0x9FFF {
				t.Errorf("EN label %s contains CJK: %q", name, s)
				return
			}
		}
	}
	check("CovNote", labelsEN.CovNote)
	check("RemNone", labelsEN.RemNone)
	check("RemRetest", labelsEN.RemRetest)
	check("ContradictedAlert", labelsEN.ContradictedAlert)
	for k, v := range labelsEN.RuleMap {
		check("RuleMap["+k+"]", v)
	}
	for k, v := range labelsEN.StatusMap {
		check("StatusMap["+k+"]", v)
	}
	for k, v := range labelsEN.DeciderMap {
		check("DeciderMap["+k+"]", v)
	}
}

func TestRuleLabelI18n(t *testing.T) {
	zh := ruleLabel("[内置] 写类 HTTP 请求", labelsZH)
	en := ruleLabel("[内置] 写类 HTTP 请求", labelsEN)
	if zh != "[内置] 写类 HTTP 请求" {
		t.Errorf("zh rule=%q", zh)
	}
	if !strings.Contains(en, "write-type HTTP") {
		t.Errorf("en rule=%q, want translated", en)
	}
	// 未知规则原样返回(用户自定义规则不翻译)。
	if ruleLabel("custom-rule", labelsEN) != "custom-rule" {
		t.Error("unknown rule should pass through")
	}
}

func TestApprovalStatusLocalized(t *testing.T) {
	for _, st := range []string{"pending", "approved", "denied", "expired"} {
		if statusLabel(st, labelsZH) == st {
			t.Errorf("zh status %q not localized", st)
		}
		if statusLabel(st, labelsEN) == st {
			t.Errorf("en status %q not localized", st)
		}
	}
	if deciderLabel("approval-memory", labelsEN) != "auto-approved (memory)" {
		t.Error("approval-memory decider not localized")
	}
}

// ---------- 资产语义渲染 ----------

func TestAssetMetaSummaryGate(t *testing.T) {
	a := reportAsset{Kind: "gate", Value: "POST /api/x", Meta: `{"class":"tier","status":403,"resolved":true}`}
	got := assetMetaSummary(a, labelsZH)
	if !strings.Contains(got, "tier") || !strings.Contains(got, "已解除") {
		t.Errorf("gate summary=%q", got)
	}
	a.Meta = `{"class":"balance","status":400}`
	got = assetMetaSummary(a, labelsZH)
	if !strings.Contains(got, "仍阻塞") {
		t.Errorf("blocking gate summary=%q", got)
	}
}

func TestAssetMetaSummaryVariant(t *testing.T) {
	a := reportAsset{Kind: "param-variant", Value: "scene",
		Meta: `{"values":["normal","gift"],"endpoints":["/api/transfers","/api/transfers/{id}"]}`}
	got := assetMetaSummary(a, labelsZH)
	if !strings.Contains(got, "normal") || !strings.Contains(got, "/api/transfers") {
		t.Errorf("variant summary=%q", got)
	}
}

func TestKindLabelNewKinds(t *testing.T) {
	for _, k := range []string{"gate", "surface", "param-variant", "entry", "state"} {
		if kindLabel(k, labelsZH) == k {
			t.Errorf("kind %q not localized", k)
		}
		if kindLabel(k, labelsEN) == k {
			t.Errorf("kind %q not localized (en)", k)
		}
	}
}

// ---------- HTML 结构 ----------

func TestHTMLSinglePageContainer(t *testing.T) {
	rd := &reportData{
		TaskID: "t1", Title: "测试", Scope: []string{"1.2.3.4"},
		Status: "done", Generated: time.Now(), CreatedAt: time.Now(), UpdatedAt: time.Now(),
		SevCount: map[string]int{}, ConfirmedSev: map[string]int{},
		Traffic: reportTrafficStat{Hosts: map[string]int{}, DenyReason: map[string]int{}},
	}
	h := renderReportHTML(rd, labelsZH, "zh")
	if n := strings.Count(h, `<div class="page">`); n != 1 {
		t.Errorf("page containers=%d, want 1 (old bug: 2 opens 1 close)", n)
	}
	// div 配平
	opens := strings.Count(h, "<div")
	closes := strings.Count(h, "</div>")
	if opens != closes {
		t.Errorf("div unbalanced: %d opens vs %d closes", opens, closes)
	}
}

func TestMarkdownEscapesInlineMarks(t *testing.T) {
	got := mdEscape("a*b_c[d]`e|f")
	for _, c := range []string{"*", "_", "[", "]", "`", "|"} {
		if !strings.Contains(got, "\\"+c) {
			t.Errorf("mdEscape did not escape %q: %q", c, got)
		}
	}
}

// ---------- 端点词干佐证 ----------

func TestEndpointStemRe(t *testing.T) {
	got := endpointStemRe.FindAllString("send-code 200 {\"code\":\"512783\"} | forgot 200", -1)
	found := false
	for _, g := range got {
		if g == "send-code" {
			found = true
		}
	}
	if !found {
		t.Errorf("stem extraction missed send-code: %v", got)
	}
}

// ---------- 脱敏顺序回归(2026-11-20) ----------

// TestRedactReportDataMasksLoadedAssets: 复现线上泄露形态 —— 凭据不仅出现在
// credential 资产值里, 还出现在 note/state 资产的 meta、finding 详情/证据、
// 任务结果里("all password demo1234"、"reset to hacked123 then restored to
// demo1234")。redactReportData 必须在切片装载完成后把全部位置打码, 且三分区
// 值拷贝同步重建。此测试锁定"mask 晚于 assets 装载"的语义, 防止回退。
func TestRedactReportDataMasksLoadedAssets(t *testing.T) {
	f := reportFinding{
		Title:    "硬编码演示账户",
		Detail:   "admin.js 泄露 all password demo1234",
		Evidence: "login 13800000001 / demo1234 -> 200",
	}
	rd := &reportData{
		Goal:      "用 demo1234 登录验证",
		Result:    "reset to hacked123 then restored to demo1234",
		Findings:  []reportFinding{f},
		Confirmed: []reportFinding{f},
		Negative:  []reportFinding{f},
		Review:    []reportFinding{f},
		Assets: []reportAsset{
			{Kind: "credential", Value: "13800000001 / demo1234", Meta: "default pwd demo1234"},
			{Kind: "note", Value: "admin.js demo accounts", Meta: "all password demo1234"},
			{Kind: "state", Value: "13800000001 password reset to hacked123 then restored to demo1234"},
		},
		Approvals: []reportApproval{{Command: "curl -d password=demo1234 http://x/login"}},
	}
	secrets := map[string]struct{}{"demo1234": {}, "hacked123": {}}
	redactReportData(rd, secrets)

	leak := func(where, s string) {
		if strings.Contains(s, "demo1234") || strings.Contains(s, "hacked123") {
			t.Errorf("credential leak in %s: %q", where, s)
		}
	}
	leak("goal", rd.Goal)
	leak("result", rd.Result)
	for i, a := range rd.Assets {
		leak("asset.value["+a.Kind+"]", a.Value)
		leak("asset.meta["+a.Kind+"]", a.Meta)
		if a.Kind == "credential" && !strings.Contains(a.Value, "******") {
			t.Errorf("credential asset %d not masked: %q", i, a.Value)
		}
	}
	for _, sec := range [][]reportFinding{rd.Findings, rd.Confirmed, rd.Negative, rd.Review} {
		for _, ff := range sec {
			leak("finding.detail", ff.Detail)
			leak("finding.evidence", ff.Evidence)
		}
	}
	leak("approval.command", rd.Approvals[0].Command)

	// 幂等: 再跑一次不应产生 ****** 叠加或新变化。
	before := rd.Assets[0].Value
	redactReportData(rd, secrets)
	if rd.Assets[0].Value != before {
		t.Errorf("redact not idempotent: %q -> %q", before, rd.Assets[0].Value)
	}
}

// TestRedactReportDataMasksDismissedPartition: #204 新增的 Dismissed(人工驳回)
// 分区同样持有 finding 值拷贝, redact 后必须重建 —— 否则 ?redact=1 对外交付时
// 被驳回发现的证据/详情仍泄漏明文凭据(安全相关, 与其余分区同一口径)。
func TestRedactReportDataMasksDismissedPartition(t *testing.T) {
	f := reportFinding{
		Title:    "注册接口允许特殊字符用户名",
		Detail:   "注册时用 demo1234 作密码, all password demo1234",
		Evidence: "REGISTER user / demo1234 -> 302; reset to hacked123",
		Status:   "false_positive",
	}
	rd := &reportData{
		Findings:  []reportFinding{f},
		Dismissed: []reportFinding{f},
	}
	secrets := map[string]struct{}{"demo1234": {}, "hacked123": {}}
	redactReportData(rd, secrets)
	for _, ff := range rd.Dismissed {
		if strings.Contains(ff.Detail, "demo1234") || strings.Contains(ff.Detail, "hacked123") {
			t.Errorf("credential leak in Dismissed detail: %q", ff.Detail)
		}
		if strings.Contains(ff.Evidence, "demo1234") || strings.Contains(ff.Evidence, "hacked123") {
			t.Errorf("credential leak in Dismissed evidence: %q", ff.Evidence)
		}
	}
	if rd.Findings[0].Detail != rd.Dismissed[0].Detail {
		t.Error("Findings master and Dismissed copy must be masked in sync")
	}
}

// ---------- 英文报告数据层双语(2026-11-30) ----------
//
// 背景: ?lang=en 此前只切换标签结构体, 数据层(标题/目标/发现/证据/资产/覆盖)
// 原样输出 DB 中文 —— 客户拿到的"英文报告"121 处中文片段。修复契约:
//  1. 数据层已译时, EN 渲染输出不得残留任何 CJK(含模板硬编码全角标点);
//  2. 翻译不可用时不得静默混排: 保留原文 + 显式未译标注;
//  3. 证据块里的靶机原文响应是取证事实, 允许保留但必须标注。

// cjkReportRe: 汉字 + 全角/中文标点。·—…“”‘’ 是合法英文排版符号, 不算残留。
var cjkReportRe = regexp.MustCompile(`[\x{4E00}-\x{9FFF}\x{3000}-\x{303F}\x{FF01}-\x{FF60}]`)

// enPunctCleanRD: 数据层全英文(含技术字面量)的报告 —— 用于锁定渲染器
// 自身不得在 EN 模式输出中文标点(（）：，等旧硬编码)。
func enPunctCleanRD() *reportData {
	now := time.Now()
	f := reportFinding{
		ID: "f1", Title: "Race condition double-credits redemption", Severity: "critical",
		Detail:   "Two parallel redeem requests both returned 200; balance doubled.",
		Evidence: "POST /api/holdings/1/redeem -> 200 {\"ok\":true}\nGET /api/me -> balance 4068510",
		Status:   "open", Verified: true, CreatedAt: now,
	}
	rd := &reportData{
		TaskID: "t-en", Title: "demo-wealth grey-box pentest", Scope: []string{"192.0.2.10:3000"},
		Goal:   "Full grey-box assessment with customer and admin accounts.",
		Status: "done", Result: "22 confirmed findings; overall risk critical.",
		AuthzNote: "Internal lab target, ticket QA-1.",
		CreatedAt: now, UpdatedAt: now, Generated: now,
		SevCount: map[string]int{"critical": 1}, ConfirmedSev: map[string]int{"critical": 1},
		Findings: []reportFinding{f}, Confirmed: []reportFinding{f},
		Assets: []reportAsset{
			{Kind: "endpoint", Value: "/api/holdings/{id}/redeem"},
			{Kind: "gate", Value: "POST /api/x", Meta: `{"class":"tier","status":403,"resolved":true}`},
		},
		Approvals: []reportApproval{{Command: "curl -X POST http://x/api", Rule: "[内置] 写类 HTTP 请求", Status: "approved", Decided: "approval-memory", Created: now}},
		Traffic:   reportTrafficStat{Total: 10, Denied: 1, Hosts: map[string]int{"192.0.2.10:3000": 10}, DenyReason: map[string]int{"out-of-scope (not in task scope: 1.2.3.4)": 1}},
		Coverage: reportCoverage{
			Covered:        []string{"authentication", "race-condition"},
			Blocked:        []string{"upload-content (BLOCKED by precondition gate — satisfy the gate through normal business flows, then re-test; NOT covered)"},
			Unexplored:     []string{"csrf (cross-site request forgery probes)"},
			ModulesTouched: []string{"holdings"}, ModulesUntouched: []string{"risk"},
		},
	}
	return rd
}

// TestEnglishRenderNoCJKWhenDataTranslated: 数据层已译时, EN 的 HTML/MD
// 输出必须零 CJK —— 旧渲染器在 EN 模式仍硬编码 （）：， 等全角标点, 此测试先红。
func TestEnglishRenderNoCJKWhenDataTranslated(t *testing.T) {
	rd := enPunctCleanRD()
	for _, tc := range []struct {
		name string
		out  string
	}{
		{"html", renderReportHTML(rd, labelsEN, "en")},
		{"md", renderMarkdown(rd, labelsEN, "en")},
	} {
		if loc := cjkReportRe.FindStringIndex(tc.out); loc != nil {
			start := loc[0] - 60
			if start < 0 {
				start = 0
			}
			t.Errorf("%s EN output contains CJK %q near: ...%s...", tc.name,
				tc.out[loc[0]:loc[1]], tc.out[start:loc[1]+40])
		}
	}
	// 中文报告不受影响: 全角标点照常。
	zh := renderReportHTML(rd, labelsZH, "zh")
	if !strings.Contains(zh, "（") {
		t.Error("zh report should keep fullwidth punctuation")
	}
}

// TestEnglishRenderUntranslatedDataIsFlagged: 翻译管线不可用(空 map)时,
// EN 报告不得静默混排 —— 必须出现显式未译标注, 且原文保留(不丢数据)。
// 先走真实管线的降级路径: 空翻译 map 应用后按管线口径计未译条数。
func TestEnglishRenderUntranslatedDataIsFlagged(t *testing.T) {
	rd := enPunctCleanRD()
	rd.Title = "demo-wealth 灰盒渗透（客户+管理员双账号）"
	rd.Goal = "对目标做全面灰盒渗透测试。"
	rd.Findings[0].Title = "资金赎回竞态条件导致双重入账"
	rd.Confirmed[0].Title = rd.Findings[0].Title
	applyReportTranslations(rd, map[string]string{})
	for _, txt := range collectReportTexts(rd) {
		_ = txt
		rd.Untranslated++
	}
	h := renderReportHTML(rd, labelsEN, "en")
	if !strings.Contains(h, "资金赎回竞态条件导致双重入账") {
		t.Error("original text must be preserved when translation unavailable")
	}
	if !strings.Contains(h, "not translated") && !strings.Contains(h, "untranslated") {
		t.Error("EN report must explicitly flag untranslated source text, not silently mix languages")
	}
	m := renderMarkdown(rd, labelsEN, "en")
	if !strings.Contains(m, "not translated") && !strings.Contains(m, "untranslated") {
		t.Error("EN markdown must flag untranslated source text too")
	}
}

// TestRedactReportDataEmptySecretsStillMasksPattern: 无 credential 资产时,
// 正则兜底仍须覆盖 password/reset to 模式(纯靠模式, 不依赖秘密段清单)。
// 含 "password reset to <值>" 隔词形态 —— 紧邻模式只吃 reset 漏出值, 须整短语兜底。
func TestRedactReportDataEmptySecretsStillMasksPattern(t *testing.T) {
	rd := &reportData{
		Assets: []reportAsset{
			{Kind: "note", Meta: "all password demo1234"},
			{Kind: "state", Value: "reset to hacked123 then restored to demo1234"},
			{Kind: "state", Value: "13800000001 password reset to hacked123 then restored to demo1234"},
		},
	}
	redactReportData(rd, map[string]struct{}{})
	for _, a := range rd.Assets {
		if strings.Contains(a.Meta, "demo1234") || strings.Contains(a.Value, "hacked123") ||
			strings.Contains(a.Value, "demo1234") {
			t.Errorf("pattern fallback failed: %+v", a)
		}
	}
}
