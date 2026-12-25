package server

// report_pro_test.go —— 专业化渗透报告契约(2026-12-25)。
// 目标: 报告必须是「人能读的专业渗透报告」——
//  1. 每条确认漏洞带 CWE 分类与 CVSS v3.1 基础分(平台保守估计, 明确标注非实测);
//  2. worker 写回的 cwe/cvss/remediation 优先于平台推导(客户/执行面上下文更准);
//  3. 执行摘要必须有人话风险叙事与处置优先级, 不只 KPI 数字;
//  4. CWE/CVSS 标注与修复建议在 zh/en 双渲染中语言纯净、脱敏后不泄密。
// 先红后绿: 本文件先于实现提交时编译失败(缺 cweOf/cvssOf/新字段), 属预期红。

import (
	"strings"
	"testing"
)

// ---------- CWE/CVSS 推导 ----------

func TestCweOfRules(t *testing.T) {
	cases := []struct {
		name, title, want string
	}{
		{"payment", "Payment-state bypass: failed recharge revived via retryToken", "CWE-840"},
		{"hardcoded", "Hardcoded demo admin credentials in frontend", "CWE-798"},
		{"otp", "Account takeover via password-reset code leaked in send-code response", "CWE-200"},
		{"idor", "IDOR: read other users' orders by id tampering", "CWE-639"},
		{"sqli", "SQL injection in search parameter", "CWE-89"},
		{"xss", "Stored XSS in profile display name", "CWE-79"},
		{"traversal", "Path traversal via download filename", "CWE-22"},
		{"rce", "RCE via unsanitized command parameter", "CWE-78"},
		{"ssrf", "SSRF on webhook URL fetch", "CWE-918"},
		{"race", "Race condition double-credits redemption", "CWE-362"},
		{"csrf", "CSRF on funds transfer endpoint", "CWE-352"},
		{"cors", "CORS allows arbitrary origin with credentials", "CWE-942"},
		{"jwt", "JWT alg none accepted", "CWE-347"},
		{"upload", "Upload accepts webshell disguised as image", "CWE-434"},
		{"ratelimit", "No rate limit on login allows credential stuffing", "CWE-307"},
		{"reset", "Password reset token predictable from user id", "CWE-640"},
		{"unknown", "Something odd happened on the thing", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := reportFinding{Title: c.title, Verified: true}
			if got := cweOf(f); got != c.want {
				t.Errorf("cweOf(%q)=%q, want %q", c.title, got, c.want)
			}
		})
	}
}

func TestCweWorkerOverrideValidated(t *testing.T) {
	// worker 显式提供的合法 CWE 优先(执行面上下文更准)。
	f := reportFinding{Title: "SQL injection in search", CWE: "CWE-943", Verified: true}
	if got := cweOf(f); got != "CWE-943" {
		t.Errorf("valid worker CWE must win, got %q", got)
	}
	// 非法/垃圾 CWE 忽略, 回退推导 —— 不盲信 LLM 输出。
	f.CWE = "banana"
	if got := cweOf(f); got != "CWE-89" {
		t.Errorf("garbage worker CWE must fall back to rules, got %q", got)
	}
}

func TestCvssOfRulesAndOverrides(t *testing.T) {
	cases := []struct {
		title string
		want  float64
	}{
		{"Payment-state bypass: failed recharge revived via retryToken", 8.1},
		{"Hardcoded demo admin credentials in frontend", 9.8},
		{"IDOR: read other users' orders by id tampering", 6.5},
		{"SQL injection in search parameter", 9.8},
		{"Stored XSS in profile display name", 6.1},
		{"Race condition double-credits redemption", 8.1},
		{"No rate limit on login allows credential stuffing", 5.3},
		{"Something odd happened on the thing", 0}, // 未知类别: 不编分数
	}
	for _, c := range cases {
		f := reportFinding{Title: c.title, Verified: true}
		if got := cvssOf(f); got != c.want {
			t.Errorf("cvssOf(%q)=%v, want %v", c.title, got, c.want)
		}
	}
	// worker 合法分数优先; 越界/垃圾回退推导。
	f := reportFinding{Title: "SQL injection in search", CVSS: 7.5, Verified: true}
	if got := cvssOf(f); got != 7.5 {
		t.Errorf("valid worker CVSS must win, got %v", got)
	}
	f.CVSS = 11
	if got := cvssOf(f); got != 9.8 {
		t.Errorf("out-of-range worker CVSS must fall back, got %v", got)
	}
	f.CVSS = -1
	if got := cvssOf(f); got != 9.8 {
		t.Errorf("negative worker CVSS must fall back, got %v", got)
	}
}

// ---------- 渲染契约 ----------

// proRD: 含 CWE/CVSS/worker 修复建议的最小报告(数据层全英文, 供双语纯净断言)。
func proRD() *reportData {
	rd := enPunctCleanRD()
	rd.Findings[0].CWE = "CWE-362"
	rd.Findings[0].CVSS = 8.1
	rd.Findings[0].Remediation = "Serialize redemptions with SELECT FOR UPDATE."
	rd.Confirmed[0] = rd.Findings[0]
	return rd
}

func TestMarkdownProFields(t *testing.T) {
	rd := proRD()
	zh := renderMarkdown(rd, labelsZH, "zh")
	for _, want := range []string{"CWE-362", "CVSS", "8.1", "Serialize redemptions"} {
		if !strings.Contains(zh, want) {
			t.Errorf("zh markdown missing %q", want)
		}
	}
	// 平台估计标注必须存在(诚实: 基础分是保守估计, 非目标实测)。
	if !strings.Contains(zh, "估计") {
		t.Error("zh markdown must label platform-estimated CVSS")
	}
	en := renderMarkdown(rd, labelsEN, "en")
	for _, want := range []string{"CWE-362", "CVSS", "8.1", "Serialize redemptions", "estimat"} {
		if !strings.Contains(en, want) {
			t.Errorf("en markdown missing %q", want)
		}
	}
}

func TestHTMLProFields(t *testing.T) {
	rd := proRD()
	for _, tc := range []struct{ lang string; L reportLabels; note string }{
		{"zh", labelsZH, "估计"},
		{"en", labelsEN, "estimat"},
	} {
		h := renderReportHTML(rd, tc.L, tc.lang)
		for _, want := range []string{"CWE-362", "CVSS", "8.1", "Serialize redemptions", tc.note} {
			if !strings.Contains(h, want) {
				t.Errorf("%s html missing %q", tc.lang, want)
			}
		}
		// div 配平不回退(既有契约)。
		if strings.Count(h, "<div") != strings.Count(h, "</div>") {
			t.Errorf("%s html div unbalanced", tc.lang)
		}
	}
}

// worker 未提供 CWE/CVSS 时, 平台按规则推导渲染(不留空白), 且带估计标注。
func TestProFieldsDerivedWhenAbsent(t *testing.T) {
	rd := enPunctCleanRD() // race condition 标题, 无 worker 字段
	h := renderReportHTML(rd, labelsEN, "en")
	if !strings.Contains(h, "CWE-362") || !strings.Contains(h, "8.1") {
		t.Error("platform-derived CWE/CVSS must render when worker fields absent")
	}
}

// ---------- 执行摘要人话叙事 ----------

func TestExecutiveSummaryNarrative(t *testing.T) {
	rd := proRD()
	rd.Coverage.Unexplored = []string{"csrf (cross-site request forgery probes)"}
	zh := renderMarkdown(rd, labelsZH, "zh")
	if !strings.Contains(zh, "优先处置") {
		t.Error("zh summary must give plain-language remediation priority narrative")
	}
	en := renderMarkdown(rd, labelsEN, "en")
	if !strings.Contains(en, "Prioritize") {
		t.Error("en summary must give plain-language remediation priority narrative")
	}
	// 有未触达面时, 摘要必须诚实提示覆盖局限(不装作全测完)。
	if !strings.Contains(zh, "未触达") || !strings.Contains(en, "not reached") {
		t.Error("summary must disclose coverage limits in plain language")
	}
}

// ---------- 脱敏与翻译管线覆盖新字段 ----------

func TestRedactMasksWorkerRemediation(t *testing.T) {
	f := reportFinding{Title: "x", Remediation: "rotate password demo1234 immediately"}
	rd := &reportData{
		Findings:  []reportFinding{f},
		Confirmed: []reportFinding{f},
		Negative:  []reportFinding{f},
		Review:    []reportFinding{f},
	}
	redactReportData(rd, map[string]struct{}{"demo1234": {}})
	for _, sec := range [][]reportFinding{rd.Findings, rd.Confirmed, rd.Negative, rd.Review} {
		if strings.Contains(sec[0].Remediation, "demo1234") {
			t.Error("credential leaked in worker remediation text")
		}
	}
}

func TestTranslationCoversWorkerRemediation(t *testing.T) {
	f := reportFinding{Title: "越权", Remediation: "服务端校验资源属主。"}
	rd := &reportData{Findings: []reportFinding{f}, Confirmed: []reportFinding{f}}
	texts := collectReportTexts(rd)
	found := false
	for _, s := range texts {
		if s == "服务端校验资源属主。" {
			found = true
		}
	}
	if !found {
		t.Error("worker remediation must enter translation corpus")
	}
	applyReportTranslations(rd, map[string]string{"服务端校验资源属主。": "Enforce object ownership server-side."})
	if rd.Findings[0].Remediation != "Enforce object ownership server-side." ||
		rd.Confirmed[0].Remediation != "Enforce object ownership server-side." {
		t.Error("translation must apply to worker remediation in all partitions")
	}
}

// ---------- worker 修复建议优先于关键词库 ----------

func TestRemediationPrefersWorkerText(t *testing.T) {
	f := reportFinding{
		Title: "SQL injection in search", Verified: true,
		Remediation: "Bind parameters in the search DAO.",
	}
	if got := remediation(f, true, labelsZH); got != "Bind parameters in the search DAO." {
		t.Errorf("worker remediation must win over keyword rules, got %q", got)
	}
	// 但阴性/待复核分支仍走专用文案(不给未定论结论开修复处方)。
	f.Contradicted = true
	if got := remediation(f, true, labelsZH); !strings.Contains(got, "复核") {
		t.Errorf("contradicted must still route to retest guidance, got %q", got)
	}
}