package server

// report_pro.go —— 专业化渗透报告增强(2026-12-25)。
// CWE 分类 + CVSS v3.1 基础分 + 执行摘要人话叙事。
//
// 信任边界(与平台一贯纪律一致):
//   - worker 显式写回的 cwe/cvss 是 LLM 输出: 只做格式/值域校验后采信,
//     垃圾值静默回退平台推导, 绝不盲信;
//   - 平台推导的 CVSS 是按漏洞类别的保守基础分估计, 不是对目标环境的实测
//     评分 —— 渲染层必须显式标注「估计」, 免责声明同步声明;
//   - CWE/CVSS 只服务确认漏洞与待复核区; 阴性结论不打分类分(已测未破 ≠ 漏洞)。

import (
	"fmt"
	"regexp"
	"strings"
)

// ---------- worker 字段校验 ----------

var cweIDRe = regexp.MustCompile(`^CWE-\d{1,5}$`)

// validWorkerCWE: 只接受 CWE-<数字> 形态(大小写归一)。其余一律视为未提供。
func validWorkerCWE(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	if cweIDRe.MatchString(s) {
		return s
	}
	return ""
}

// validWorkerCVSS: 0 < score <= 10 才采信; 0/越界视为未提供(回退推导)。
func validWorkerCVSS(v float64) float64 {
	if v > 0 && v <= 10 {
		return v
	}
	return 0
}

// ---------- 类别 → CWE / CVSS 基础分 ----------

// proClassMeta: 与 remediationRules 同名类别的专业分类映射。
// CVSS 为该类别典型形态的保守基础分(向量按 AV:N 常见部署假设),
// 未知类别返回空/0 —— 宁可留白也不编造分数。
var proClassMeta = map[string]struct {
	cwe  string
	cvss float64
}{
	"payment-state":      {"CWE-840", 8.1}, // 业务逻辑: 支付状态绕过
	"hardcoded-cred":     {"CWE-798", 9.8}, // 硬编码凭据 → 完全接管
	"otp-leak":           {"CWE-200", 9.1}, // 验证码回显 → 账户接管
	"admin-config":       {"CWE-284", 8.1}, // 管理配置篡改
	"business-limit":     {"CWE-770", 7.5}, // 限额绕过(资源无约束)
	"auto-approve":       {"CWE-841", 8.1}, // 工作流强制缺失(绕过审核)
	"idor":               {"CWE-639", 6.5}, // 对象级授权缺失(读他人数据)
	"reset-token":        {"CWE-640", 9.1}, // 可预测重置令牌 → 接管
	"sql-injection":      {"CWE-89", 9.8},
	"xss":                {"CWE-79", 6.1},
	"path-traversal":     {"CWE-22", 7.5},
	"command-injection":  {"CWE-78", 9.8},
	"ssrf":               {"CWE-918", 8.6},
	"race-condition":     {"CWE-362", 8.1},
	"upload":             {"CWE-434", 8.8},
	"jwt":                {"CWE-347", 9.1},
	"session":            {"CWE-384", 8.1}, // 会话固定
	"info-disclosure":    {"CWE-200", 5.3},
	"csrf":               {"CWE-352", 6.5},
	"cors":               {"CWE-942", 6.5},
	"rate-limiting":      {"CWE-307", 5.3},
	"prototype-pollution": {"CWE-1321", 7.5},
	"numeric":            {"CWE-682", 7.5}, // 计算错误(金额/精度)
	"state-machine":      {"CWE-841", 7.5},
	"authz-header":       {"CWE-290", 8.8}, // 可伪造头绕过鉴权
}

// classifyFinding: 与 remediation() 同一套关键词规则、同一命中顺序,
// 保证「修复建议」「CWE」「CVSS」三者永远出自同一类别判定, 不会互相打架。
func classifyFinding(f reportFinding) string {
	text := strings.ToLower(f.Title + " " + f.Detail)
	for _, rl := range remediationRules {
		for _, re := range rl.res {
			if re.MatchString(text) {
				return rl.name
			}
		}
	}
	return ""
}

// cweOf: worker 合法值优先, 否则按类别推导; 未知类别返回 ""(渲染层留白)。
func cweOf(f reportFinding) string {
	if c := validWorkerCWE(f.CWE); c != "" {
		return c
	}
	if m, ok := proClassMeta[classifyFinding(f)]; ok {
		return m.cwe
	}
	return ""
}

// cvssOf: worker 合法值优先, 否则按类别保守估计; 未知类别返回 0(不编分数)。
func cvssOf(f reportFinding) float64 {
	if v := validWorkerCVSS(f.CVSS); v > 0 {
		return v
	}
	if m, ok := proClassMeta[classifyFinding(f)]; ok {
		return m.cvss
	}
	return 0
}

// cvssBand: CVSS v3.1 定性分级(渲染徽章颜色用, 与 severity 独立)。
func cvssBand(v float64) string {
	switch {
	case v >= 9.0:
		return "critical"
	case v >= 7.0:
		return "high"
	case v >= 4.0:
		return "medium"
	case v > 0:
		return "low"
	default:
		return "none"
	}
}

// proMetaLine: 详情卡里的 CWE/CVSS 元信息片段。两者皆无时返回 ""。
// estimated=true 表示分数来自平台类别推导(必须带估计标注); worker 提供的
// 分数同样标注来源, 客户可自行按环境重评。
func proMetaLine(f reportFinding, zh bool, L reportLabels) string {
	cwe, cvss := cweOf(f), cvssOf(f)
	if cwe == "" && cvss == 0 {
		return ""
	}
	var parts []string
	if cwe != "" {
		parts = append(parts, "CWE: "+cwe)
	}
	if cvss > 0 {
		src := L.CvssWorkerSrc
		if validWorkerCVSS(f.CVSS) == 0 {
			src = L.CvssEstNote
		}
		parts = append(parts, fmt.Sprintf("CVSS v3.1: %.1f (%s) · %s", cvss, strings.ToUpper(cvssBand(cvss)), src))
	}
	return strings.Join(parts, semic(zh))
}

// ---------- 执行摘要人话叙事 ----------

// summaryNarrative: 给「人」读的处置指引 —— 先干什么、注意什么、什么没测。
// 只依据已确认的事实(三分区计数/覆盖缺口), 不夸大不恐吓。
func summaryNarrative(rd *reportData, zh bool) string {
	var parts []string
	nConf := len(rd.Confirmed)
	nCritHigh := rd.ConfirmedSev["critical"] + rd.ConfirmedSev["high"]
	if nConf > 0 {
		top := rd.Confirmed[0] // partition 前已按 severity 稳定排序
		if zh {
			parts = append(parts, fmt.Sprintf(
				"优先处置：建议先修复 %d 个 Critical/High 级确认漏洞（最高优先级：%s），再按严重度依次处理其余 %d 项；每项的修复建议与可复现证据见第 4 节，修复后可用平台重测功能验证。",
				nCritHigh, clipStr(top.Title, 120), nConf-nCritHigh))
		} else {
			parts = append(parts, fmt.Sprintf(
				"Prioritize remediation: fix the %d Critical/High confirmed vulnerabilities first (top priority: %s), then work down the remaining %d by severity. Section 4 gives per-finding remediation and reproducible evidence; use the platform retest feature to verify each fix.",
				nCritHigh, clipStr(top.Title, 120), nConf-nCritHigh))
		}
	}
	if len(rd.Review) > 0 {
		if zh {
			parts = append(parts, fmt.Sprintf("有 %d 项结论待人工复核（证据未验证或与流量矛盾），采信前请先重测确认，不要直接当作漏洞或安全结论使用。", len(rd.Review)))
		} else {
			parts = append(parts, fmt.Sprintf("%d finding(s) need human review (unverified evidence or traffic contradictions); re-test before treating them as either vulnerabilities or safety conclusions.", len(rd.Review)))
		}
	}
	nGap := len(rd.Coverage.Blocked) + len(rd.Coverage.Unexplored) + len(rd.Coverage.ZeroTrafficSurfaces)
	if nGap > 0 {
		if zh {
			parts = append(parts, fmt.Sprintf("覆盖局限：仍有 %d 个攻击面未触达或被前置门槛阻塞（见第 5 节），本次结论不代表这些面已验证安全；补齐凭据/前置条件后建议追加评估。", nGap))
		} else {
			parts = append(parts, fmt.Sprintf("Coverage limits: %d surface(s) were not reached or remain blocked by preconditions (section 5); this report does not certify them as secure — supply the missing credentials/preconditions and re-assess.", nGap))
		}
	}
	if nConf == 0 && len(rd.Review) == 0 {
		if zh {
			parts = append(parts, "本次已测范围内未发现确认漏洞；阴性结论仅代表「已测未破」，业务变更后建议回归复测。")
		} else {
			parts = append(parts, "No confirmed vulnerabilities were found within the tested scope; negative results mean tested-not-exploitable, not permanently secure — re-test after business changes.")
		}
	}
	if zh {
		return strings.Join(parts, "")
	}
	return strings.Join(parts, " ")
}