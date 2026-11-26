package main

import (
	"regexp"
	"strings"
	"testing"
)

// 提示词与审批守卫必须讲同一套语法, 否则 worker 无所适从:
// 教它 -D/-o 抓头 → 守卫拒文件输出 → 卡审批 → 烧光预算(实测回归)。
//
// 本测试锁死契约: 共享执行纪律里的登录/身份模板必须是「单条字面量 curl」,
// 且不得出现文件输出、shell 变量赋值或复合命令形式。
func TestExecDisciplineIdentityTemplateIsLiteral(t *testing.T) {
	// 抽出所有以 curl 开头的示例命令行(缩进模板)。
	var examples []string
	for _, line := range strings.Split(execDiscipline, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "curl ") {
			examples = append(examples, trimmed)
		}
	}
	if len(examples) == 0 {
		t.Fatal("execDiscipline must show at least one literal curl example")
	}
	for _, ex := range examples {
		for _, forbidden := range []string{"-D ", "-o ", "-c ", "--cookie-jar", "--dump-header", "--output"} {
			if strings.Contains(ex, forbidden) {
				t.Errorf("identity example uses file output %q (guard rejects it): %s", forbidden, ex)
			}
		}
		if strings.Contains(ex, "$") {
			t.Errorf("identity example uses a shell variable (guard rejects it): %s", ex)
		}
		for _, op := range []string{";", "&&", "|"} {
			if strings.Contains(ex, op) {
				t.Errorf("identity example is a compound command %q (guard rejects it): %s", op, ex)
			}
		}
	}
}

// 变量赋值型登录模板(BASE=...; curl ...)不得作为示范出现。
func TestExecDisciplineHasNoCompoundLoginPattern(t *testing.T) {
	assign := regexp.MustCompile(`(?m)^\s*[A-Z_]+=\S+;`)
	for _, line := range strings.Split(execDiscipline, "\n") {
		if assign.MatchString(line) && strings.Contains(line, "curl") {
			t.Errorf("compound login template must not be taught as the canonical form: %s", strings.TrimSpace(line))
		}
	}
}

// 免审批格式必须对所有阶段可见: 豁免已按风险而非阶段生效,
// 若条款只写在建模方法论里, 渗透期 worker 拿不到正确形态。
func TestAutoApprovalFormatVisibleInEveryPhase(t *testing.T) {
	if !strings.Contains(execDiscipline, "AUTO-APPROVAL FORMAT") {
		t.Fatal("AUTO-APPROVAL FORMAT must live in the shared execDiscipline, not only in modelingMethodology")
	}
	if !strings.Contains(execDiscipline, "EVERY phase") {
		t.Error("the clause must state it applies in every phase")
	}
	// 组装后: normal(无 extra)、deep、model 三种都必须带上该条款。
	for _, tc := range []struct{ mode, extra string }{
		{"normal", ""},
		{"deep", deepMethodology},
		{"model", modelingMethodology},
	} {
		prompt := execDiscipline + tc.extra
		if !strings.Contains(prompt, "AUTO-APPROVAL FORMAT") {
			t.Errorf("mode=%s prompt lacks the auto-approval format", tc.mode)
		}
	}
}

// 建模段不得再重复一份可能漂移的格式说明, 只引用共享条款。
func TestModelingMethodologyDefersToSharedFormat(t *testing.T) {
	if strings.Contains(modelingMethodology, "AUTO-APPROVAL FORMAT for identity requests") {
		t.Error("modelingMethodology must not duplicate the format clause; it drifts from the guard")
	}
	if !strings.Contains(modelingMethodology, "EXECUTION DISCIPLINE") {
		t.Error("modelingMethodology should point at the shared EXECUTION DISCIPLINE")
	}
}
