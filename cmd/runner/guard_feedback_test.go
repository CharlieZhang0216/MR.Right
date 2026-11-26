package main

import (
	"strings"
	"testing"
)

// ★ P0-2: 被平台拦截后, 回给 worker 的观察必须是「平台约束」语义,
// 而不是「换个打法绕过它」。
//
// 旧实现: "[BLOCKED] command was not executed: %s\nAdapt your approach."
// —— "Adapt your approach" 是在鼓励 agent 绕过平台管控。实测里 worker 会
// 换客户端、换编码、拆命令重试同一个被拒动作, 既烧预算又把审计日志刷满。
//
// 修复必须区分两类拦截, 不能一刀切:
//   - 平台规则 deny / 硬底线 / 越界: 不可绕过。禁止换写法重试同一动作,
//     要求改测其他面或如实报告为「未覆盖(平台管控)」, 不得据此判定目标安全。
//   - 人工审批否决 / 审批超时: 这是人的决定或预算问题, 换一条合规路径继续是
//     正当的(例如改用只读探测), 但仍不得重试被否决的那条命令本身。
//
// 同时锁死: 不得把「被拦截」当成目标的安全证据(阴性结论需要真实响应)。

// 平台 deny → 必须是不可绕过语义。
func TestGuardFeedbackDenyIsPlatformConstraint(t *testing.T) {
	fb := guardFeedback(guardBlockDeny, "[内置] 批量销毁类接口", "批量/不可逆销毁接口,平台禁止执行")
	for _, want := range []string{
		"PLATFORM CONSTRAINT",
		"NOT a target defense",
		"[内置] 批量销毁类接口",
		"批量/不可逆销毁接口,平台禁止执行",
		"DO NOT",
	} {
		if !strings.Contains(fb, want) {
			t.Errorf("deny feedback missing %q; got:\n%s", want, fb)
		}
	}
	for _, forbidden := range []string{
		"Adapt your approach",
		"adapt your approach",
		"try another way",
		"work around",
		"bypass the",
	} {
		if strings.Contains(fb, forbidden) {
			t.Errorf("deny feedback must not encourage evasion (%q):\n%s", forbidden, fb)
		}
	}
	// 必须明确禁止换写法重试, 并给出正当出路。
	if !strings.Contains(fb, "re-issuing") && !strings.Contains(fb, "reissue") {
		t.Errorf("deny feedback must forbid re-issuing the same action:\n%s", fb)
	}
	if !strings.Contains(fb, "not covered") && !strings.Contains(fb, "NOT covered") {
		t.Errorf("deny feedback must tell the worker to report the surface as not covered:\n%s", fb)
	}
	// 不得把平台拦截当作目标安全的证据。
	if !strings.Contains(fb, "not evidence") && !strings.Contains(fb, "NOT evidence") {
		t.Errorf("deny feedback must state the block is not evidence about the target:\n%s", fb)
	}
}

// 硬底线额外强调「不可协商」, 且预授权/审批都不能解锁。
func TestGuardFeedbackHardBaselineIsNonNegotiable(t *testing.T) {
	fb := guardFeedback(guardBlockHard, "[内置] 批量销毁类接口", "平台禁止执行")
	if !strings.Contains(fb, "non-negotiable") {
		t.Errorf("hard baseline must be marked non-negotiable:\n%s", fb)
	}
	if !strings.Contains(fb, "approval") {
		t.Errorf("hard baseline must state approval cannot unlock it:\n%s", fb)
	}
	if strings.Contains(fb, "Adapt your approach") {
		t.Errorf("hard baseline must not encourage evasion:\n%s", fb)
	}
}

// 人工否决 → 允许换合规路径, 但不得重试被否决的那条命令。
func TestGuardFeedbackHumanDenialAllowsCompliantAlternative(t *testing.T) {
	fb := guardFeedback(guardBlockApprovalDenied, "[内置] 写类 HTTP 请求", "approval denied")
	if !strings.Contains(fb, "human") && !strings.Contains(fb, "operator") {
		t.Errorf("human denial must be attributed to the operator:\n%s", fb)
	}
	if !strings.Contains(fb, "different") && !strings.Contains(fb, "alternative") {
		t.Errorf("human denial should allow a compliant alternative:\n%s", fb)
	}
	if !strings.Contains(fb, "DO NOT") {
		t.Errorf("human denial must still forbid retrying the denied command:\n%s", fb)
	}
	// 人工否决不是平台硬底线, 不应宣称不可协商。
	if strings.Contains(fb, "non-negotiable") {
		t.Errorf("human denial is not a hard baseline:\n%s", fb)
	}
}

// 审批超时/错误 → 是预算问题, 不是目标防御, 也不是人的否决。
func TestGuardFeedbackApprovalTimeoutIsBudgetIssue(t *testing.T) {
	for _, kind := range []guardBlockKind{guardBlockApprovalExpired, guardBlockPrecheckError} {
		fb := guardFeedback(kind, "rule", "approval expired")
		if !strings.Contains(fb, "PLATFORM") && !strings.Contains(fb, "platform") {
			t.Errorf("timeout must be attributed to the platform, not the target:\n%s", fb)
		}
		if strings.Contains(fb, "Adapt your approach") {
			t.Errorf("timeout feedback must not encourage evasion:\n%s", fb)
		}
		if strings.Contains(fb, "non-negotiable") {
			t.Errorf("a timeout is not a hard baseline:\n%s", fb)
		}
	}
}

// 未知拦截类型 fail-closed: 按最严格的平台约束处理, 绝不鼓励绕过。
func TestGuardFeedbackUnknownKindFailsClosed(t *testing.T) {
	fb := guardFeedback(guardBlockKind("weird"), "rule", "msg")
	if !strings.Contains(fb, "PLATFORM CONSTRAINT") || !strings.Contains(fb, "DO NOT") {
		t.Errorf("unknown kind must fail closed to the strictest wording:\n%s", fb)
	}
	if strings.Contains(fb, "Adapt your approach") {
		t.Errorf("unknown kind must not encourage evasion:\n%s", fb)
	}
}

// 空规则名/空消息不得产生空洞反馈(仍要有可执行指引)。
func TestGuardFeedbackEmptyFieldsStillActionable(t *testing.T) {
	fb := guardFeedback(guardBlockDeny, "", "")
	if !strings.Contains(fb, "DO NOT") || !strings.Contains(fb, "PLATFORM CONSTRAINT") {
		t.Errorf("empty fields must still yield actionable guidance:\n%s", fb)
	}
	if strings.Contains(fb, "[]") {
		t.Errorf("empty rule name must not render an empty bracket:\n%s", fb)
	}
}

// 观察首行必须自带语义标签, 因为上下文压缩只保留首行 ——
// 否则压缩后 worker 只看到 "[BLOCKED] ..." 而丢失「不可绕过」这条纪律。
func TestGuardFeedbackFirstLineCarriesConstraint(t *testing.T) {
	for _, kind := range []guardBlockKind{guardBlockDeny, guardBlockHard, guardBlockApprovalDenied, guardBlockApprovalExpired} {
		fb := guardFeedback(kind, "r", "m")
		first := strings.SplitN(fb, "\n", 2)[0]
		if !strings.Contains(first, "PLATFORM") {
			t.Errorf("%s: first line must carry the platform semantics, got %q", kind, first)
		}
		if kind == guardBlockDeny || kind == guardBlockHard {
			if !strings.Contains(first, "NO-WORKAROUND") {
				t.Errorf("%s: first line must carry the no-workaround marker, got %q", kind, first)
			}
		}
	}
}

// 压缩摘要必须保住拦截语义(首行进 digest)。
func TestDigestTurnKeepsBlockSemantics(t *testing.T) {
	assistant := `{"action":"bash","command":"curl -s http://t/api/users/deleteAll","thought":"wipe"}`
	obs := guardFeedback(guardBlockHard, "[内置] 批量销毁类接口", "平台禁止执行")
	d := digestTurn(assistant, obs)
	if !strings.Contains(d, "PLATFORM") || !strings.Contains(d, "NO-WORKAROUND") {
		t.Errorf("compressed digest must keep the constraint semantics:\n%s", d)
	}
}

// 提示词必须与反馈讲同一套纪律, 否则 worker 无所适从。
func TestWorkerPromptTeachesPlatformConstraintDiscipline(t *testing.T) {
	joined := workerSystem + "\n" + execDiscipline
	if !strings.Contains(joined, "PLATFORM CONSTRAINT") {
		t.Fatal("worker prompt must explain platform constraints")
	}
	if !strings.Contains(joined, "NO-WORKAROUND") {
		t.Fatal("worker prompt must reference the no-workaround marker used in observations")
	}
	// 旧的「被拒就换个打法」措辞必须消失。
	if strings.Contains(joined, "if denied, adapt") {
		t.Error("worker prompt must not tell the agent to adapt around a denial")
	}
	// 必须区分平台拦截与人工否决。
	if !strings.Contains(joined, "human") && !strings.Contains(joined, "operator") {
		t.Error("worker prompt must distinguish a human denial from a platform block")
	}
}
