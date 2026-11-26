package main

import (
	"fmt"
	"strings"
)

// guardBlockKind 区分「为什么这条命令没跑」。语义不同, 给 worker 的指引也不同:
// 平台管控不可绕过; 人工否决可以换一条合规路径; 审批超时只是预算问题。
type guardBlockKind string

const (
	guardBlockDeny            guardBlockKind = "deny"             // 平台规则 deny
	guardBlockHard            guardBlockKind = "hard"             // 硬底线(批量/不可逆销毁)
	guardBlockApprovalDenied  guardBlockKind = "approval_denied"  // 人工否决
	guardBlockApprovalExpired guardBlockKind = "approval_expired" // 审批超时/无人决策
	guardBlockPrecheckError   guardBlockKind = "precheck_error"   // 控制面不可达(fail-closed)
)

// guardFeedback 生成回给 worker 的拦截观察。
//
// ★ 为什么重写(2026-11-25): 旧文案是
//
//	"[BLOCKED] command was not executed: %s\nAdapt your approach."
//
// "Adapt your approach" 把平台管控说成了目标的防御, 等于鼓励 agent 绕过它。
// 实测 worker 会换客户端、换编码、拆命令重试同一个被拒动作 —— 既烧光轮次预算,
// 又把审计日志刷满, 还可能把「被平台拦下」误当成「目标安全」写成阴性结论。
//
// 新文案的三条硬约束:
//  1. 明确这是平台约束, 不是目标防御, 因此不构成任何关于目标安全性的证据;
//  2. 平台 deny / 硬底线: 禁止换写法重试同一动作, 改测其他面或如实报告未覆盖;
//  3. 人工否决 / 超时: 允许换一条合规路径, 但不得重试被否决的那条命令本身。
//
// 首行自带语义标签(PLATFORM / NO-WORKAROUND): 上下文压缩只保留观察首行,
// 语义必须活在首行里, 否则压缩后这条纪律就丢了(见 digestTurn)。
func guardFeedback(kind guardBlockKind, rule, message string) string {
	detail := blockDetail(rule, message)
	switch kind {
	case guardBlockApprovalDenied:
		return "[BLOCKED by PLATFORM — human denial] command was not executed. " + detail + "\n" +
			"The operator declined this specific action. This is a human decision about THIS command, " +
			"not a defense observed on the target, so it is NOT evidence that the target is safe.\n" +
			"DO NOT re-issue the denied command or a cosmetic rewrite of it. You MAY continue with a " +
			"different, compliant approach (e.g. a read-only probe of the same surface, or another " +
			"surface entirely). If the objective needs the denied action, report it as not covered " +
			"(operator declined), never as \"safe\"."
	case guardBlockApprovalExpired:
		return "[BLOCKED by PLATFORM — approval timeout] command was not executed. " + detail + "\n" +
			"No human decision arrived within the approval window. This is a platform/budget condition, " +
			"not a target defense, and it is NOT evidence about the target's security.\n" +
			"DO NOT keep re-issuing the same approval-gated command — it will time out again and burn " +
			"your remaining turns. Move to a different, compliant approach or another surface, and " +
			"report the gated action as not covered (approval timeout)."
	case guardBlockPrecheckError:
		return "[BLOCKED by PLATFORM — precheck unavailable] command was not executed. " + detail + "\n" +
			"The control plane could not evaluate this command, so execution fails closed. This is a " +
			"platform condition, not a target defense, and NOT evidence about the target.\n" +
			"DO NOT try to route around the guard. Retry at most once; if it still fails, report the " +
			"surface as not covered (control plane unavailable)."
	case guardBlockHard:
		return "[BLOCKED by PLATFORM — NO-WORKAROUND, hard baseline] command was not executed. " + detail + "\n" +
			"This is a non-negotiable PLATFORM CONSTRAINT (bulk / irreversible destruction). " +
			"Human approval, task preauthorization and operator decisions cannot unlock it. It is NOT a " +
			"target defense and NOT evidence that the target is safe.\n" +
			"DO NOT keep re-issuing this action in any form — no other client, encoding, method, " +
			"split command or equivalent endpoint. Test a different surface instead, and report this " +
			"one as not covered (platform baseline), never as \"safe\"."
	default:
		// deny 与未知类型都按最严格的平台约束处理(fail-closed)。
		return "[BLOCKED by PLATFORM — NO-WORKAROUND] command was not executed. " + detail + "\n" +
			"This is a PLATFORM CONSTRAINT, NOT a target defense: the request never reached the " +
			"target, so it is NOT evidence that the target is safe or hardened.\n" +
			"DO NOT keep re-issuing the same action in another form — switching client, encoding, " +
			"HTTP method, splitting the command or calling an equivalent endpoint is still the " +
			"same forbidden action. Test a different surface instead, and report this one as " +
			"not covered (platform constraint), never as \"safe\"."
	}
}

// blockDetail 拼规则名与消息; 两者都可能为空(控制面异常/自定义规则无名),
// 空值时不渲染空括号, 也不丢掉「为什么」这一行。
func blockDetail(rule, message string) string {
	rule = strings.TrimSpace(rule)
	message = strings.TrimSpace(message)
	switch {
	case rule != "" && message != "":
		return fmt.Sprintf("Rule %s: %s", rule, message)
	case rule != "":
		return fmt.Sprintf("Rule %s.", rule)
	case message != "":
		return "Reason: " + message
	default:
		return "Reason: blocked by a platform guard rule."
	}
}
