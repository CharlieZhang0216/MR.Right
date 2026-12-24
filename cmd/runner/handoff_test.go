package main

// handoff_test.go —— ask_operator 动作契约。
// 回答 → 原文进观察; skip → 明确跳过指示; expired → 诚实降级指示
// (标注未覆盖, 不伪造答案)。观察文案必须防止 LLM 把平台状态当目标结论。

import (
	"strings"
	"testing"
)

func TestParseAskOperatorAction(t *testing.T) {
	a := parseAction(`{"action":"ask_operator","question":"Do you have test credentials?","context":"login form at /login"}`)
	if a.Action != "ask_operator" || a.Question == "" || a.Context == "" {
		t.Fatalf("ask_operator must parse: %+v", a)
	}
}

func TestHandoffObservation(t *testing.T) {
	// answered: 答案原文 + 使用指示
	obs := handoffObservation("answered", "user=alice pass=wonderland")
	if !strings.Contains(obs, "user=alice pass=wonderland") {
		t.Fatalf("answer must be relayed verbatim: %s", obs)
	}
	if !strings.Contains(obs, "OPERATOR") {
		t.Fatalf("must mark operator provenance: %s", obs)
	}
	// skipped: 明确跳过, 不得当作答案
	obs = handoffObservation("skipped", "")
	if !strings.Contains(strings.ToLower(obs), "skip") {
		t.Fatalf("skip must be explicit: %s", obs)
	}
	if strings.Contains(obs, "OPERATOR ANSWER") {
		t.Fatalf("skip must not look like an answer: %s", obs)
	}
	// expired: 诚实降级 —— 标注未覆盖, 不伪造
	obs = handoffObservation("expired", "")
	low := strings.ToLower(obs)
	if !strings.Contains(low, "no answer") && !strings.Contains(low, "expired") {
		t.Fatalf("expiry must be honest: %s", obs)
	}
	if !strings.Contains(low, "not covered") && !strings.Contains(low, "uncovered") && !strings.Contains(low, "inconclusive") {
		t.Fatalf("expiry must direct honest reporting: %s", obs)
	}
	// 未知状态: 同样诚实
	obs = handoffObservation("weird", "")
	if strings.Contains(obs, "OPERATOR ANSWER") {
		t.Fatalf("unknown status must not fabricate an answer: %s", obs)
	}
}