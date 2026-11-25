package server

import (
	"testing"

	"github.com/charliezhang0216/mr.right/core/guard"
)

// 任务级预授权: 用户在创建任务时显式声明「授权范围内的写操作无需逐条审批」,
// 解决无人值守冷启动必 expired 的问题。
//
// 与 approval.memory 的区别: memory 需要「首次人工批准」才建立记忆, 冷启动
// 那一次仍必须有人在场。实测无人批准的任务渗透意图 0~2 / 非 info 检出 0。
//
// 安全边界不放松: 预授权只影响内置写类 HTTP 审批; egress scope ACL 仍在网络层
// 默认拒绝一切越界出网; deny 规则与自定义审批一律不受影响。
func TestPreauthorizedWriteDecision(t *testing.T) {
	builtinWrite := "[内置] 写类 HTTP 请求"
	for _, tc := range []struct {
		name              string
		preauth           bool
		action, rule      string
		want              bool
	}{
		{"preauth + builtin write", true, "approve", builtinWrite, true},
		{"no preauth keeps approval", false, "approve", builtinWrite, false},
		{"preauth never lifts deny", true, "deny", "dangerous command", false},
		{"preauth never lifts custom approve", true, "approve", "custom business rule", false},
		{"preauth never lifts sudo rule", true, "approve", "[内置] sudo 提权", false},
		{"preauth ignores allow", true, "allow", builtinWrite, false},
		{"preauth ignores empty rule", true, "approve", "", false},
	} {
		if got := preauthorizedWriteApproval(tc.preauth, tc.action, tc.rule); got != tc.want {
			t.Errorf("%s: got=%v want=%v", tc.name, got, tc.want)
		}
	}
}

// 端到端决定形状: 预授权只把内置写类 approve 变 allow, 其余原样保留。
func TestPreauthorizedWriteKeepsOtherDecisions(t *testing.T) {
	rules := []guard.Rule{
		{Name: "deny fixture", Target: "tool_input", Type: "regex", Pattern: `rm -rf`, Action: "deny", Priority: 10, Enabled: true},
		{Name: "custom upload", Target: "tool_input", Type: "regex", Pattern: `--upload-file`, Action: "approve", Priority: 20, Enabled: true},
		{Name: "[内置] sudo 提权", Target: "tool_input", Type: "regex", Pattern: `\bsudo\b`, Action: "approve", Priority: 50, Enabled: true},
		{Name: "[内置] 写类 HTTP 请求", Target: "tool_input", Type: "regex", Pattern: `\bcurl\b[^|\n]*(-X\s*(POST|PUT|DELETE)|--data|-d\s|-F\s|--upload-file)`, Action: "approve", Priority: 50, Enabled: true},
	}
	for _, tc := range []struct {
		name, command, want string
	}{
		{"business write allowed", `curl -s -X POST http://t/api/recharges -H 'Content-Type: application/json' -d '{"amount":"1"}'`, "allow"},
		{"read stays allow", `curl -s http://t/api/orders`, "allow"},
		{"deny survives preauth", `curl -s -X POST http://t/api/orders -d 'note=rm -rf'`, "deny"},
		{"sudo survives preauth", `sudo curl -s -X POST http://t/api/orders -d 'a=b'`, "approve"},
		{"custom upload survives preauth", `curl -s -X POST http://t/api/orders -d 'a=b' --upload-file /etc/passwd`, "approve"},
	} {
		d := guard.EvaluateCommand(rules, tc.command)
		before := d
		if preauthorizedWriteApproval(true, d.Action, d.Rule) {
			d.Action = "allow"
		}
		if d.Action != tc.want {
			t.Errorf("%s: action=%s want=%s", tc.name, d.Action, tc.want)
		}
		if tc.want != "allow" && d != before {
			t.Errorf("%s: decision mutated before=%+v after=%+v", tc.name, before, d)
		}
	}
}

// 预授权必须是显式的、可留痕的开关, 默认关闭。
func TestPreauthDefaultsOff(t *testing.T) {
	if preauthorizedWriteApproval(false, "approve", "[内置] 写类 HTTP 请求") {
		t.Fatal("preauthorization must default to off")
	}
}

// ★ req.Rule 由 runner 回传, 是不可信输入。预授权判定必须基于 server 侧
// 对命令重新求值的结果, 否则谎报 rule 名就能让 deny/自定义审批被绕过。
func TestPreauthIgnoresClaimedRuleName(t *testing.T) {
	rules := []guard.Rule{
		{Name: "deny fixture", Target: "tool_input", Type: "regex", Pattern: `rm -rf`, Action: "deny", Priority: 10, Enabled: true},
		{Name: "custom upload", Target: "tool_input", Type: "regex", Pattern: `--upload-file`, Action: "approve", Priority: 20, Enabled: true},
		{Name: "[内置] 写类 HTTP 请求", Target: "tool_input", Type: "regex", Pattern: `\bcurl\b[^|\n]*(-X\s*(POST|PUT|DELETE)|--data|-d\s|-F\s|--upload-file)`, Action: "approve", Priority: 50, Enabled: true},
	}
	for _, tc := range []struct {
		name, command, claimedRule string
		wantAllow                  bool
	}{
		// 命令实际命中 deny, 但谎报内置写规则名 → 必须仍然拒绝。
		{"forged rule cannot lift deny", `curl -s -X POST http://t/api/orders -d 'note=rm -rf'`, "[内置] 写类 HTTP 请求", false},
		// 命令实际命中自定义审批, 谎报内置写规则名 → 必须仍走人工。
		{"forged rule cannot lift custom", `curl -s -X POST http://t/api/orders -d 'a=b' --upload-file /etc/passwd`, "[内置] 写类 HTTP 请求", false},
		// 真实内置写请求 → 放行。
		{"genuine builtin write", `curl -s -X POST http://t/api/recharges -d '{"amount":"1"}'`, "[内置] 写类 HTTP 请求", true},
	} {
		d := guard.EvaluateCommand(rules, tc.command)
		// 正确实现: 用重新求值的 d, 而不是 claimedRule。
		if got := preauthorizedWriteApproval(true, d.Action, d.Rule); got != tc.wantAllow {
			t.Errorf("%s: server-evaluated allow=%v want=%v (claimed=%q)", tc.name, got, tc.wantAllow, tc.claimedRule)
		}
		// 反证: 若信任 claimedRule, 前两条会被错误放行。
		if tc.wantAllow == false && preauthorizedWriteApproval(true, "approve", tc.claimedRule) {
			t.Logf("%s: trusting the claimed rule WOULD wrongly allow it — server must re-evaluate", tc.name)
		}
	}
}