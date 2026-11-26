package server

import (
	"testing"

	"github.com/charliezhang0216/mr.right/core/guard"
)

// 身份动作豁免必须按「命令形态风险」判定, 而不是按执行阶段。
//
// 回归背景(实测): 同一条严格字面量 login curl, 守卫判定 whitelisted=true,
// 但 internalPrecheck 只在 mode=="model" 时放行 → 渗透期(normal)登录卡人工
// 审批 → 无人值守 expired → 拿不到会话 → 后续越权/篡改全部无法开展。
// 真实数据: run-C 矩阵 39 格全 pending / 渗透意图 2 / 非 info 检出 0;
// 而有人批准过一次的任务(记忆接管)检出 10~23。登录的风险不随阶段变化。
func TestIdentityExemptionIsRiskBasedNotPhaseBased(t *testing.T) {
	login := `curl -s -i -X POST http://192.0.2.10:3000/api/auth/login -H 'Content-Type: application/json' -d '{"phone":"13900000003","password":"demo1234"}'`
	if !modelingWriteWhitelisted(login) {
		t.Fatal("fixture must be a recognized literal identity request")
	}
	for _, mode := range []string{"model", "normal", "deep"} {
		if !identityWriteExemptForMode(mode) {
			t.Errorf("mode=%q: a literal identity request must be exempt in every phase; "+
				"risk is decided by command shape, not by stage", mode)
		}
	}
	// 未知/空阶段不能凭空获得豁免(fail-closed)。
	for _, mode := range []string{"", "unknown", "MODEL", "recon"} {
		if identityWriteExemptForMode(mode) {
			t.Errorf("mode=%q: unknown phase must not grant exemption", mode)
		}
	}
}

// 解绑阶段不得放宽任何命令形态边界: deny、自定义审批、敏感路由、
// 复合 shell、文件输出仍必须保持原决定。
func TestIdentityExemptionKeepsCommandBoundaries(t *testing.T) {
	rules := []guard.Rule{
		{Name: "deny fixture", Target: "tool_input", Type: "regex", Pattern: `rm -rf`, Action: "deny", Priority: 10, Enabled: true},
		{Name: "custom approve", Target: "tool_input", Type: "regex", Pattern: `--upload-file`, Action: "approve", Priority: 20, Enabled: true},
		{Name: "[内置] sudo 提权", Target: "tool_input", Type: "regex", Pattern: `\bsudo\b`, Action: "approve", Priority: 50, Enabled: true},
		{Name: "[内置] 写类 HTTP 请求", Target: "tool_input", Type: "regex", Pattern: `\bcurl\b[^|\n]*(-X\s*(POST|PUT|DELETE)|--data|-d\s|-F\s|--upload-file)`, Action: "approve", Priority: 50, Enabled: true},
	}
	for _, tc := range []struct {
		name, command, want string
	}{
		{"literal login", `curl -s -i -X POST http://t/api/auth/login -H 'Content-Type: application/json' -d '{"phone":"13900000001","password":"demo1234"}'`, "allow"},
		{"literal register", `curl -s -X POST http://t/api/auth/register -H 'Content-Type: application/json' -d '{"phone":"13900000002","password":"demo1234"}'`, "allow"},
		{"admin login stays gated", `curl -s -X POST http://t/api/admin/login -d 'username=a&password=b'`, "approve"},
		{"payment login stays gated", `curl -s -X POST http://t/api/payment/login -d 'username=a&password=b'`, "approve"},
		{"compound shell stays gated", `B=http://t; curl -s -X POST $B/api/auth/login -d 'username=a&password=b'`, "approve"},
		{"file output stays gated", `curl -s -i -X POST http://t/api/auth/login -d 'username=a&password=b' -D /tmp/h -o /dev/null`, "approve"},
		{"privilege field stays gated", `curl -s -X POST http://t/api/auth/register -H 'Content-Type: application/json' -d '{"phone":"13900000003","password":"demo1234","role":"admin"}'`, "approve"},
		{"business write stays gated", `curl -s -X POST http://t/api/recharges -H 'Content-Type: application/json' -d '{"amount":"1"}'`, "approve"},
		{"deny never exempted", `curl -s -X POST http://t/api/auth/login -d 'username=rm -rf&password=b'`, "deny"},
		{"sudo keeps its own rule", `sudo curl -s -X POST http://t/api/auth/login -d 'username=a&password=b'`, "approve"},
		{"upload keeps custom rule", `curl -s -X POST http://t/api/auth/login -d 'username=a&password=b' --upload-file /etc/passwd`, "approve"},
	} {
		d := guard.EvaluateCommand(rules, tc.command)
		before := d
		if modelingWriteApprovalWhitelisted(d.Action, d.Rule, tc.command) && identityWriteExemptForMode("normal") {
			d.Action = "allow"
		}
		if d.Action != tc.want {
			t.Errorf("%s: action=%s want=%s (cmd=%s)", tc.name, d.Action, tc.want, tc.command)
		}
		if tc.want != "allow" && d != before {
			t.Errorf("%s: failed exemption mutated decision before=%+v after=%+v", tc.name, before, d)
		}
	}
}
