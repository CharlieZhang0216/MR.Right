package guard

import (
	"fmt"
	"sync"
	"testing"
)

func rule(name, target, typ, pattern, action string, prio int, enabled bool) Rule {
	return Rule{Name: name, Target: target, Type: typ, Pattern: pattern, Action: action, Priority: prio, Builtin: true, Enabled: enabled}
}

// ---------- host 面 ----------

func TestEvaluateHost_DenyByFuzzyDomain(t *testing.T) {
	// 真实 seed 同时有 .gov 与 .gov.cn 两条(后缀匹配下 .gov.cn 需独立规则)
	rules := []Rule{
		rule("[vendor] .gov", "host", "fuzzy_domain", ".gov", "deny", 1, true),
		rule("[vendor] .gov.cn", "host", "fuzzy_domain", ".gov.cn", "deny", 1, true),
	}
	cases := []struct {
		host   string
		action string
	}{
		{"www.fbi.gov", "deny"},
		{"fbi.gov", "deny"},            // 精确根域也命中(fuzzy 去前导点)
		{"sub.beijing.gov.cn", "deny"}, // .gov.cn 由第二条规则命中
		{"example.com", "allow"},       // 未命中 → 默认 allow(由 egress scope 白名单再兜底)
		{"gov.example.com", "allow"},   // 前缀不是后缀, 不命中
		{"notgov.com", "allow"},        // 后缀伪装不命中
	}
	for _, c := range cases {
		d := EvaluateHost(rules, c.host)
		if d.Action != c.action {
			t.Errorf("EvaluateHost(%q) = %s, want %s (rule=%s)", c.host, d.Action, c.action, d.Rule)
		}
	}
}

func TestEvaluateHost_PortStripped(t *testing.T) {
	rules := []Rule{rule("mil", "host", "fuzzy_domain", ".mil", "deny", 1, true)}
	if d := EvaluateHost(rules, "base.mil:8443"); d.Action != "deny" {
		t.Errorf("host:port 应剥离端口后匹配, got %s", d.Action)
	}
}

func TestEvaluateHost_PriorityOrderFirstHitWins(t *testing.T) {
	rules := []Rule{
		// 故意乱序放入, 验证排序
		rule("allow-cdn", "host", "fuzzy_domain", ".example.com", "allow", 100, true),
		rule("deny-all-example", "host", "regex", "example\\.com", "deny", 1, true),
	}
	d := EvaluateHost(rules, "cdn.example.com")
	if d.Action != "deny" || d.Rule != "deny-all-example" {
		t.Errorf("priority=1 的 deny 应先命中, got action=%s rule=%s", d.Action, d.Rule)
	}
}

func TestEvaluateHost_DisabledRuleSkipped(t *testing.T) {
	rules := []Rule{rule("off", "host", "fuzzy_domain", ".gov", "deny", 1, false)}
	if d := EvaluateHost(rules, "www.fbi.gov"); d.Action != "allow" {
		t.Errorf("停用的规则不应生效, got %s", d.Action)
	}
}

func TestEvaluateHost_NonHostRulesIgnored(t *testing.T) {
	rules := []Rule{rule("cmd", "tool_input", "regex", "rm", "deny", 1, true)}
	if d := EvaluateHost(rules, "rm.example.com"); d.Action != "allow" {
		t.Errorf("tool_input 规则不应参与 host 评估, got %s", d.Action)
	}
}

func TestEvaluateHost_RegexType(t *testing.T) {
	rules := []Rule{rule("re", "host", "regex", `^.*\.internal\.corp$`, "deny", 5, true)}
	if d := EvaluateHost(rules, "db.internal.corp"); d.Action != "deny" {
		t.Errorf("regex host 规则应命中, got %s", d.Action)
	}
	if d := EvaluateHost(rules, "internal.corp.evil.com"); d.Action != "allow" {
		t.Errorf("regex 锚定应防止后缀伪装, got %s", d.Action)
	}
}

func TestEvaluateHost_InvalidRegexNoPanic(t *testing.T) {
	rules := []Rule{rule("bad", "host", "regex", "([unclosed", "deny", 1, true)}
	if d := EvaluateHost(rules, "anything"); d.Action != "allow" {
		t.Errorf("非法 regex 应静默跳过而非 panic, got %s", d.Action)
	}
}

// ---------- 命令面 ----------

func TestEvaluateCommand_DenyAndApproveAndAllow(t *testing.T) {
	rules := []Rule{
		rule("rmrf", "tool_input", "regex", `(?i)\brm\b[^|;&\n]{0,80}-[a-z]*r[a-z]*f`, "deny", 10, true),
		rule("sudo", "tool_input", "regex", `\bsudo\b`, "approve", 50, true),
		rule("curlpost", "tool_input", "regex", `\bcurl\b[^|\n]*-X\s*POST`, "approve", 50, true),
	}
	cases := []struct {
		cmd    string
		action string
		rule   string
	}{
		{"rm -rf /tmp/data", "deny", "rmrf"},
		{"sudo cat /etc/shadow", "approve", "sudo"},
		{"curl -X POST https://target/api -d 'x'", "approve", "curlpost"},
		{"ls -la && cat /etc/hosts", "allow", ""},
	}
	for _, c := range cases {
		d := EvaluateCommand(rules, c.cmd)
		if d.Action != c.action || (c.rule != "" && d.Rule != c.rule) {
			t.Errorf("EvaluateCommand(%q) = %s/%s, want %s/%s", c.cmd, d.Action, d.Rule, c.action, c.rule)
		}
	}
}

func TestEvaluateCommand_DenyBeatsApproveByPriority(t *testing.T) {
	rules := []Rule{
		rule("sudo", "tool_input", "regex", `\bsudo\b`, "approve", 50, true),
		rule("sudo-rm", "tool_input", "regex", `sudo\s+rm\b`, "deny", 10, true),
	}
	d := EvaluateCommand(rules, "sudo rm -rf /var/www")
	if d.Action != "deny" || d.Rule != "sudo-rm" {
		t.Errorf("deny(高优先级) 应先命中, got %s/%s", d.Action, d.Rule)
	}
}

func TestEvaluateCommand_HostRulesIgnored(t *testing.T) {
	rules := []Rule{rule("h", "host", "fuzzy_domain", ".gov", "deny", 1, true)}
	if d := EvaluateCommand(rules, "curl https://www.fbi.gov"); d.Action != "allow" {
		t.Errorf("host 规则不应参与命令评估, got %s", d.Action)
	}
}

func TestMatchCommand_FuzzyDomainTypeIsSubstring(t *testing.T) {
	r := rule("f", "tool_input", "fuzzy_domain", "rm -rf", "deny", 1, true)
	if !matchCommand(r, "sudo RM -RF /tmp") {
		t.Error("fuzzy_domain 命令匹配应大小写不敏感子串")
	}
	if matchCommand(r, "ls") {
		t.Error("不应命中无关命令")
	}
}

func TestMatchHost_CaseAndWhitespace(t *testing.T) {
	r := rule("g", "host", "fuzzy_domain", ".GOV", "deny", 1, true)
	if !matchHost(r, "  WWW.FBI.GOV  ") {
		t.Error("host 匹配应大小写不敏感并容忍空白")
	}
}

func TestSortByPriority_StableAndNonMutating(t *testing.T) {
	in := []Rule{
		{Name: "a", Priority: 3}, {Name: "b", Priority: 1}, {Name: "c", Priority: 2},
	}
	out := sortByPriority(in)
	if out[0].Name != "b" || out[1].Name != "c" || out[2].Name != "a" {
		t.Errorf("排序错误: %v %v %v", out[0].Name, out[1].Name, out[2].Name)
	}
	if in[0].Name != "a" {
		t.Error("sortByPriority 不应修改入参切片")
	}
}

func TestRegexCacheConcurrentColdPatterns(t *testing.T) {
	const workers, patterns = 32, 64
	// Clear only this test's keys so every invocation exercises cold writes.
	for i := 0; i < patterns; i++ {
		reCache.Delete(fmt.Sprintf("^concurrent-cold-%d$", i))
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for i := 0; i < patterns; i++ {
				input := fmt.Sprintf("concurrent-cold-%d", i)
				pattern := "^" + input + "$"
				hostRule := rule("cold-host", "host", "regex", pattern, "deny", 1, true)
				cmdRule := rule("cold-command", "tool_input", "regex", pattern, "approve", 1, true)
				if got := EvaluateHost([]Rule{hostRule}, input); got.Action != "deny" {
					t.Errorf("cold host pattern %q: %s", pattern, got.Action)
				}
				if got := EvaluateCommand([]Rule{cmdRule}, input); got.Action != "approve" {
					t.Errorf("cold command pattern %q: %s", pattern, got.Action)
				}
				if compile(pattern) != compile(pattern) {
					t.Errorf("pattern %q did not return the shared cached regexp", pattern)
				}
				if compile("[invalid-concurrent-cold") != nil {
					t.Error("invalid regex must still return nil")
				}
			}
		}()
	}
	close(start)
	wg.Wait()
}
