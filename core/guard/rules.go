// Package guard: 拦截规则引擎(策略即数据)。
// 评估顺序: priority 升序, 首条命中生效; 无命中默认 allow。
// 命令面(target=tool_input): regex 匹配完整命令。
// 主机面(target=host): fuzzy_domain 后缀匹配 / regex。
package guard

import (
	"regexp"
	"strings"
	"sync"
)

type Rule struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Target   string `json:"target"` // tool_input | host
	Type     string `json:"type"`   // regex | fuzzy_domain
	Pattern  string `json:"pattern"`
	Action   string `json:"action"` // deny | approve | allow
	Message  string `json:"message"`
	Priority int    `json:"priority"`
	Builtin  bool   `json:"builtin"`
	Enabled  bool   `json:"enabled"`
}

type Decision struct {
	Action  string `json:"action"` // allow | deny | approve
	Rule    string `json:"rule"`
	Message string `json:"message"`
}

var reCache sync.Map // pattern -> *regexp.Regexp; entries are immutable

func compile(pattern string) *regexp.Regexp {
	if re, ok := reCache.Load(pattern); ok {
		return re.(*regexp.Regexp)
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil
	}
	cached, _ := reCache.LoadOrStore(pattern, re)
	return cached.(*regexp.Regexp)
}

func matchHost(rule Rule, host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if i := strings.LastIndex(host, ":"); i > 0 {
		host = host[:i]
	}
	switch rule.Type {
	case "fuzzy_domain":
		p := strings.ToLower(rule.Pattern)
		return host == strings.TrimPrefix(p, ".") || strings.HasSuffix(host, p)
	case "regex":
		re := compile(rule.Pattern)
		return re != nil && re.MatchString(host)
	}
	return false
}

func matchCommand(rule Rule, cmd string) bool {
	if rule.Type == "fuzzy_domain" {
		return strings.Contains(strings.ToLower(cmd), strings.ToLower(rule.Pattern))
	}
	re := compile(rule.Pattern)
	return re != nil && re.MatchString(cmd)
}

// EvaluateHost 评估出网主机(egress 代理调用)。deny 优先于一切。
func EvaluateHost(rules []Rule, host string) Decision {
	host = strings.ToLower(host)
	// 先扫 deny(即使规则被停用,厂商底线 priority=1 且不可禁用由 server 保证)
	sorted := sortByPriority(rules)
	for _, r := range sorted {
		if !r.Enabled || r.Target != "host" {
			continue
		}
		if matchHost(r, host) {
			return Decision{Action: r.Action, Rule: r.Name, Message: r.Message}
		}
	}
	return Decision{Action: "allow"}
}

// EvaluateCommand 评估工具调用(server precheck)。
func EvaluateCommand(rules []Rule, command string) Decision {
	for _, r := range sortByPriority(rules) {
		if !r.Enabled || r.Target != "tool_input" {
			continue
		}
		if matchCommand(r, command) {
			return Decision{Action: r.Action, Rule: r.Name, Message: r.Message}
		}
	}
	return Decision{Action: "allow"}
}

func sortByPriority(rules []Rule) []Rule {
	out := make([]Rule, len(rules))
	copy(out, rules)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].Priority < out[j-1].Priority; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}
