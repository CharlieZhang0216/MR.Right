// Package guard: 拦截规则引擎(策略即数据)。
// 评估顺序: priority 升序, 首条命中生效; 无命中默认 allow。
// 命令面(target=tool_input): regex 匹配完整命令; http_request 只匹配请求路径面。
// 主机面(target=host): fuzzy_domain 后缀匹配 / regex。
package guard

import (
	"net/url"
	"regexp"
	"strings"
	"sync"
)

type Rule struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Target   string `json:"target"` // tool_input | host
	Type     string `json:"type"`   // regex | fuzzy_domain | http_request
	Pattern  string `json:"pattern"`
	Action   string `json:"action"` // deny | approve | allow
	Message  string `json:"message"`
	Priority int    `json:"priority"`
	Builtin  bool   `json:"builtin"`
	Enabled  bool   `json:"enabled"`
	// Hard 标记「不可逆破坏」类规则: 任务级授权不能把它降级, 控制台也不可停用。
	// 由控制面从 settings(guard.hard_destruction) 派生, 不落规则表 ——
	// 单一事实来源, 避免规则表与设置两处状态漂移。
	Hard bool `json:"hard,omitempty"`
}

type Decision struct {
	Action  string `json:"action"` // allow | deny | approve
	Rule    string `json:"rule"`
	Message string `json:"message"`
	// Hard 由命中规则透传: 下游(预授权/任务授权/控制台)据此拒绝降级。
	Hard bool `json:"hard,omitempty"`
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
	switch rule.Type {
	case "fuzzy_domain":
		return strings.Contains(strings.ToLower(cmd), strings.ToLower(rule.Pattern))
	case "http_request":
		re := compile(rule.Pattern)
		if re == nil {
			return false
		}
		surfaces := requestSurfaces(cmd)
		if len(surfaces) == 0 {
			return false // 没有 URL 就没有 HTTP 请求, 本地 shell 文本不参与判定
		}
		// 客户端显式声明的破坏性方法也算请求面的一部分。
		if m := httpMethodRe.FindString(cmd); m != "" {
			surfaces = append(surfaces, strings.ToLower(strings.TrimSpace(m)))
		}
		for _, surface := range surfaces {
			// 路径面与查询面分别匹配, 且查询面保留前导 '?':
			// 规则用 [?&] 锚定参数名, 只拦 ?action=delete 这类动作参数,
			// 不误拦 ?note=delete 这类内容值(参数名与值之间是 '=', 属单词字符,
			// 不构成动词边界)。
			path, query, hasQuery := strings.Cut(surface, "?")
			if re.MatchString(path) || (hasQuery && re.MatchString("?"+query)) {
				return true
			}
		}
		return false
	}
	re := compile(rule.Pattern)
	return re != nil && re.MatchString(cmd)
}

// httpURLRe 抽取命令里的 http(s) URL。刻意不解析 shell 语法:
// 只要文本里出现一个 URL 就把它当请求候选, 宁可多评估一次(规则本身很窄),
// 也不给「换个客户端/换个引号」留绕过口子。
var httpURLRe = regexp.MustCompile(`https?://[^\s'"<>()\[\]{},;|` + "`" + `]+`)

// httpMethodRe 识别客户端层显式声明的破坏性方法。路径里没有动词、但方法本身
// 就是删除(requests.delete(...) / curl -X DELETE / axios.delete(...))时,
// 仍必须进闸门 —— 否则换个客户端就绕过了路径规则。
var httpMethodRe = regexp.MustCompile(`(?i)(?:-X\s*|--request[= ]\s*|\.)(?:delete|destroy|purge|truncate|unlink|erase)\b`)

// requestSurfaces 返回命令中每个 URL 的「请求面」:
// 归一化后的 path + query(不含 scheme/host, 也不含 fragment)。
//
// 为什么只看路径面而不是整条命令:
//   - body/注释里出现 "delete" 字样不是删除请求, 整条文本匹配会误拦正常写接口;
//   - host 里含 del(如 delivery.example.com)也不是删除动作;
//   - 与客户端无关: curl / wget / python requests 都能覆盖。
//
// 归一化(全部是确定性的、可复用的):
//  1. 百分号解码 —— %64elete 不能成为绕过手段;
//  2. 驼峰拆词 —— deleteUser → delete_user, 让 \b 类边界对复合词生效;
//  3. 统一小写 —— 大小写不构成绕过。
func requestSurfaces(cmd string) []string {
	var out []string
	for _, raw := range httpURLRe.FindAllString(cmd, -1) {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			continue
		}
		path := u.EscapedPath()
		if decoded, err := url.PathUnescape(path); err == nil {
			path = decoded
		}
		surface := path
		if q := u.RawQuery; q != "" {
			if decoded, err := url.QueryUnescape(q); err == nil {
				q = decoded
			}
			surface += "?" + q
		}
		out = append(out, strings.ToLower(splitCamel(surface)))
	}
	return out
}

// camelRe 在小写/数字与大写字母之间插入分隔符, 使 deleteUser / deleteAll
// 这类复合词里的动词获得词边界。URL 路径本身不含空格, 插入 '_' 不影响语义判定。
var camelRe = regexp.MustCompile(`([a-z0-9])([A-Z])`)

func splitCamel(s string) string {
	return camelRe.ReplaceAllString(s, "${1}_${2}")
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
			return Decision{Action: r.Action, Rule: r.Name, Message: r.Message, Hard: r.Hard}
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
			return Decision{Action: r.Action, Rule: r.Name, Message: r.Message, Hard: r.Hard}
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
