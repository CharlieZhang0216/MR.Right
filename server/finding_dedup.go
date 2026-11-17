package server

import (
	"regexp"
	"sort"
	"strings"
)

// finding 语义去重指纹。
//
// 背景: 原实现用「归一化标题」作 dedup_key, 但同一漏洞被不同 worker 用不同措辞
// 报告时标题差异很大, 导致重复记录淹没结果。真实案例(2026-11-17 灰盒测试)——
// 同一个 /profile/{id} IDOR 产生了 3 条独立 finding:
//
//	"IDOR / Missing object-level authorization on /profile/{id} exposes other users' PII"
//	"IDOR / missing object-level authorization on /profile/{id} — admin session retrieves other users' PII (email, phone, role)"
//	"IDOR on /profile/{id} — admin session reads arbitrary users' PII (email, phone) while API layer blocks it"
//
// 归一化标题三者互不相同 ⇒ 全部落库。
//
// 方案: 指纹 = 漏洞类别(取优先级最高者) + 标题中出现的端点路径(归一化后排序)。
// 二者都是「同一个修复动作」的稳定标识, 不随措辞变化。
// 标题中既无类别也无路径时, 退回归一化标题(保持原行为, 不误并)。
//
// 取舍: 同类别+同端点的两个不同变体(如 /profile 的读 IDOR 与写 IDOR)会被合并。
// 合并逻辑保留更高 severity、更长 detail, 且 verified 取或, 故信息不丢关键部分;
// 相比"同一漏洞刷屏 3 遍"这是更划算的取舍。

// vulnClasses 按特异性从高到低排列; 第一个命中的作为主类别。
// 顺序很关键: 攻击类型(sqli/csrf/idor…)必须排在攻击面措辞(upload/file…)之前,
// 否则 "Missing CSRF protection on file upload" 会被误判为 upload 类。
var vulnClasses = []struct {
	name string
	re   *regexp.Regexp
}{
	{"idor", regexp.MustCompile(`\bidor\b|\bbola\b|object[- ]level (authorization|authz|access)|insecure direct object`)},
	{"massassign", regexp.MustCompile(`mass[- ]assignment|parameter tampering|field tampering|bindable field`)},
	{"sqli", regexp.MustCompile(`sql[- ]?injection|\bsqli\b`)},
	{"nosql", regexp.MustCompile(`nosql|\bmongo(db)?\b.*(injection|operator)|operator injection`)},
	{"rce", regexp.MustCompile(`command injection|remote code execution|\brce\b|code execution|\bos command\b`)},
	{"xxe", regexp.MustCompile(`\bxxe\b|xml external entity`)},
	{"deser", regexp.MustCompile(`deseriali[sz]ation|insecure deser`)},
	{"ssrf", regexp.MustCompile(`\bssrf\b|server[- ]side request forgery`)},
	{"traversal", regexp.MustCompile(`path traversal|directory traversal|\blfi\b|\brfi\b|file inclusion`)},
	{"xss", regexp.MustCompile(`\bxss\b|cross[- ]site scripting`)},
	{"csrf", regexp.MustCompile(`\bcsrf\b|cross[- ]site request forgery`)},
	{"redirect", regexp.MustCompile(`open redirect|redirect bypass|url redirect`)},
	{"session", regexp.MustCompile(`session (fixation|hijack|management|prediction)|insecure session|session token (leak|exposure)`)},
	{"race", regexp.MustCompile(`race condition|toctou|time[- ]of[- ]check`)},
	{"authn", regexp.MustCompile(`authentication bypass|weak (admin )?(credential|password)|default (admin )?(credential|password)|credential (stuffing|brute)|brute[- ]?force|password reset|account takeover`)},
	{"authz", regexp.MustCompile(`broken access control|missing (authorization|access control)|privilege escalation|unauthorized access|unauthenticated access|authorization (bypass|flaw|missing)|bac\b|vertical privilege`)},
	{"upload", regexp.MustCompile(`unrestricted file upload|file upload bypass|arbitrary file upload|malicious file upload|upload bypass|webshell|executable upload`)},
	{"graphql", regexp.MustCompile(`graphql`)},
	{"infodisc", regexp.MustCompile(`information disclosure|info disclosure|sensitive data (exposure|leak)|data (exposure|leak)|exposure of|leaks? |discloses?|verbose error|stack trace|version disclosure|technology disclosure|directory listing`)},
	{"ratelimit", regexp.MustCompile(`rate[- ]limit|missing rate limit|account lockout`)},
	{"misconfig", regexp.MustCompile(`misconfiguration|insecure default|debug (mode|endpoint) enabled|exposed (backup|config|admin)`)},
	{"dos", regexp.MustCompile(`denial of service|\bdos\b`)},
}

var pathRe = regexp.MustCompile(`(?:/[a-zA-Z0-9_.{}\-]+)+/?`)

// findingFingerprint: 生成漏洞的语义指纹(见文件头说明)。
func findingFingerprint(title string) string {
	t := strings.ToLower(strings.TrimSpace(title))
	if t == "" {
		return ""
	}
	cls := ""
	for _, c := range vulnClasses {
		if c.re.MatchString(t) {
			cls = c.name
			break
		}
	}
	paths := normalizePaths(t)

	if cls == "" && len(paths) == 0 {
		// 无可提取的语义特征 → 退回归一化标题(保持原行为)
		return normalizeTitleKey(t)
	}

	var b strings.Builder
	b.WriteString("fp:")
	if cls != "" {
		b.WriteString(cls)
	}
	if len(paths) > 0 {
		b.WriteString("|")
		b.WriteString(strings.Join(paths, ","))
	}
	key := b.String()
	if len(key) > 200 {
		key = key[:200]
	}
	return key
}

// normalizePaths: 提取标题中的端点路径并归一化。
// 具体化 id 段({id} / 数字)为通配 *, 让 /profile/{id}、/profile/2、/profile/3 归一;
// 保留 v1/v2 这类版本段(非纯数字段不受影响)。结果去重排序保证稳定。
func normalizePaths(lowered string) []string {
	raw := pathRe.FindAllString(lowered, -1)
	if len(raw) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, p := range raw {
		p = strings.TrimRight(p, "/")
		if p == "" || p == "/" {
			continue
		}
		segs := strings.Split(p, "/")
		for i, s := range segs {
			if s == "" {
				continue
			}
			if (strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}")) || isAllDigits(s) {
				segs[i] = "*"
			}
		}
		norm := strings.Join(segs, "/")
		// 过滤明显不是端点的碎片(单字符段等)
		if len(strings.Trim(norm, "/")) < 2 {
			continue
		}
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	sort.Strings(out)
	return out
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// normalizeTitleKey: 旧的标题归一化(小写/去标点/折叠空白), 作为无语义特征时的兜底。
func normalizeTitleKey(title string) string {
	t := strings.ToLower(strings.TrimSpace(title))
	var b strings.Builder
	for _, r := range t {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else if r == ' ' || r == '_' || r == '-' || r == '/' || r == ':' {
			b.WriteRune(' ')
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}
