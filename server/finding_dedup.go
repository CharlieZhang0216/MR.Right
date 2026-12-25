package server

import (
	"crypto/sha256"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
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
// 指纹优先使用类别 + 归一化端点; 没有路径时必须保留归一化标题中的
// 模块/对象语义, 不可把所有同类别发现并成 fp:idor 等一个桶。
// 写回键额外绑定 observation 极性, 阴性/阳性结论分别保存;
// 混合极性观察绑定完整 title/detail/evidence 哈希, 不与纯极性或其他观察合并。
// 冲突以最新 observation 整套替换, 不跨 observation 拼接证据或 OR verified。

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

// Consume absolute URLs as a whole so their host/query cannot become paths.
// Candidate boundaries are checked separately; IDOR/BOLA and NoSQL/array are prose.
var pathRe = regexp.MustCompile(`(?i)https?://[^\s"'<>` + "`" + `]+|(?:/[a-z0-9_.{}%:\-]+)+/?`)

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
	} else {
		b.WriteString("|title:")
		b.WriteString(normalizeTitleKey(t))
	}
	return boundedFindingKey(b.String())
}

// Long keys hash the full semantic identity; truncation must not erase a module
// suffix or polarity and collapse distinct findings.
func boundedFindingKey(key string) string {
	if len(key) <= 200 {
		return key
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(key)))
}

// Read outcomes supplement accepted-write/status features. A vulnerability class
// alone (e.g. IDOR) is not a positive outcome: pure negative tests name it too.
var positiveReadOutcomeRe = regexp.MustCompile(`(?i)successfully (read|retrieved|accessed)|(?:exposes?|discloses?|leaks?) (?:other|another|arbitrary|private|sensitive)|can read|read arbitrary|(?:->|→)\s*2[0-9]{2}\b|\b20[01] (ok|created)\b`)

func findingDedupKey(title, detail, evidence string) string {
	fp := findingFingerprint(title)
	if fp == "" {
		return ""
	}
	text := title + "\n" + detail + "\n" + evidence
	negative := negativeClaimRe.MatchString(text)
	positive := positiveAcceptedRe.MatchString(text) || positiveReadOutcomeRe.MatchString(text)
	if negative && positive {
		// Unstructured controls and abuse results cannot safely be separated.
		// Prefer under-deduplication; hash the entire tuple with field boundaries.
		h := sha256.New()
		for _, field := range []string{title, detail, evidence} {
			fmt.Fprintf(h, "%d:%s", len(field), field)
		}
		return fmt.Sprintf("obs:mixed|sha256:%x", h.Sum(nil))
	}
	polarity := "positive"
	if negative {
		polarity = "negative"
	}
	return boundedFindingKey("obs:" + polarity + "|" + fp)
}

// Latest observation wins as a complete tuple. Workflow status and record ID
// stay intact, while independent audit flags must be recomputed for new evidence.
// Uses only columns in the existing schema and its partial unique index.
const findingWritebackSQL = `
	INSERT INTO findings(task_id, intent_id, title, severity, detail, evidence, dedup_key, verified, cwe, cvss, remediation)
	VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
	ON CONFLICT(task_id, dedup_key) WHERE dedup_key <> '' DO UPDATE SET
		title = EXCLUDED.title,
		severity = EXCLUDED.severity,
		detail = EXCLUDED.detail,
		evidence = EXCLUDED.evidence,
		intent_id = EXCLUDED.intent_id,
		verified = EXCLUDED.verified,
		cwe = EXCLUDED.cwe,
		cvss = EXCLUDED.cvss,
		remediation = EXCLUDED.remediation,
		corroborated = NULL,
		contradicted = false,
		contradiction_note = ''`

// normalizePaths: 提取标题中的端点路径并归一化。
// 具体化 id 段({id} / 数字)为通配 *, 让 /profile/{id}、/profile/2、/profile/3 归一;
// 保留 v1/v2 这类版本段(非纯数字段不受影响)。结果去重排序保证稳定。
func normalizePaths(lowered string) []string {
	raw := pathRe.FindAllStringIndex(lowered, -1)
	seen := map[string]bool{}
	var out []string
	for _, loc := range raw {
		if loc[0] > 0 {
			prev, _ := utf8.DecodeLastRuneInString(lowered[:loc[0]])
			if !findingPathBoundary(prev) {
				continue
			}
		}
		if loc[1] < len(lowered) {
			next, _ := utf8.DecodeRuneInString(lowered[loc[1]:])
			if !findingPathBoundary(next) {
				continue
			}
		}
		p := lowered[loc[0]:loc[1]]
		if strings.Contains(p, "://") {
			u, err := url.Parse(strings.TrimRight(p, ".,;:!)]"))
			if err != nil || u.Host == "" {
				continue
			}
			p = u.Path
		}
		p = strings.TrimRight(p, "/.,;:")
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

func findingPathBoundary(r rune) bool {
	return unicode.IsSpace(r) || strings.ContainsRune("\"'`([{<)]}>,;:=!?&#", r)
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
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		} else {
			b.WriteRune(' ')
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}
