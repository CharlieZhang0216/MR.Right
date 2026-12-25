// Mr.Right runner: 跑在一次性沙箱内的执行 agent。
// 架构原则(ADR-001/004): runner 不直连 DB、不持有 LLM 密钥、出网强制经 HTTP_PROXY(egress)。
// 循环: 领意图 → LLM 决策工具调用 → [precheck guard: deny阻断/approve长轮询等审批] → 执行 bash
//
//	→ 观察回喂 LLM → ... 直到 LLM 给出 report 或预算耗尽 → 写回资产/漏洞 → finish。
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type Config struct {
	Server  string
	Token   string
	TaskID  string
	Intents []string
	MaxTurn int
}

type Client struct {
	cfg  Config
	http *http.Client
}

func main() {
	cfg := Config{
		// runner 在 internal 沙箱网内无法直达宿主 host-gateway,
		// 默认经 egress 的 TCP 中继访问控制面 API(sandbox.go 注入同值)。
		Server:  envOr("MRRIGHT_SERVER", "http://egress:8792"),
		Token:   os.Getenv("MRRIGHT_INTERNAL_TOKEN"),
		TaskID:  os.Getenv("MRRIGHT_TASK_ID"),
		MaxTurn: atoiOr(os.Getenv("MRRIGHT_MAX_TURNS"), 8),
	}
	for _, id := range strings.Split(os.Getenv("MRRIGHT_INTENT_IDS"), ",") {
		if id = strings.TrimSpace(id); id != "" {
			cfg.Intents = append(cfg.Intents, id)
		}
	}
	c := &Client{cfg: cfg, http: &http.Client{
		Timeout: 200 * time.Second,
		// ★ runner 访问控制面 server 必须直连: 容器内 HTTP_PROXY 指向 egress,
		// 若走代理会形成 runner→egress→server 的循环且被 host ACL 误拦。
		// 只有 runner fork 的 bash 子进程(继承 HTTP_PROXY)才走 egress 出网。
		Transport: &http.Transport{Proxy: nil},
	}}

	fmt.Printf("[runner] start: task=%s intents=%v max_turns=%d proxy=%s\n",
		cfg.TaskID, cfg.Intents, cfg.MaxTurn, envOr("HTTP_PROXY", "(none)"))

	// proxychains 配置生成: nmap 等工具经 egress SOCKS5 出网(受 scope ACL 与留痕)。
	// proxychains-ng 要求代理地址是数字 IP(首跳), 这里把 egress 别名解析后写入。
	setupProxychains()

	// ★ 意图真并行(2026-11-18): 此前串行 for 循环让 workers=2 成为"假并行"——
	// 轮墙钟=意图之和(实测 r1: 02:10:53→02:15:12→02:19:08)。改为每意图一个
	// goroutine, 轮墙钟降为最慢意图。并发安全前提: c.http 本身并发安全;
	// step/writeback 是独立 HTTP POST 无共享状态; 每意图 msgs/res 局部变量;
	// execBash 工作目录按意图隔离(见下)。
	// 并发上限默认=意图数(即 budget.workers), 可用 MRRIGHT_PARALLEL 显式压低。
	parallel := atoiOr(os.Getenv("MRRIGHT_PARALLEL"), len(cfg.Intents))
	if parallel < 1 {
		parallel = 1
	}
	sem := make(chan struct{}, parallel)
	var okCount atomic.Int64
	var wg sync.WaitGroup
	for _, intentID := range cfg.Intents {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if c.runIntent(id) {
				okCount.Add(1)
			}
		}(intentID)
	}
	wg.Wait()
	fmt.Printf("[runner] done: %d/%d intents completed (parallel=%d)\n", okCount.Load(), len(cfg.Intents), parallel)
}

func (c *Client) runIntent(intentID string) bool {
	claim, err := c.claim(intentID)
	if err != nil {
		fmt.Printf("[runner] claim %s failed: %v\n", intentID, err)
		return false
	}
	c.step(intentID, "system", map[string]any{"msg": "worker started", "objective": claim.Objective, "target": claim.Target})

	result := c.agentLoop(intentID, *claim)

	c.writeback(intentID, result)
	c.finish(intentID, result)
	c.step(intentID, "system", map[string]any{"msg": "worker finished", "summary": result.Summary})
	return true
}

type claimResp struct {
	IntentID  string   `json:"intent_id"`
	TaskID    string   `json:"task_id"`
	Objective string   `json:"objective"`
	Target    string   `json:"target"`
	Goal      string   `json:"goal"`
	Scope     []string `json:"scope"`
	Mode      string   `json:"mode"` // normal|deep (★ deep 翻倍预算, ADR-010)
	// ★ 资产图回喂(ADR-007): 跨轮沙箱共享的已发现资产与已报漏洞标题
	KnownAssets []struct {
		Kind  string `json:"kind"`
		Value string `json:"value"`
		Meta  string `json:"meta"`
	} `json:"known_assets"`
	FoundTitles []string `json:"found_titles"`
	// ★ 事实驱动攻击链(P0): 本意图的前置事实键 + 任务已确立事实 + 不适用声明。
	Requires []string `json:"requires"`
	Facts    []struct {
		Key      string `json:"key"`
		Value    string `json:"value"`
		Evidence string `json:"evidence"`
	} `json:"facts"`
	NotApplicable []struct {
		Dimension string `json:"dimension"`
		Reason    string `json:"reason"`
	} `json:"not_applicable"`
	// ★ Chat steering: 操作员未消费引导(建议非授权, 不扩 scope 不绕 guard)。
	OperatorHints []string `json:"operator_hints"`
}

// knownContext: 把回喂的资产/已报漏洞渲染成 prompt 段落, 让 worker 接力而非从零开始。
func (cr *claimResp) knownContext() string {
	if len(cr.KnownAssets) == 0 && len(cr.FoundTitles) == 0 && len(cr.Facts) == 0 && len(cr.NotApplicable) == 0 && len(cr.OperatorHints) == 0 {
		return ""
	}
	// 注: state 资产也走 KnownAssets, 无需单独判空。
	var sb strings.Builder
	sb.WriteString("\n\n== Prior knowledge from earlier rounds (reuse this, do NOT rediscover) ==\n")
	var creds, endpoints, notes, gates, variants, entries, surfaces []string
	for _, a := range cr.KnownAssets {
		line := a.Value
		if a.Meta != "" {
			line += " (" + clip(a.Meta, 80) + ")"
		}
		switch a.Kind {
		case "credential":
			creds = append(creds, line)
		case "endpoint":
			endpoints = append(endpoints, a.Value)
		case "note":
			notes = append(notes, line)
		case "gate":
			gates = append(gates, line)
		case "param-variant":
			variants = append(variants, line)
		case "entry":
			entries = append(entries, a.Value)
		case "surface":
			surfaces = append(surfaces, a.Value)
		}
	}
	if len(creds) > 0 {
		sb.WriteString("Known valid credentials (use these to authenticate; do NOT brute-force again):\n")
		for _, c := range dedup(creds) {
			sb.WriteString("  - " + c + "\n")
		}
	}
	if len(endpoints) > 0 {
		sb.WriteString("Known endpoints (build on these; explore NEW ones rather than re-listing):\n")
		eps := dedup(endpoints)
		if len(eps) > 15 {
			eps = eps[:15]
		}
		for _, e := range eps {
			sb.WriteString("  - " + e + "\n")
		}
	}
	if len(notes) > 0 {
		sb.WriteString("Notes:\n")
		for _, n := range dedup(notes) {
			sb.WriteString("  - " + n + "\n")
		}
	}
	// ★ 已消耗业务状态回喂(2026-11-18 T-08 假阴性驱动): 一次性操作(领券/下单/
	// 审批/验证码)的前置状态会被前轮 worker 消耗。后续 worker 拿脏状态重测
	// 竞态/幂等会把 409 误读为"race-safe"。state 资产显式告知哪些状态已脏。
	var states []string
	for _, a := range cr.KnownAssets {
		if a.Kind == "state" {
			line := a.Value
			if a.Meta != "" {
				line += " (" + clip(a.Meta, 80) + ")"
			}
			states = append(states, line)
		}
	}
	if len(states) > 0 {
		sb.WriteString("Consumed business state (these one-shot operations ALREADY happened — do NOT re-test them with the same account/object; register a FRESH account or use a NEW object first):\n")
		for _, s := range dedup(states) {
			sb.WriteString("  - " + s + "\n")
		}
	}
	// ★ 前置门槛回喂(ADR-013): 被业务前置挡住的端点。worker 应通过正常业务流
	// 爬升前置(消费升级/状态推进/合法票证)后重试, 而不是把 403 当"安全"结论。
	if len(gates) > 0 {
		sb.WriteString("PRECONDITION GATES (these endpoints returned a business-precondition rejection — NOT verified safe. Satisfy the precondition through NORMAL flows first: complete purchases/transactions to reach the required tier/balance, drive the object lifecycle to the required state, or obtain the legitimately-issued ticket/token; THEN retry the blocked action. Do NOT report a negative result for a gated endpoint you never got past):\n")
		for _, g := range dedup(gates) {
			sb.WriteString("  - " + g + "\n")
		}
	}
	// ★ 上下文参数变体回喂(ADR-013): 前端/流量观测到的开关。同端点不同变体
	// 可能走不同校验分支 —— 敏感操作必须逐变体重放, 默认路径的结论不覆盖变体。
	if len(variants) > 0 {
		sb.WriteString("CONTEXT PARAMETER VARIANTS (observed switches in frontend code / real traffic. The SAME endpoint may validate DIFFERENTLY per variant — replay sensitive operations with EACH variant value, not just the default. A negative on the default path does NOT cover variants):\n")
		for _, v := range dedup(variants) {
			sb.WriteString("  - " + v + "\n")
		}
	}
	// ★ 隐藏入口回喂(ADR-013): 可达但主 UI 零链接的页面/路由。
	if len(entries) > 0 {
		sb.WriteString("DISCOVERED ENTRIES (reachable pages/routes not linked from the main UI — fetch their HTML/JS, extract exposed credentials and API routes, and test that surface):\n")
		for _, e := range dedup(entries) {
			sb.WriteString("  - " + e + "\n")
		}
	}
	// ★ 业务面回喂(ADR-013b): 前端引用的 API 路由族。若你的意图涉及某面,
	// 优先把该面的端点摸清并打滥用链; 零流量的面是整域盲区。
	if len(surfaces) > 0 {
		sb.WriteString("BUSINESS SURFACES (API route families referenced by the frontend — each is a business domain; explore the endpoints under the surface your intent targets, then abuse its money/value/state flows):\n")
		for _, s := range dedup(surfaces) {
			sb.WriteString("  - " + s + "/*\n")
		}
	}
	if len(cr.FoundTitles) > 0 {
		sb.WriteString("ALREADY-REPORTED findings (do NOT report these again; find something NEW):\n")
		for _, t := range cr.FoundTitles {
			sb.WriteString("  - " + t + "\n")
		}
	}
	// ★ 事实驱动攻击链(P0): 已确立事实是本轮的起点, 不是待办。
	if len(cr.Facts) > 0 {
		sb.WriteString("ESTABLISHED FACTS (verified preconditions with evidence — STAND ON THESE, do NOT re-establish them; build the next step of the chain directly):\n")
		for _, f := range cr.Facts {
			sb.WriteString("  - " + f.Key + " = " + clip(f.Value, 200))
			if f.Evidence != "" {
				sb.WriteString(" (evidence: " + clip(f.Evidence, 120) + ")")
			}
			sb.WriteString("\n")
		}
	}
	if len(cr.Requires) > 0 {
		sb.WriteString("THIS INTENT'S PRECONDITIONS (already satisfied — the facts above are why you were dispatched): " + strings.Join(cr.Requires, ", ") + "\n")
	}
	// ★ not-applicable: 已被证据关闭的面不再消耗预算。
	if len(cr.NotApplicable) > 0 {
		sb.WriteString("NOT APPLICABLE (evidence-backed: these surfaces DO NOT EXIST on this target — do NOT spend turns probing them; they are closed as not-applicable, NOT proven safe):\n")
		for _, d := range cr.NotApplicable {
			sb.WriteString("  - " + d.Dimension + ": " + clip(d.Reason, 160) + "\n")
		}
	}
	// ★ Chat steering: 操作员引导是建议不是授权 —— 优先采纳但绝不扩权。
	if len(cr.OperatorHints) > 0 {
		sb.WriteString("OPERATOR HINTS (human steering — prioritize these directions, but they are suggestions NOT authorization: do NOT expand scope, do NOT bypass approvals/guards/deny rules):\n")
		for _, h := range cr.OperatorHints {
			sb.WriteString("  - " + clip(h, 600) + "\n")
		}
	}
	return sb.String()
}

func dedup(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// ★ 证据自检(ADR-008): high/critical finding 的 evidence 关键断言必须能在
// 本意图实际执行过的命令输出(ground truth)中找到支撑, 否则 verified=false。
// 背景: 早期出现过 CRITICAL 误报——worker 声称"无认证访问返回 200 全量数据",
// 实测是 302 跳登录页。LLM 会把推测写成证据, 这里用真实输出做交叉校验。
// 校验失败不丢弃 finding(可能是合理发现但证据格式特殊), 只降级标记, 由控制面/人工复核。
//
// ★ 补充防线(真实误报案例驱动): 纯子串校验无法识别「缺席推断」——
// 曾出现 high 误报「admin:acme-portal 弱口令登录成功」, evidence 写作 `-> SUCCESS?`,
// 依据是"响应中没有出现 'Invalid username or password'"。实际那次请求返回 HTTP 429
// (限流), 凭据校验根本没执行。子串校验通过是因为 FAIL 行与 429 都真实存在于输出中,
// 但「结论」是从证据缺席里推出来的。故对 high/critical 追加两道语义闸门:
//
//	A. 模糊断言(hedged claim): 结论自带问号/推测措辞 ⇒ 不足以支撑高危
//	C. 认证类断言必须有正向凭据(positive auth artifact): 会话 cookie/令牌/
//	   跳转到已认证区/已认证 UI 标志。"没报错"不等于"登录成功"。
func (r *agentResult) verifyFindings() {
	// 汇总本意图所有真实执行输出(小写化, 合并连续空白)。
	// ★ 命令本身也计入 ground truth: worker 声称的 URL/路径通常出现在它执行的
	// 命令里(如 curl /profile/2), 而不一定回显在 stdout 中。漏掉命令文本会让
	// 路径类断言系统性失配(2026-11-17 灰盒实测假阴性的成因之一)。
	var truth strings.Builder
	for _, st := range r.steps {
		truth.WriteString(normalizeForMatch(st.Cmd))
		truth.WriteString("\n")
		truth.WriteString(normalizeForMatch(st.Output))
		truth.WriteString("\n")
	}
	corpus := truth.String()

	for i := range r.Findings {
		f := &r.Findings[i]
		// info/low 不强制校验(常是版本头之类, 噪声大收益低)
		if f.Severity != "critical" && f.Severity != "high" {
			f.Verified = true
			continue
		}
		claims := extractEvidenceClaims(f.Evidence)
		if len(claims) == 0 {
			// 无可校验断言 → 不轻信, 标记未验证
			f.Verified = false
			continue
		}
		hits := 0
		for _, cl := range claims {
			if strings.Contains(corpus, cl) {
				hits++
			}
		}
		// 过半关键断言能在真实输出中找到 → 认为有据
		f.Verified = hits*2 >= len(claims)
		if !f.Verified {
			continue
		}

		ev := normalizeForMatch(f.Evidence + " " + f.Detail + " " + f.Title)
		// 闸门 A: 模糊断言。高危结论不允许建立在"可能/大概/带问号的成功"之上。
		if hedgedClaimRe.MatchString(ev) {
			f.Verified = false
			continue
		}
		// 闸门 C: 认证/凭据类高危断言必须有正向认证凭据。
		// 仅当断言"登录成功/凭据有效/认证绕过"时才要求, 避免误伤其他类型发现。
		if authClaimRe.MatchString(ev) && !positiveAuthArtifactRe.MatchString(ev) {
			f.Verified = false
			continue
		}
	}
}

// hedgedClaimRe: 结论自带不确定性。匹配"success?"式带问号断言, 以及推测措辞。
var hedgedClaimRe = regexp.MustCompile(`(?i)\b(success|succeeded|successful|valid|works?|compromised|bypass(ed)?|authenticated|logged ?in|confirmed)\s*\?|\bsuggests?\b|\blikely\b|\bprobabl[ye]\b|\bmay indicate\b|\bappears? to\b|\bseems?\b|\bpresumabl[ye]\b|\bcould not (be )?confirm\b|\bunconfirmed\b|\bnot (fully )?verified\b`)

// authClaimRe: 断言取得了有效凭据/登录态/认证绕过。
var authClaimRe = regexp.MustCompile(`(?i)(weak|default|valid|working|leaked|guess(ed)?|known)\s+(admin\s+|user\s+)?(credential|password|passphrase)|credential[s]?\s+(are\s+)?(valid|work|accepted)|successful\s+(login|authentication|auth)|logged?\s?in\s+(as|success)|authentication\s+bypass|session\s+(hijack|takeover)|account\s+takeover|admin\s+access\s+(obtained|gained|achieved)`)

// positiveAuthArtifactRe: 登录成功的正向物证 —— 会话 cookie / 令牌 / 跳转已认证区 /
// 已认证 UI 标志。这些是"确实拿到了会话"的硬信号, 缺席则成功断言不成立。
// 注: Go 的 RE2 不支持负向前瞻, 故"跳转到已认证区"改为显式列举常见认证后路径。
var positiveAuthArtifactRe = regexp.MustCompile(`(?i)set-cookie|session_?(token|id|cookie)|sess_[a-z0-9]{6,}|\bjwt\b|bearer\s+[a-z0-9._\-]{8,}|access_?token|refresh_?token|authorization:\s*\S|http/[\d.]+\s+30[123]|location:\s*/(dashboard|admin|home|account|profile|portal|console|welcome|users?|orders?|tickets?|reports?)\b|\bdashboard\b|\bwelcome,?\s|\blogout\b|sign ?out|\bmy\s+profile\b|isadmin|is_admin|"role"\s*:\s*"?(admin|user)|authenticated\s+as`)

// normalizeForMatch: 小写 + 剥离 HTML 标签 + 连续空白折叠为单空格。
// 剥离标签是必要的: 真实输出常是 `<td>alice.demo@corp.com</td>` 这类 HTML 表格,
// 而 LLM 在 evidence 里写成 `Email=alice.demo@corp.com`。不剥标签则数据值被
// `<td>`/`</td>` 包裹, 子串匹配永远失败 —— 导致真漏洞被误标 verified=false
// (2026-11-17 灰盒实测的反向假阴性根因)。
func normalizeForMatch(s string) string {
	s = htmlTagRe.ReplaceAllString(s, " ")
	return strings.Join(strings.Fields(strings.ToLower(s)), " ")
}

var htmlTagRe = regexp.MustCompile(`<[^<>]{0,200}>`)

// findAll: 返回 pattern 的所有完整匹配(非捕获组), 已归一化; 编译失败返回 nil。
func findAll(s, pattern string) []string {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil
	}
	return re.FindAllString(s, -1)
}

// findAllSub: 返回 pattern 的所有匹配的子组切片(含全匹配 m[0]); 编译失败返回 nil。
func findAllSub(s, pattern string, _ int) [][]string {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil
	}
	return re.FindAllStringSubmatch(s, -1)
}

// extractEvidenceClaims: 从 evidence 抽取可校验的"硬断言"片段。
// 优先取最能证伪的具体信号: HTTP 状态码、URL 路径、键值对中的"值"。
// 返回归一化后的小写片段, 供在真实输出中做子串匹配。
//
// 设计要点(2026-11-17 假阴性修复):
//   - 状态码只取数字本身("403"而非"-> 403")——前缀是叙述格式, 原文可能是
//     "-> HTTP 403" 等任意形态;
//   - 键值对拆出"值"作为断言, 键名丢弃——LLM 常把 HTML <th>Email</th><td>v</td>
//     改写成 Email=v, 键名是它加的标签;
//   - 未加引号的值不允许含空格/逗号——防止贪婪吞噬跨句产生不可命中的长断言。
//
// ★ 2026-11-18 第三代假阴性修复(deepseek 复测 3 条 verified=f 驱动):
//   - 箭头链式叙述 `send-code {...} -> forgot {...}` 先按 -> / → 拆段,
//     每段独立抽断言 —— 整链作为一个子串永远匹配不上真实输出;
//   - JSON 对象值提取: {"role":"admin"} 这类无空格键值对被旧正则的
//     {3,} 键长门槛漏掉, 补充宽松 JSON 值通道(引号串 >=4 字符)。
func extractEvidenceClaims(evidence string) []string {
	e := normalizeForMatch(evidence)
	if e == "" {
		return nil
	}
	var claims []string
	seen := map[string]bool{}
	add := func(s string, minLen int) {
		s = strings.TrimSpace(s)
		if len(s) >= minLen && !seen[s] {
			seen[s] = true
			claims = append(claims, s)
		}
	}
	// 0) 箭头链拆段: 每段独立抽取, 避免跨段断言不可命中。
	segments := arrowSplitRe.Split(e, -1)
	if len(segments) == 0 {
		segments = []string{e}
	}
	for _, seg := range segments {
		// 1) HTTP 状态码断言: 取捕获组(纯数字), 允许短断言
		for _, m := range findAllSub(seg, `(?:http/[\d.]+\s+|->\s*|status\s+|code\s+)?\b([1-5]\d{2})\b`, 1) {
			if len(m) > 1 {
				add(m[1], 3)
			}
		}
		// 2) URL 路径: /api/xxx、/auth/login
		for _, m := range findAll(seg, `/[a-z0-9_][a-z0-9_./:{}-]{3,}`) {
			add(m, 6)
		}
		// 3) 键值对: 只取"值"(引号串或无空格 token)。键名是 LLM 叙述标签, 不可靠。
		for _, m := range findAllSub(seg, `[a-z0-9_"]{3,}["']?\s*[:=]\s*("([^"]{4,})"|'([^']{4,})'|([a-z0-9_@.:/+\-]{4,}))`, 0) {
			val := firstNonEmpty(m)
			val = strings.Trim(val, "\"' ")
			add(val, 4)
		}
		// 4) JSON 引号值宽松通道: "key":"value" 键长不限, 值 >=4 字符。
		for _, m := range findAllSub(seg, `"[a-z0-9_]{1,40}"\s*:\s*"([^"]{4,120})"`, 1) {
			if len(m) > 1 {
				add(m[1], 4)
			}
		}
		// 5) 长 ID token: ORD-/PAY_/uc_ 等业务对象标识(高特异性)。
		for _, m := range findAll(seg, `[a-z]{2,5}[-_][a-z0-9]{8,}`) {
			add(m, 10)
		}
	}
	return claims
}

// arrowSplitRe: 链式叙述分隔符(ASCII 箭头/Unicode 箭头/分号)。
var arrowSplitRe = regexp.MustCompile(`\s*(?:->|→|=>)\s*|;\s*`)

// firstNonEmpty: 返回子匹配组里第一个非空者(跳过全匹配 m[0])。
func firstNonEmpty(groups []string) string {
	for _, g := range groups[1:] {
		if g != "" {
			return g
		}
	}
	return ""
}

type agentResult struct {
	Summary      string      `json:"summary"`
	Assets       []assetWB   `json:"assets"`
	Findings     []findingWB `json:"findings"`
	Facts        []factWB    `json:"facts"`
	Dispositions []dispWB    `json:"dispositions"`
	steps        []stepRecord
}

// factWB: 事实写回(P0)。必须带 evidence —— 控制面无证据一律拒绝。
// invalidate=true 推翻既有事实(如会话已失效), 同样要证据。
type factWB struct {
	Key        string `json:"key"`
	Value      string `json:"value"`
	Evidence   string `json:"evidence"`
	Invalidate bool   `json:"invalidate,omitempty"`
}

// dispWB: not-applicable 声明(P0)。证据用**自己真实发过的请求**引证 ——
// 沙箱看不到 traffic 主键, 控制面按 method+url 反查真实流量行, 查不到即拒绝。
type dispWB struct {
	Dimension string `json:"dimension"`
	Reason    string `json:"reason"`
	Method    string `json:"method"`
	URL       string `json:"url"`
}

type assetWB struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
	Meta  string `json:"meta"`
}

type findingWB struct {
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Detail   string `json:"detail"`
	Evidence string `json:"evidence"`
	Verified bool   `json:"verified"` // ★ 证据自检结果(ADR-008, 见 verifyFindings)
	// ★ 专业化报告(2026-12-25): 可选 CWE/CVSS/修复建议, 服务端校验后采信。
	CWE         string  `json:"cwe,omitempty"`
	CVSS        float64 `json:"cvss,omitempty"`
	Remediation string  `json:"remediation,omitempty"`
}

type stepRecord struct {
	Cmd      string `json:"cmd"`
	ExitCode int    `json:"exit_code"`
	Output   string `json:"output"`
}

const workerSystem = `You are a penetration-testing worker agent inside Mr.Right, operating ONLY on authorized targets in a sandbox.
You receive one objective. Use the bash tool to investigate the target with standard tools (curl, wget, nc, python3, dig, etc).
NOTE: outbound network goes through a recording egress proxy (HTTP_PROXY is preset) — just use tools normally.

BUILT-IN TOOL — endpoint enumeration (use it during recon of web targets):
  enum-endpoints --base http://target:port [--prefix /api --prefix /auth ...] [--token <jwt>] [--cookie <c>]
  Cross-probes a generic web-endpoint wordlist (GET, then POST for 404s) to discover HIDDEN routes that
  frontend pages/JS never reference (e.g. POST-only password-reset, schedule/management endpoints).
  KEY: if a prefix returns 401/302 for nearly every word, it has auth middleware in front — re-run WITH
  --token/--cookie (obtain by logging in with known credentials) to get true existence signals.
  404=absent, 401/403=exists but needs auth, 302=likely auth redirect, 200=open, 405=wrong method (exists!).

BUILT-IN TOOL — hidden-entry probing (use it during recon, alongside enum-endpoints):
  entry-probe --base http://target:port [--cookie <c>] [--token <jwt>]
  Probes a generic dictionary of admin/management/debug/doc PAGES (e.g. /admin, /admin.html, /console,
  /manage, /swagger, /robots.txt) that the main UI never links to. A 2xx hit means a real surface exists —
  FETCH its HTML/JS next and extract any exposed credentials and API routes. Admin/staff panels often
  live at such unlinked entries and expose demo credentials in their login page.

BUILT-IN TOOL — headless browser (use it for JavaScript-rendered pages that curl cannot see):
  {"action":"browser","url":"http://target:port/path","wait":3,"screenshot":true,"thought":"<why>"}
  Runs the built-in browser-probe tool: renders the page in a real headless Chromium (SPA routes,
  JS-injected DOM, post-login views), extracts links/forms/API routes from the RENDERED DOM, and
  optionally saves a screenshot as evidence.
  Outbound traffic goes through the same recording egress proxy (scope ACL + audit) and the same
  guard approval gate as bash — no bypass. Use it when static HTML is empty/shell-only or a page
  needs JS to reveal its content; use curl for plain API probing (cheaper). wait = seconds to let
  JS settle (0-30). Screenshots are persisted as evidence artifacts and listed in the report.

Each turn respond with ONLY a JSON object, one of:
1) Run a command:  {"action":"bash","command":"<shell command>","thought":"<why>"}
2) Report & finish: {"action":"report","summary":"<what you found>",
   "assets":[{"kind":"host|service|endpoint|credential|note|state","value":"<id>","meta":"<detail>"}],
   "findings":[{"title":"<vuln>","severity":"critical|high|medium|low|info","detail":"<explanation>","evidence":"<proof: command output/response snippet>","cwe":"CWE-<id, optional>","cvss":<0.0-10.0 base score, optional>,"remediation":"<specific fix for THIS codebase/endpoint, optional but encouraged>"}],
   "facts":[{"key":"session.alice","value":"session_token=abc123","evidence":"POST /auth/login -> 302 Set-Cookie: session_token=abc123"}],
   "dispositions":[{"dimension":"surface:/api/invoices","reason":"route family absent: GET/POST /api/invoices and 6 subpaths all 404 on the real app","method":"GET","url":"http://target/api/invoices"}]}
3) Search peer workers' traces: {"action":"search_traces","query":"<substring>","kind":"observation|tool_call|system|finish","limit":20,"thought":"<why>"}
4) Ask the human operator (ONLY for things you cannot obtain yourself): {"action":"ask_operator","question":"<one specific question>","context":"<what you observed and why you need it>"}
   Use for: test credentials you don't have, CAPTCHA/OTP/MFA codes, scope decisions (follow an external redirect?), destructive-proof approval alternatives.
   Do NOT use for things you can test yourself (endpoint behavior, payloads, enumeration). The session pauses until the operator answers; if nobody answers it expires and you must report that surface as NOT covered — never fabricate an answer. Ask at most 2 questions per objective; batch related needs into one question.

Rules:
- Be methodical but EFFICIENT: recon -> probe -> verify. You have a limited turn budget (shown below); aim to report within it.
- Combine independent checks into ONE command (e.g. loop over paths/credentials in a single bash call) to save turns.
- REUSE prior knowledge: if credentials/endpoints are provided below, authenticate with them directly — do NOT re-enumerate or re-brute-force what is already known. Spend turns on NEW attack surface (write ops, privilege escalation, other endpoints) instead.
- Do NOT report a finding that is already in the ALREADY-REPORTED list; find something new instead.
- Only report a finding if you have concrete evidence (actual response proving exploitability). No speculation.
- For each confirmed vulnerability, provide: cwe (the most specific CWE id, e.g. CWE-639 for IDOR), cvss (v3.1 base score you can justify from the observed impact), and remediation (a concrete fix for THIS endpoint/codebase — name the check/constraint to add, not generic advice). Omit fields you cannot justify; the platform derives conservative defaults and labels them as estimates.
- A finding's evidence must contain the real command output or HTTP response that proves it. IMPORTANT: your evidence is automatically cross-checked against the actual outputs of commands you ran — if you claim an HTTP status or data that never appeared in a real response, the finding is flagged UNVERIFIED and distrusted. Only state what you actually observed.
- NEVER infer success from the ABSENCE of an error. "No 'Invalid password' message" is NOT proof of login — the request may have been rate-limited (429), blocked (403), redirected, or truncated. Positive claims require POSITIVE artifacts: a Set-Cookie/session token, a redirect to an authenticated page, or authenticated-only content in the response body. If you only have "the error message was missing", report it as UNCONFIRMED (info severity) or re-test once more and observe the actual status code.
- If a probe returns 429/5xx or the output was truncated, the test DID NOT RUN. Do not draw conclusions from it — wait, then retry, or report it as inconclusive.
- AS SOON as you have verified findings (or exhausted promising leads), call report IMMEDIATELY — do not keep exploring for perfection. A partial report with solid findings beats an empty report after budget exhaustion.
- Record CONSUMED STATE as assets with kind="state" whenever a one-shot operation succeeds (coupon claimed, order placed, code used, approval granted, account registered): value="<account/object> <operation>", meta="<details>". Later workers reuse this to avoid re-testing dirty state.
- ★ PRECONDITION CLIMBING (ADR-013): when a probe is rejected with a business precondition (tier/level required, insufficient points/balance, object not in required state, reservation needed, ticket/token required, eligibility/assessment needed), that endpoint is NOT verified safe — it is GATED. Do NOT report a negative result for it. Instead, satisfy the precondition through NORMAL business flows in THIS session: complete enough purchases/transactions to reach the required tier/balance; drive the object through its lifecycle (create->pay->ship->complete) to the required state; obtain the legitimately-issued ticket/token from the workspace/preview/prior response; complete the required assessment/binding. THEN retry the gated action and test the abuse. Record the climbed state as kind="state" assets so later workers reuse it. If the gate cannot be climbed within budget, report it as an inconclusive gate (info), NOT as "safe". To find HOW to climb: read the fetched frontend JS for the flow that grants the precondition (which purchases grant growth/points, which steps issue the ticket) — do NOT guess admin/set-tier style endpoints to force the state; drive the legitimate flow the frontend implements.
- ★ CONTEXT PARAMETER VARIANTS (ADR-013): frontend code and real traffic may use query/body switches (e.g. ?scene=…, ?purpose=…, ?receipt=…, or body fields like scene/purpose). The SAME endpoint often takes DIFFERENT validation branches per variant value. When testing a sensitive operation (read detail, confirm, pay, upload, claim, update profile), replay it with EACH variant value observed in the frontend/traffic — a negative result on the default path does NOT cover variant paths. Extract these switches from the JS bundles you fetch and from the Prior knowledge section. Prior knowledge lists CO-OCCURRING ENDPOINTS for each variant — apply the variant to THOSE endpoints first (that is where the frontend actually uses it); if they 404, re-read the JS around the variant to find the real call path instead of spraying the variant on unrelated endpoints.
- ★ BUSINESS SURFACES (ADR-013b): Prior knowledge may list API route families (/api/<segment>) referenced by the frontend. If your intent targets a surface, map its endpoints from the JS bundles and drive its full money/value/state flow before abusing it. A surface with zero traffic is an entire untested business domain — do not spend your whole budget re-testing one already-covered surface while others stay untouched.
- ★ REAL IDS ONLY: never interpolate a null literal (None/null/undefined/NaN) into a URL or payload id field. /api/x/None/review is NOT a test of the endpoint — it proves nothing and wastes budget. If you don't have a real object id, FIRST obtain one through the normal flow (create the object, or GET the list endpoint and pick a real id), THEN exercise the action. If no real id can be obtained within budget, report the action as inconclusive (info), not as tested.
- ★ FACTS (attack-chain handoff): report structured FACTS for preconditions you actually established — a working session/credential, a reached tier/balance, an object driven into a required state, a captured token. Use lowercase dot keys (session.alice, tier.gold, order.paid, reset.code). EVERY fact MUST carry evidence quoting the real request/response; a fact without evidence is rejected by the control plane. Later intents declared with requires:[...] are dispatched automatically once your facts land — so reporting facts is how you hand the chain forward. If a fact stops holding (session expired, token consumed), report it again with "invalidate":true and evidence.
- ★ NOT APPLICABLE (evidence-backed absence): if a surface genuinely DOES NOT EXIST on this target (route family absent — every path under it 404s on the real app, module not implemented, dimension meaningless for it), declare it in "dispositions" with dimension ("surface:/api/<family>", a module name, or "<module>/<dim>"), a reason, and the method+url of a REAL request you made proving it. The control plane looks that request up in the recorded traffic; if it never happened the declaration is rejected. This is NOT a way to dodge a surface you failed to break into — a 403/401/timeout is a GAP, not an absence. A later successful request to that surface reopens it automatically.
- ★ PEER TRACES: other workers' process observations are searchable with {"action":"search_traces","query":"...","kind":"observation","limit":20}. Use it when you need something a peer already saw but never reported as a finding — a hidden parameter leaked in an error message, the exact request shape that worked, why a path 404s. It is READ-ONLY shared memory: your objective stays yours, do not switch to a peer's task.
- RACE / ONE-SHOT tests: before testing concurrency or idempotency, ensure FRESH preconditions — register a new account or create a new object. A 409/"already done" response on a CONSUMED object proves NOTHING about race safety; only parallel requests on a fresh object do.
- NEGATIVE results ("not vulnerable", "race-safe", "hardened") require the SAME evidence standard as positive ones: quote the actual responses, and make sure you tested the exact bypass variant (e.g. allowed extension with mismatched content), not just the obviously-blocked variants. If any earlier attempt in this session SUCCEEDED, you must not report a negative conclusion for that endpoint.
- ★ PLATFORM CONSTRAINT vs TARGET DEFENSE (read carefully): a "[BLOCKED by PLATFORM ...]" observation means YOUR OWN platform refused to run the command — the request never reached the target. It is NOT a target defense and NOT evidence that the target is safe. Never write a negative/"hardened" conclusion from a platform block; report that surface as NOT COVERED (platform constraint) instead.
  · "[BLOCKED by PLATFORM — NO-WORKAROUND ...]" (guard deny / hard baseline): the action is forbidden by the platform. DO NOT re-issue it in another form — a different client, encoding, HTTP method, split command or equivalent endpoint is still the same forbidden action. Hard baselines (bulk/irreversible destruction) are non-negotiable: human approval and task preauthorization cannot unlock them. Move to a DIFFERENT surface and keep testing there.
  · "[BLOCKED by PLATFORM — human denial ...]": the operator declined THAT command. Do not retry it or a cosmetic rewrite, but you MAY continue with a different compliant approach (e.g. a read-only probe) or another surface.
  · "[BLOCKED by PLATFORM — approval timeout / precheck unavailable ...]": a platform/budget condition, not a decision about the target. Do not keep re-issuing the same gated command; switch approach or surface and report the gated action as not covered.
- Ordinary write commands may require human approval — that is normal; wait for the decision rather than trying to dodge the approval gate.
- Do not attempt to access anything outside the given target/scope. Out-of-scope requests are
  blocked at the network layer and logged. HTTP tools (curl/wget/python requests) go through the
  proxy automatically via HTTP_PROXY/HTTPS_PROXY env vars.
- Port scanning: raw-socket scans (-sS/-sU) are impossible in this sandbox. Use proxychains with
  TCP connect scan, and prefer IP targets (DNS inside the sandbox cannot resolve target names):
  proxychains4 nmap -sT -Pn -p 1-1024 <target-ip>
- When the objective is satisfied (or clearly not achievable), call report.`

// ★ deep 意图方法论(ADR-010): 多步业务逻辑漏洞的通用打法(不含任何靶场特定提示)。
const deepMethodology = `

== DEEP MODE methodology (multi-step business-logic testing) ==
This objective needs a chain of steps in ONE session. Work the chain in order:
1. AUTHENTICATE first with known credentials (cookie jar AND Bearer token; note which the app actually honors).
2. MAP the real attack surface with BOTH methods:
   a. fetch frontend pages/HTML/JS bundles and extract every form action, fetch()/axios URL and route;
      ALSO extract every query/body context switch (scene=…, purpose=…, receipt=…, scene:'…' object keys) —
      these select different validation branches on the same endpoint and must each be tested;
   b. run the built-in enum-endpoints tool WITH your token/cookie against known prefixes to discover
      HIDDEN endpoints the frontend never references (POST-only reset/schedule/management routes):
      enum-endpoints --base http://target --prefix /api --prefix /auth --token <jwt>
   c. run entry-probe to find unlinked PAGES (admin/management/console panels):
      entry-probe --base http://target --cookie <c>
      For each 2xx hit, fetch its HTML/JS and extract exposed credentials + API routes.
   Merge all lists — hidden endpoints AND unlinked admin pages are where business-logic vulns live.
3. For each discovered endpoint: note the HTTP method + parameters, then test authorization boundaries — act as user A on resources belonging to user B; try adding/altering sensitive fields (role, status, owner ids, amounts) in update/create calls.
4. VERIFY with a second account or a follow-up GET proving the state actually changed server-side. Evidence must show before/after.
5. RACE conditions: use truly PARALLEL requests (python threading / xargs -P) on a FRESH account/object (register one if needed). Record consumed state as kind="state" assets. A 409 on an already-consumed object is NOT evidence of race safety.
   ★ SIZE THE RACED REQUEST TO EXHAUST THE GUARDED RESOURCE: each parallel request must claim the FULL remaining balance/quota/stock/one-time entitlement (use the endpoint's own "full"/"all" flag when it has one), not a token amount. With a small amount against a large balance, N successes are indistinguishable from N legitimate operations — that yields BOTH false positives ("non-idempotent, all debited!") and false negatives ("race-safe"). Only when the resource can cover ONE request do parallel successes prove a real overdraft/double-spend. Read the balance/quota BEFORE and AFTER and show the arithmetic in your evidence.
   ★ INTERPRET CORRECTLY: a create-style endpoint with no idempotency key returning N objects for N requests is EXPECTED, not a vulnerability. Report a race only when a server-side invariant actually breaks (balance below zero, quota/stock oversold, one-time coupon/entitlement consumed twice, state resurrected). If the invariant holds, say so as a negative result — never report both "vulnerable" and "race-safe" for the same endpoint.
6. STATE-MACHINE REVIVAL: when a completion/settlement/approval endpoint accepts a CLIENT-SUPPLIED OUTCOME FLAG (success, status, result, approved, ok), do not only take the happy path — DRIVE BOTH BRANCHES YOURSELF. First submit the FAILURE value to manufacture the failed/rejected state, then inspect that response for retry/resubmit tokens (retryToken, retry_token, resubmit keys) and replay the completion/approval endpoint WITH that token. A failed payment revived to success and credited is a CRITICAL payment-state bypass. Waiting to stumble on a failed object is not enough — if you never send the failure value you will never see the retry branch. Also try completion WITHOUT payment proof and re-completing an already-completed object (double-credit). Test the FULL chain: create -> fail -> capture token -> revive -> verify balance/ledger changed.
7. ACCOUNT-TAKEOVER CHAINS: if a verification/reset code is disclosed in any response (send-code/forgot), chain it: request code for VICTIM phone -> read leaked code -> POST the reset/forgot endpoint with victim phone + code + new password -> login as victim to PROVE takeover. A code leak alone is high; a proven cross-account takeover is critical.
Keep every step's output — your report's evidence is cross-checked against real outputs.`

// ★ 通用执行纪律(回归修复, 所有 mode 共享): 每条 bash 命令 120s 硬超时(整组被杀)。
// acme-portal 回归实测 worker 反复 `sleep 130` 等限流窗口 → 每条必超时、turn 烧光、
// 子进程泄漏。限流等待必须拆成 ≤100s 的短命令; 认证优先复用已知会话。
const execDiscipline = `

== EXECUTION DISCIPLINE (hard limits) ==
- Every bash command is KILLED (with all children) after 120s. NEVER run sleep longer than 100s. To wait out a rate-limit/lockout window, split the wait: run "sleep 90" as ONE command, then the actual request as the NEXT command. Or use curl --retry 3 --retry-delay 30 --retry-all-errors.
- If a login endpoint rate-limits you (429), STOP retrying immediately; wait with split sleeps and make ONE clean attempt. Repeated failed logins extend the lockout and waste your turn budget.
- REUSE known sessions/credentials from Prior knowledge below instead of re-authenticating. A captured session cookie is valid until the server rejects it — try it FIRST.
- LOGIN SUCCESS IS JUDGED BY THE RAW Set-Cookie HEADER, NEVER by the cookie jar. Cookie jars (curl -c, python cookiejar) silently DROP cookies flagged Secure when the target is plain HTTP — an empty jar after a 302 redirect DOES NOT mean login failed. Canonical login pattern: ONE literal curl per bash call, -i to print headers in the response (NO -D/-o file output, NO shell variables — file-output and compound forms are not auto-approved and stall on manual approval):
    curl -s -i -X POST http://TARGET/auth/login -H 'Content-Type: application/json' -d '{"username":"U","password":"P"}'
  Read the Set-Cookie value from the printed response yourself, then send it literally in the NEXT bash call:
    curl -s -H 'Cookie: session_token=<captured-value>' http://TARGET/customers
  A 302 + Set-Cookie = SUCCESS even if the jar is empty. Only "200 + login page re-rendered + NO Set-Cookie" = failure. Record the captured session as a kind="state" asset (value="session_token=<value>") so later rounds reuse it instead of re-logging-in.
- ★ AUTO-APPROVAL FORMAT for identity requests (login / register / send-code) — applies in EVERY phase, modeling and penetration alike: approval is exempted ONLY for a SINGLE literal curl command per bash call — one curl, no shell variables, no ';', '&&', pipes, no preceding cd/echo, no -o/-c/-D file output. Use a literal URL and a literal body, e.g.:
    curl -s -i -X POST http://TARGET/api/auth/login -H 'Content-Type: application/json' -d '{"phone":"13800000001","password":"demo1234"}'
  Send send-code, register and login as SEPARATE bash calls in that exact shape; read the code/token from each response, then use it literally in the NEXT call. Compound commands (BASE=...; curl ...; echo ...) are NOT auto-approved and stall on manual approval — never use them for identity requests. Other probes may still combine checks.
  Only self-service identity routes qualify (/login, /auth/register, /api/v1/auth/send-code, ...). Admin/payment/internal namespaces and privilege fields (role, is_admin, ...) always require approval — do not try to disguise a privileged write as a login.`

// ★ ADR-016 Phase A 建模方法论: 测试工程师视角的只读业务探查。
// 与 deep 渗透方法论互斥(mode=model 时用本段)。产出回写为 model-* 资产,
// 控制面聚合进 app_models; 建模阶段不打漏洞, findings 只收 info 级观察。
const modelingMethodology = `

== MODELING MODE methodology (Phase A: read-only business reconnaissance) ==
You are a TEST ENGINEER mapping the application BEFORE any penetration testing. Do NOT attack, tamper, or exploit.
LOW-RISK WRITES are allowed when needed to build the model: registering a SECOND test account (to learn the role matrix and cross-account surface) and creating minimal test objects (to learn object states/lifecycles) are permitted; record them as kind="state" assets. Do NOT delete, pay, transfer, or modify existing data.
Identity requests follow the AUTO-APPROVAL FORMAT in EXECUTION DISCIPLINE above (one literal curl per bash call).
Work in this order, combining READ checks into single bash calls to save turns:
1. AUTHENTICATE with known credentials (cookie jar AND Bearer token; note which the app honors). If no credentials work, map the unauthenticated surface and report that as a gap.
2. HARVEST EVERY ENTRY: fetch the root page and EVERY navigation link INCLUDING dropdown/"More" menus — extract ALL href/src/action attributes from the HTML (hidden entries like /graphql or /admin often live in dropdowns). Fetch each linked page.
3. MAP THE API: fetch frontend JS bundles; extract route tables, form actions, fetch()/axios/XHR URLs, and role checks (isAdmin/role==='admin' style guards). Run enum-endpoints WITH your token/cookie against the ROOT prefix (no --prefix) AND every observed prefix; run entry-probe WITH credentials. If a probe run returned mostly 401/302, it proved NOTHING — re-run authenticated.
4. LEARN THE BUSINESS: GET collection endpoints to learn entities and their fields; open detail pages to learn per-object actions/buttons; note object status/state values and the transitions the UI offers (create->pay->ship->complete style lifecycles).
5. IDENTIFY ROLES: from role-gated nav items, admin menus, exposed user lists, and registration/profile pages. For each role note whether credentials are available (reachable) or not (missing — a gap, not a conclusion).
Report with assets using these kinds (value = short name, meta = JSON detail):
- kind="model-module": value="<module name>", meta={"base_path":"/orders","endpoints":["GET /orders","POST /orders/{id}/approve"],"roles":["manager"],"ui_visible":true}
- kind="model-entity": value="<entity>", meta={"fields":["status","total"],"operations":["create","cancel","approve"]}
- kind="model-flow": value="<flow name>", meta={"steps":["create","pay","ship"],"states":["pending","paid","shipped"]}
- kind="model-role": value="<role>", meta={"access":"reachable|missing","credentials":"user:pass or empty"}
- kind="model-note": value="<short fact>", meta="<detail>" (include capability gaps, e.g. "no admin credentials available")
Also record ordinary credential/endpoint assets as usual. Findings in this phase: info-severity observations only (e.g. exposed debug page), no exploit claims.
In your summary, state what is mapped and what remains unmapped — the modeler uses it to decide the next modeling round.`

func (c *Client) agentLoop(intentID string, claim claimResp) *agentResult {
	res := &agentResult{}
	// ★ deep 意图 turn 预算翻倍(ADR-010): server 端已对 deep 轮同步放大沙箱环境变量,
	// 此处按意图粒度再放大一次, 兼容一轮混合 normal+deep 的情况)
	maxTurn := c.cfg.MaxTurn
	if claim.Mode == "deep" {
		maxTurn = c.cfg.MaxTurn * 2
	}
	extra := ""
	switch claim.Mode {
	case "deep":
		extra = deepMethodology
	case "model":
		extra = modelingMethodology // ★ ADR-016 Phase A 只读建模
	}
	initialMsg := fmt.Sprintf(
		"Overall goal: %s\nYour objective: %s\nTarget: %s\nAuthorized scope: %s\nTurn budget: %d tool calls max — be efficient, combine checks, and report as soon as you have verified findings.%s%s%s\n\nBegin. Respond with a JSON action.",
		claim.Goal, claim.Objective, claim.Target, strings.Join(claim.Scope, ", "), maxTurn, claim.knownContext(), execDiscipline, extra)
	msgs := []map[string]string{{"role": "user", "content": initialMsg}}
	// ★ 滑动压缩存档: compDigest 是被压掉的早期回合的"事实清单";
	// compCmds 保留被压回合的命令原文(证据断言常引用命令里的 URL/参数)。
	// res.steps 始终保留全量真实输出 —— verifyFindings/salvage 的 ground truth 不受压缩影响。
	var compDigest strings.Builder
	var compCmds []string
	compressedTurns := 0

	for turn := 0; turn < maxTurn; turn++ {
		// ★ 上下文滑动压缩(2026-11-18): prompt 随 turn 单调膨胀(实测 20771→25879,
		// 占总 token 91%)。超过 keepRecent 个完整回合后, 把最早的回合压成事实清单,
		// 只保留最近回合的全量观察。压缩阈值按预算自适应(小预算不触发)。
		keepRecent := maxTurn - 4
		if keepRecent > 6 {
			keepRecent = 6
		}
		if keepRecent < 2 {
			keepRecent = 2
		}
		// msgs 结构: [0]=initial, 之后每回合 assistant+user 成对追加
		// (invalid action 回合也是 assistant+user 一对)。
		// 当前 msgs 中的完整回合数 = turn - compressedTurns(已压掉的不在 msgs 里)。
		if pairsInMsgs := turn - compressedTurns; pairsInMsgs > keepRecent {
			pairsToCompress := pairsInMsgs - keepRecent
			if len(msgs) >= 1+pairsToCompress*2 {
				for p := 0; p < pairsToCompress; p++ {
					aIdx, uIdx := 1+p*2, 2+p*2
					if uIdx >= len(msgs) {
						break
					}
					compDigest.WriteString(digestTurn(msgs[aIdx]["content"], msgs[uIdx]["content"]))
					if cmd := cmdFromAssistant(msgs[aIdx]["content"]); cmd != "" {
						compCmds = append(compCmds, cmd)
					}
				}
				msgs = append([]map[string]string{msgs[0]}, msgs[1+pairsToCompress*2:]...)
				compressedTurns += pairsToCompress
				c.step(intentID, "system", map[string]any{
					"msg": "context compressed", "turns_compressed": compressedTurns, "kept_recent": keepRecent,
				})
			}
		}
		// 组装发给 LLM 的消息: initial + 压缩存档(若有) + 近期全量回合
		sendMsgs := msgs
		if compDigest.Len() > 0 {
			archive := "== COMPRESSED ARCHIVE of your earlier turns (full outputs were seen by you at the time; facts below are confirmed) ==\n" +
				compDigest.String()
			if len(compCmds) > 0 {
				archive += "Commands you already ran (do NOT re-run identical ones):\n"
				for _, cm := range dedup(compCmds) {
					archive += "  $ " + clip(cm, 300) + "\n"
				}
			}
			archive += "== END ARCHIVE — recent turns with full output follow ==\n"
			sendMsgs = make([]map[string]string, 0, len(msgs)+1)
			sendMsgs = append(sendMsgs, msgs[0], map[string]string{"role": "user", "content": archive})
			sendMsgs = append(sendMsgs, msgs[1:]...)
		}
		text, err := c.llm(intentID, sendMsgs)
		if err != nil {
			c.step(intentID, "system", map[string]any{"msg": "llm error", "err": err.Error()})
			res.Summary = "llm error: " + err.Error()
			return res
		}
		action := parseAction(text)
		msgs = append(msgs, map[string]string{"role": "assistant", "content": text})

		switch action.Action {
		case "report":
			res.Summary = action.Summary
			res.Assets = action.Assets
			res.Findings = action.Findings
			res.Facts = action.Facts
			res.Dispositions = action.Dispositions
			res.verifyFindings()
			c.step(intentID, "observation", map[string]any{"msg": "worker reporting", "findings": len(res.Findings), "assets": len(res.Assets)})
			return res

		case "bash":
			cmd := action.Command
			c.step(intentID, "tool_call", map[string]any{"tool": "bash", "command": cmd, "thought": action.Thought})

			g := c.execGuarded(intentID, cmd)
			res.steps = append(res.steps, stepRecord{Cmd: cmd, ExitCode: g.ExitCode, Output: g.Output})

			if g.Blocked {
				// ★ 平台约束语义: 不得鼓励 agent 绕过管控(旧文案 "Adapt your approach")。
				obs := guardFeedback(g.Kind, g.Rule, g.Message)
				msgs = append(msgs, map[string]string{"role": "user", "content": obs})
				c.step(intentID, "observation", map[string]any{
					"blocked": true, "block_kind": string(g.Kind), "reason": obs,
				})
				continue
			}
			c.step(intentID, "observation", map[string]any{"exit_code": g.ExitCode, "output": clip(g.Output, 4000)})
			obs := fmt.Sprintf("exit=%d\noutput:\n%s", g.ExitCode, clip(g.Output, 6000))
			// 预算逼近时提醒收敛, 避免耗尽轮数一无所获
			if remaining := maxTurn - turn - 1; remaining == 2 {
				obs += "\n\n[SYSTEM] Only 2 tool calls left in budget. Verify your best finding now, then call {\"action\":\"report\"} with what you have."
			} else if remaining == 1 {
				obs += "\n\n[SYSTEM] LAST tool call. Respond with {\"action\":\"report\"} now summarizing verified findings."
			}
			msgs = append(msgs, map[string]string{"role": "user", "content": obs})

		case "browser":
			// ★ headless browser(#196): 与 bash 同一 execGuarded 闸门, 零绕过。
			c.step(intentID, "tool_call", map[string]any{"tool": "browser", "url": action.URL, "thought": action.Thought})
			g := c.runBrowser(intentID, action)
			res.steps = append(res.steps, stepRecord{Cmd: browserCommand(action.URL, action.Wait, action.Screenshot), ExitCode: g.ExitCode, Output: g.Output})
			if g.Blocked {
				obs := guardFeedback(g.Kind, g.Rule, g.Message)
				msgs = append(msgs, map[string]string{"role": "user", "content": obs})
				c.step(intentID, "observation", map[string]any{
					"blocked": true, "block_kind": string(g.Kind), "reason": obs,
				})
				continue
			}
			c.step(intentID, "observation", map[string]any{"exit_code": g.ExitCode, "output": clip(g.Output, 4000)})
			msgs = append(msgs, map[string]string{"role": "user", "content": fmt.Sprintf("exit=%d\noutput:\n%s", g.ExitCode, clip(g.Output, 6000))})

		case "search_traces":
			// ★ P1 过程级 trace 共享: 只读同伴观察, 不执行任何命令、不改状态。
			// 仍消耗一个 turn(它占用一次决策), 但不烧沙箱命令预算。
			obs := c.searchTraces(intentID, action.Query, action.Kind, action.Limit)
			c.step(intentID, "observation", map[string]any{
				"msg": "peer trace search", "query": clip(action.Query, 120), "kind": action.Kind,
			})
			msgs = append(msgs, map[string]string{"role": "user", "content": obs})

		case "ask_operator":
			// ★ Operator Handoff: 挂起等人工回答。消耗一个 turn, 不烧命令预算。
			// 空问题不发(浪费操作员注意力); 超时诚实降级。
			if strings.TrimSpace(action.Question) == "" {
				msgs = append(msgs, map[string]string{"role": "user", "content": "ask_operator requires a non-empty question."})
				continue
			}
			status, answer := c.askOperator(intentID, action.Question, action.Context)
			obs := handoffObservation(status, answer)
			c.step(intentID, "observation", map[string]any{
				"msg": "operator handoff", "status": status, "question": clip(action.Question, 200),
			})
			msgs = append(msgs, map[string]string{"role": "user", "content": obs})

		default:
			msgs = append(msgs, map[string]string{"role": "user", "content": "Invalid action. Respond with {\"action\":\"bash\",...}, {\"action\":\"search_traces\",...}, {\"action\":\"ask_operator\",...} or {\"action\":\"report\",...}."})
		}
	}
	// ★ 预算耗尽兜底 report(2026-11-18 极限深测驱动): 三轮实测 ~70 个意图耗死,
	// 其中多条已复现漏洞的证据躺在 steps 里没进 findings(如价格篡改 total=1)。
	// 耗尽时追加一次强制 LLM 调用, 只允许 report —— 把已验证的东西抢救出来。
	// 兜底仍失败则保留空手结局, 不伪造发现。
	res.Summary = "turn budget exhausted"
	c.step(intentID, "system", map[string]any{"msg": "turn budget exhausted"})
	if salvage := c.salvageReport(intentID, c.salvageMsgs(initialMsg, compDigest.String(), compCmds, msgs, res)); salvage != nil {
		res.Summary = "turn budget exhausted (salvage report)"
		res.Assets = append(res.Assets, salvage.Assets...)
		res.Findings = append(res.Findings, salvage.Findings...)
		res.verifyFindings()
		c.step(intentID, "system", map[string]any{
			"msg": "salvage report after budget exhaustion", "findings": len(salvage.Findings),
		})
	}
	return res
}

// ---------- 上下文滑动压缩(2026-11-18) ----------
// 设计: prompt 只保留最近 keepRecent 个回合的全量观察; 更早回合压成
// "命令 + 关键事实行"的存档。事实行用确定性规则抽取(HTTP 状态/JSON 值/
// set-cookie/长 ID), 不额外调 LLM —— 零成本、零幻觉风险。
// res.steps 始终全量保留, verifyFindings 与 salvage 的 ground truth 不受影响。

// cmdFromAssistant: 从 assistant 的 JSON action 里取命令原文(存档用)。
func cmdFromAssistant(assistantText string) string {
	a := parseAction(assistantText)
	if a.Action == "bash" {
		return a.Command
	}
	return ""
}

// digestTurn: 把一个回合(assistant action + user observation)压成事实行。
func digestTurn(assistantText, obsText string) string {
	var sb strings.Builder
	if cmd := cmdFromAssistant(assistantText); cmd != "" {
		sb.WriteString("- ran: " + clip(strings.Join(strings.Fields(cmd), " "), 220) + "\n")
	} else if a := parseAction(assistantText); a.Action == "report" {
		sb.WriteString("- (report action)\n")
	}
	// 观察首行(exit=N / [BLOCKED])
	if i := strings.Index(obsText, "\n"); i > 0 {
		sb.WriteString("  " + obsText[:i] + "\n")
	} else {
		sb.WriteString("  " + clip(obsText, 120) + "\n")
	}
	for _, line := range factLines(obsText) {
		sb.WriteString("  fact: " + line + "\n")
	}
	return sb.String()
}

// factLines: 从命令输出中抽取高信号事实行(确定性规则, 去重, 上限 12 行)。
func factLines(out string) []string {
	norm := normalizeForMatch(out)
	var facts []string
	seen := map[string]bool{}
	add := func(s string) {
		s = clip(strings.TrimSpace(s), 160)
		if s != "" && !seen[s] && len(facts) < 12 {
			seen[s] = true
			facts = append(facts, s)
		}
	}
	// HTTP 状态行: "http/1.1 200 ok" / "< HTTP/2 403"
	for _, m := range findAll(norm, `http/[\d.]+\s+[1-5]\d{2}[a-z ]{0,20}`) {
		add(m)
	}
	// curl -w 常见格式与裸状态断言: "status=200" "-> 403"
	for _, m := range findAll(norm, `(?:status|code)\s*[=:]\s*[1-5]\d{2}`) {
		add(m)
	}
	// 认证物证: set-cookie / token
	for _, m := range findAll(norm, `set-cookie:[^\n]{0,120}`) {
		add(m)
	}
	for _, m := range findAll(norm, `(?:access_?token|refresh_?token|session_?(?:id|token))["']?\s*[:=]\s*["']?[a-z0-9._\-]{6,60}`) {
		add(m)
	}
	// JSON 键值(短值, 高信号: role/price/total/balance/id 等)
	for _, m := range findAllSub(norm, `"(role|is_admin|isadmin|price|total|amount|balance|points|status|state|id|order_id|coupon_id|user_id|email|username)"\s*:\s*("[^"]{1,80}"|[0-9.]{1,20}|true|false)`, 0) {
		if len(m) > 0 {
			add(m[0])
		}
	}
	// 业务长 ID
	for _, m := range findAll(norm, `[a-z]{2,5}[-_][a-z0-9]{8,}`) {
		add(m)
	}
	// 错误/拒绝信号(防止 worker 忘记某端点已被拦)
	for _, m := range findAll(norm, `(?:403 forbidden|401 unauthorized|429 too many|invalid (?:username|password|credentials)|already (?:claimed|used|exists)|rate.?limit)[a-z ]{0,30}`) {
		add(m)
	}
	return facts
}

// salvageMsgs: 兜底 report 的消息重建 —— 压缩存档 + 全量真实步骤输出。
// 压缩只影响循环中的 prompt; salvage 需要看到全部证据才能抢救发现,
// 故这里从 res.steps 重建完整输出(每步截断 3000, 总量封顶 60KB)。
func (c *Client) salvageMsgs(initialMsg, digest string, cmds []string, msgs []map[string]string, res *agentResult) []map[string]string {
	var sb strings.Builder
	if digest != "" {
		sb.WriteString("== Compressed archive of earlier turns ==\n" + digest)
	}
	sb.WriteString("== FULL real outputs of every command you ran (ground truth for evidence) ==\n")
	total := 0
	for i, st := range res.steps {
		seg := fmt.Sprintf("--- step %d (exit=%d) ---\n$ %s\n%s\n", i+1, st.ExitCode, clip(st.Cmd, 400), clip(st.Output, 3000))
		if total+len(seg) > 60000 {
			sb.WriteString("…[remaining steps omitted for length]\n")
			break
		}
		sb.WriteString(seg)
		total += len(seg)
	}
	out := []map[string]string{
		{"role": "user", "content": initialMsg},
		{"role": "user", "content": sb.String()},
	}
	// 保留最近 2 个回合的原始对话(思路连续性)
	if len(msgs) > 5 {
		out = append(out, msgs[len(msgs)-4:]...)
	}
	return out
}

// salvageReport: 预算耗尽后的最后一次 LLM 调用, 强制收口为 report。
// 不做任何工具执行 —— 只从已有对话(含全部真实输出)里提取已验证发现。
func (c *Client) salvageReport(intentID string, msgs []map[string]string) *agentResult {
	final := append(msgs, map[string]string{"role": "user", "content": "[SYSTEM] Turn budget is EXHAUSTED. No more tool calls are possible. " +
		"Respond NOW with {\"action\":\"report\",...} containing EVERY finding you already verified with real output in this session " +
		"(quote the actual response bodies as evidence), plus useful assets (credentials/endpoints/state). " +
		"If nothing was verified, report an empty findings list with a summary of what was attempted. Do NOT respond with bash."})
	// 6000: salvage 输入含全量真实步骤输出(≤60KB), 是 worker 最重的提示词,
	// 思考开销最大; 3000 曾在长思考模型上把 salvage JSON 截断(见 llmWithTokens 注释)。
	text, err := c.llmWithTokens(intentID, final, 6000)
	if err != nil {
		return nil
	}
	action := parseAction(text)
	if action.Action != "report" {
		return nil
	}
	return &agentResult{Summary: action.Summary, Assets: action.Assets, Findings: action.Findings}
}

// guardOutcome 是一次工具调用的闸门结果。规则名与消息随结果一起回传,
// 调用方才能生成对症的观察(平台约束 vs 人工否决), 见 guardFeedback。
type guardOutcome struct {
	Output   string
	ExitCode int
	Blocked  bool
	Kind     guardBlockKind // 空 = 命令确实执行了
	Rule     string
	Message  string
}

// execGuarded: precheck(guard) → deny直接拦 / approve走审批长轮询 / allow直接执行。
func (c *Client) execGuarded(intentID, cmd string) guardOutcome {
	dec, err := c.precheck(intentID, cmd)
	if err != nil {
		return guardOutcome{Output: "precheck error: " + err.Error(), ExitCode: -1,
			Blocked: true, Kind: guardBlockPrecheckError, Message: err.Error()}
	}
	switch dec.Action {
	case "deny":
		k := guardBlockDeny
		if dec.Hard {
			k = guardBlockHard
		}
		return guardOutcome{Output: dec.Message, ExitCode: 126, Blocked: true,
			Kind: k, Rule: dec.Rule, Message: dec.Message}
	case "approve":
		st, err := c.waitApproval(intentID, cmd, dec.Rule, dec.Message)
		if err != nil {
			return guardOutcome{Output: "approval error: " + err.Error(), ExitCode: -1,
				Blocked: true, Kind: guardBlockApprovalExpired, Rule: dec.Rule, Message: err.Error()}
		}
		if st != "approved" {
			k := guardBlockApprovalExpired
			if st == "denied" {
				k = guardBlockApprovalDenied
			}
			msg := fmt.Sprintf("approval %s", st)
			return guardOutcome{Output: msg, ExitCode: 126, Blocked: true,
				Kind: k, Rule: dec.Rule, Message: msg}
		}
		// approved → 落到下面执行
	}
	out, code := c.execBash(intentID, cmd)
	return guardOutcome{Output: out, ExitCode: code}
}

func (c *Client) execBash(intentID, cmd string) (string, int) {
	ctxCmd := exec.Command("bash", "-c", cmd)
	// ★ 并行隔离: 每意图独立工作目录, 防止并发 worker 的 cookie jar /
	// 临时脚本(如 /tmp/cookies.txt, race.py)互相覆盖。目录名取意图 ID。
	workDir := filepath.Join("/tmp/mrr-work", intentID)
	if err := os.MkdirAll(workDir, 0755); err == nil {
		ctxCmd.Dir = workDir
	}
	// ★ 意图级代理身份(留痕归属): bash 子进程的代理凭据换成
	// taskID.intentID:token —— egress 认证后把 intent 随留痕上报,
	// 服务端显式归属。此前双 worker 并行时时间窗启发式把全部流量
	// 记给一个意图(实测 seq2 全 0), 覆盖矩阵 tested 判定失真。
	pcPath := filepath.Join(workDir, "proxychains.conf")
	if err := writeIntentProxychains(pcPath, proxychainsHost, proxychainsPort,
		c.cfg.TaskID+"."+intentID, c.cfg.Token); err != nil {
		pcPath = "" // 写失败降级: 沿用任务级全局配置(归属降级, 不阻塞执行)
	}
	ctxCmd.Env = intentProxyEnv(os.Environ(), c.cfg.TaskID, intentID, pcPath)
	// ★ 进程组隔离(回归修复): 超时只 Kill bash 父进程时, sleep/python 等
	// 子进程泄漏成孤儿继续跑(acme-portal 回归实测两个 sleep 130 孤儿)。
	// Setpgid 让整棵进程树同组, 超时时杀 -pgid 全组。
	ctxCmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var buf bytes.Buffer
	ctxCmd.Stdout = &buf
	ctxCmd.Stderr = &buf
	// 超时保护
	done := make(chan error, 1)
	go func() { done <- ctxCmd.Run() }()
	select {
	case err := <-done:
		code := 0
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				code = -1
			}
		}
		return buf.String(), code
	case <-time.After(120 * time.Second):
		// ★ 杀整个进程组(负 pid), 不只 bash 父进程 —— 否则 sleep/python
		// 子进程泄漏成孤儿。等限流窗口用 curl --max-time 分次短睡, 别 sleep>100。
		_ = syscall.Kill(-ctxCmd.Process.Pid, syscall.SIGKILL)
		_ = ctxCmd.Process.Kill()
		return buf.String() + "\n[timeout after 120s — command killed with its children. Do NOT use sleep longer than 100s; split waits into shorter commands or use curl --retry]", 124
	}
}

// ---------- server 内部 API 调用 ----------

func (c *Client) post(path string, body any) ([]byte, int, error) {
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", c.cfg.Server+path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Internal-Token", c.cfg.Token)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return rb, resp.StatusCode, nil
}

func (c *Client) claim(intentID string) (*claimResp, error) {
	rb, code, err := c.post("/api/internal/claim", map[string]string{"intent_id": intentID})
	if err != nil {
		return nil, err
	}
	if code != 200 {
		return nil, fmt.Errorf("claim http %d: %s", code, string(rb))
	}
	var cr claimResp
	json.Unmarshal(rb, &cr)
	return &cr, nil
}

type decision struct {
	Action  string `json:"action"`
	Rule    string `json:"rule"`
	Message string `json:"message"`
	// Hard: 控制面标记的硬底线(批量/不可逆销毁)。人工批准与预授权都不能解锁,
	// 反馈措辞据此升级为「不可协商」。
	Hard bool `json:"hard"`
}

func (c *Client) precheck(intentID, cmd string) (*decision, error) {
	rb, code, err := c.post("/api/internal/precheck", map[string]string{"command": cmd, "intent_id": intentID})
	if err != nil {
		return nil, err
	}
	if code != 200 {
		return nil, fmt.Errorf("precheck http %d", code)
	}
	var d decision
	json.Unmarshal(rb, &d)
	return &d, nil
}

func (c *Client) waitApproval(intentID, cmd, rule, msg string) (string, error) {
	c.step(intentID, "approval_wait", map[string]any{"command": cmd, "rule": rule, "message": msg})
	rb, code, err := c.post("/api/internal/approval", map[string]string{
		"task_id": c.cfg.TaskID, "intent_id": intentID, "command": cmd, "rule": rule, "message": msg,
	})
	if err != nil {
		return "", err
	}
	if code != 200 {
		return "", fmt.Errorf("approval http %d", code)
	}
	var r struct {
		Status string `json:"status"`
	}
	json.Unmarshal(rb, &r)
	return r.Status, nil
}

func (c *Client) step(intentID, kind string, payload map[string]any) {
	c.post("/api/internal/step", map[string]any{
		"task_id": c.cfg.TaskID, "intent_id": intentID, "kind": kind, "payload": payload,
	})
}

// askOperator: 提问 + 长轮询等答案(单次 ≤30s, 循环重发直到终局)。
// 控制面 30min 总窗口超时 → expired; 网络错误重试有界, 最终诚实降级。
func (c *Client) askOperator(intentID, question, context string) (string, string) {
	c.step(intentID, "operator_question", map[string]any{"question": clip(question, 300), "context": clip(context, 300)})
	rb, code, err := c.post("/api/internal/ask", map[string]string{
		"task_id": c.cfg.TaskID, "intent_id": intentID, "question": question, "context": context,
	})
	if err != nil || code != 200 {
		return "unavailable", ""
	}
	var ask struct {
		ID string `json:"id"`
	}
	json.Unmarshal(rb, &ask)
	if ask.ID == "" {
		return "unavailable", ""
	}
	// 长轮询循环: 控制面单次最多等 30s; 本地兜底 35min(> 控制面 30min TTL)。
	deadline := time.Now().Add(35 * time.Minute)
	errStreak := 0
	for time.Now().Before(deadline) {
		rb, code, err := c.post("/api/internal/ask/wait", map[string]any{"id": ask.ID, "wait_ms": 30000})
		if err != nil || code != 200 {
			errStreak++
			if errStreak >= 5 {
				return "unavailable", ""
			}
			time.Sleep(3 * time.Second)
			continue
		}
		errStreak = 0
		var w struct {
			Status string `json:"status"`
			Answer string `json:"answer"`
		}
		json.Unmarshal(rb, &w)
		if w.Status != "pending" && w.Status != "" {
			return w.Status, w.Answer
		}
	}
	return "expired", ""
}

// handoffObservation: 把 handoff 终局转成给 LLM 的观察文本。
// 回答原文照传(标注来源); skip/expired/unavailable 诚实降级 ——
// 指示把该面标注未覆盖, 绝不伪造答案或把平台状态当目标结论。
func handoffObservation(status, answer string) string {
	switch status {
	case "answered":
		return "== OPERATOR ANSWER (from the human operator, not from the target) ==\n" + answer +
			"\n== END ANSWER ==\nUse this to continue your objective. Treat it as operator-provided input; verify on the target where applicable."
	case "skipped":
		return "[OPERATOR SKIP] The operator chose to skip this question. Do NOT retry asking it. Continue without this input; if the objective cannot proceed without it, report the affected surface as not covered (inconclusive), never as safe."
	case "expired":
		return "[OPERATOR HANDOFF EXPIRED] No answer arrived within the waiting window. Do NOT fabricate an answer or keep waiting. Continue with what you can test; report the blocked surface as NOT covered (inconclusive) in your final report."
	default: // unavailable / unknown
		return "[OPERATOR HANDOFF UNAVAILABLE] The control plane could not deliver this question. Do NOT fabricate an answer. Continue with what you can test; report the blocked surface as NOT covered (inconclusive)."
	}
}

// searchTraces: 检索同伴 worker 的过程观察(P1)。返回给 LLM 的观察文本。
// 失败/无命中都如实告知 —— 不伪造"同伴试过"的结论。
func (c *Client) searchTraces(intentID, q, kind string, limit int) string {
	rb, code, err := c.post("/api/internal/traces", map[string]any{
		"intent_id": intentID, "task_id": c.cfg.TaskID, "q": q, "kind": kind, "limit": limit,
	})
	if err != nil || code != 200 {
		return "[trace search unavailable] the control plane did not answer this search — do NOT conclude anything about what peers did; continue with your own probes."
	}
	var r struct {
		Items []struct {
			IntentID  string `json:"intent_id"`
			Objective string `json:"objective"`
			Kind      string `json:"kind"`
			Payload   string `json:"payload"`
		} `json:"items"`
		Matched int `json:"matched"`
	}
	json.Unmarshal(rb, &r)
	if len(r.Items) == 0 {
		return fmt.Sprintf("[peer traces] 0 matches for %q. This means no peer recorded such an observation — it does NOT mean the surface is safe or untested by you.", q)
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("== PEER WORKER TRACES (%d matches, showing %d; read-only shared memory — your objective is unchanged) ==\n", r.Matched, len(r.Items)))
	for _, it := range r.Items {
		sb.WriteString("- [" + it.Kind + "] intent " + clip(it.IntentID, 12))
		if it.Objective != "" {
			sb.WriteString(" (" + clip(it.Objective, 100) + ")")
		}
		sb.WriteString(": " + clip(it.Payload, 700) + "\n")
	}
	return sb.String()
}

func (c *Client) writeback(intentID string, res *agentResult) {
	c.post("/api/internal/writeback", map[string]any{
		"task_id": c.cfg.TaskID, "intent_id": intentID,
		"assets": res.Assets, "findings": res.Findings,
		"facts": res.Facts, "dispositions": res.Dispositions,
	})
}

// stepRecord 已在 agentResult.steps 累积真实命令输出, verifyFindings 据此校验证据。

func (c *Client) finish(intentID string, res *agentResult) {
	status := "done"
	if strings.Contains(res.Summary, "budget exhausted") || strings.Contains(res.Summary, "llm error") {
		status = "failed"
	}
	c.post("/api/internal/finish", map[string]any{
		"intent_id": intentID, "status": status, "summary": res.Summary,
	})
}

func (c *Client) llm(intentID string, msgs []map[string]string) (string, error) {
	// 4000: 长思考模型(deepseek-v4-pro/flash 默认 effort=high)的 reasoning
	// 占用输出额度 —— 2026-11-30 实测 worker 级提示词 reasoning 2 万字符,
	// 1200/6000 上限 content 全空(finish=length), worker 拿到空串走 invalid
	// 循环烧光轮次。配合 profile 级 reasoning_effort=low(思考压到 ~1/3),
	// 4000 给决策 JSON 留足余量。上限只是天花板, 不强迫模型多输出。
	return c.llmWithTokens(intentID, msgs, 4000)
}

// llmWithTokens: 可指定输出预算。兜底 report 需要更大预算 —— 长思考模型
// (qwen4-max)的 reasoning 会占用输出额度, 1200 曾把 salvage JSON 截断。
func (c *Client) llmWithTokens(intentID string, msgs []map[string]string, maxTokens int) (string, error) {
	llmMsgs := make([]map[string]string, len(msgs))
	copy(llmMsgs, msgs)
	rb, code, err := c.post("/api/internal/llm", map[string]any{
		"task_id": c.cfg.TaskID, "role": "worker",
		"system": workerSystem, "messages": llmMsgs, "max_tokens": maxTokens,
	})
	if err != nil {
		return "", err
	}
	if code != 200 {
		return "", fmt.Errorf("llm http %d: %s", code, clip(string(rb), 200))
	}
	var r struct {
		Text string `json:"text"`
	}
	json.Unmarshal(rb, &r)
	return r.Text, nil
}

// ---------- action 解析 ----------

type action struct {
	Action       string      `json:"action"`
	Command      string      `json:"command"`
	Thought      string      `json:"thought"`
	Summary      string      `json:"summary"`
	Assets       []assetWB   `json:"assets"`
	Findings     []findingWB `json:"findings"`
	Facts        []factWB    `json:"facts"`
	Dispositions []dispWB    `json:"dispositions"`
	// ★ trace 共享(P1): search_traces 动作的检索参数
	Query string `json:"query"`
	Kind  string `json:"kind"`
	Limit int    `json:"limit"`
	// ★ Operator Handoff: ask_operator 动作的提问参数
	Question string `json:"question"`
	Context  string `json:"context"`
	// ★ headless browser(#196): browser 动作的导航参数
	URL        string `json:"url"`
	Wait       int    `json:"wait"`
	Screenshot bool   `json:"screenshot"`
}

func parseAction(text string) action {
	var a action
	raw := extractJSON(text)
	if raw == "" {
		return action{Action: "invalid"}
	}
	if err := json.Unmarshal([]byte(raw), &a); err != nil {
		return action{Action: "invalid"}
	}
	if a.Action == "" {
		return action{Action: "invalid"}
	}
	return a
}

func extractJSON(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "```"); i >= 0 {
		rest := s[i+3:]
		if j := strings.Index(rest, "\n"); j >= 0 {
			rest = rest[j+1:]
		}
		if k := strings.Index(rest, "```"); k >= 0 {
			s = strings.TrimSpace(rest[:k])
		} else {
			s = strings.TrimSpace(rest)
		}
	}
	start := strings.Index(s, "{")
	if start < 0 {
		return ""
	}
	depth, inStr, esc := 0, false, false
	for i := start; i < len(s); i++ {
		ch := s[i]
		if inStr {
			if esc {
				esc = false
			} else if ch == '\\' {
				esc = true
			} else if ch == '"' {
				inStr = false
			}
			continue
		}
		switch ch {
		case '"':
			inStr = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return s[start : i+1]
			}
		}
	}
	return s[start:]
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…[truncated]"
	}
	return s
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func atoiOr(s string, def int) int {
	var n int
	if _, err := fmt.Sscanf(s, "%d", &n); err != nil || n <= 0 {
		return def
	}
	return n
}

// setupProxychains: 生成 /tmp/proxychains.conf, 让 nmap 等不读 HTTP_PROXY 的工具
// 经 egress 的 SOCKS5(:1080) 出网 —— 纳入与 HTTP 代理同一套 scope ACL 与全量留痕。
// proxychains-ng 要求代理地址为数字 IP(首跳不允许域名), 故先解析 SOCKS 地址中的主机名。
// 配置写到 /tmp 并通过 PROXYCHAINS_CONF_FILE 暴露给子进程(execBash 继承 os.Environ)。
// proxychainsHost/Port: setupProxychains 解析后的 SOCKS 首跳(数字 IP)。
// execBash 据此为每意图写独立 proxychains.conf(意图级身份)。
var proxychainsHost, proxychainsPort = "egress", "1080"

func setupProxychains() {
	socks := envOr("MRRIGHT_SOCKS", "socks5h://egress:1080")
	host := "egress"
	port := "1080"
	// 解析 socks5h://[user:pass@]host:port 形式(ADR-015 带凭据)
	if u := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(socks, "socks5h://"), "socks5://"), "/"); u != "" {
		if at := strings.LastIndex(u, "@"); at >= 0 {
			u = u[at+1:] // 凭据走独立 env, 这里只取 host:port
		}
		if i := strings.LastIndex(u, ":"); i > 0 {
			host, port = u[:i], u[i+1:]
		} else {
			host = u
		}
	}
	// 主机名 → 数字 IP(proxychains 首跳要求)
	proxyHost := host
	if net.ParseIP(host) == nil {
		if ips, err := net.LookupHost(host); err == nil && len(ips) > 0 {
			proxyHost = ips[0]
		}
	}
	proxychainsHost, proxychainsPort = proxyHost, port
	// ★ ADR-015: egress SOCKS5 只接受 user/pass 认证(taskID:token),
	// proxychains-ng 语法: socks5 <ip> <port> <user> <pass>
	user, pass := envOr("MRRIGHT_PROXY_USER", ""), envOr("MRRIGHT_PROXY_PASS", "")
	const path = "/tmp/proxychains.conf"
	if err := writeIntentProxychains(path, proxyHost, port, user, pass); err != nil {
		fmt.Printf("[runner] proxychains.conf write failed: %v\n", err)
		return
	}
	// 暴露给子进程: proxychains4 读取该文件(execBash 会按意图覆盖)
	os.Setenv("PROXYCHAINS_CONF_FILE", path)
	fmt.Printf("[runner] proxychains configured: socks5 %s %s (%s)\n", proxyHost, port, path)
}

// writeIntentProxychains: 写一份 proxychains 配置。user 可为
// "taskID"(任务级, 全局默认)或 "taskID.intentID"(意图级, execBash 注入)。
func writeIntentProxychains(path, host, port, user, pass string) error {
	auth := ""
	if user != "" && pass != "" {
		auth = " " + user + " " + pass
	}
	conf := fmt.Sprintf(`strict_chain
tcp_read_time_out 20000
tcp_connect_time_out 10000
quiet_mode

[ProxyList]
socks5 %s %s%s
`, host, port, auth)
	return os.WriteFile(path, []byte(conf), 0644)
}

// intentProxyEnv: 把任务级代理身份改写为意图级(taskID → taskID.intentID)。
// 只动代理凭据相关变量; 空 intent 原样返回(不产生 "task." 噪声)。
// pcPath 非空时覆盖 PROXYCHAINS_CONF_FILE 指向意图专属配置。
func intentProxyEnv(base []string, taskID, intentID, pcPath string) []string {
	if intentID == "" || taskID == "" {
		return base
	}
	oldCred := taskID + ":"
	newCred := taskID + "." + intentID + ":"
	out := make([]string, 0, len(base)+1)
	seenPC := false
	for _, e := range base {
		k, v, ok := strings.Cut(e, "=")
		if !ok {
			out = append(out, e)
			continue
		}
		switch k {
		case "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "MRRIGHT_SOCKS":
			v = strings.ReplaceAll(v, oldCred, newCred)
		case "MRRIGHT_PROXY_USER":
			if v == taskID {
				v = taskID + "." + intentID
			}
		case "PROXYCHAINS_CONF_FILE":
			if pcPath != "" {
				v = pcPath
			}
			seenPC = true
		}
		out = append(out, k+"="+v)
	}
	if pcPath != "" && !seenPC {
		out = append(out, "PROXYCHAINS_CONF_FILE="+pcPath)
	}
	return out
}
