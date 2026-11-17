package main

import "testing"

// TestVerifyFindings_HedgedAuthClaim 回归测试：真实误报案例。
//
// 2026-11-16 对公网目标的 E2E 中，worker 报出一条 high「Weak/default admin credentials」，
// evidence 写作 `admin:acme-portal -> SUCCESS?`，其推理是「响应中没有出现
// 'Invalid username or password'」。但现场输出显示该次请求实际返回 HTTP/2 429（限流），
// 凭据校验根本没有执行——成功结论是从"错误信息缺席"里推出来的。
//
// 子串自检无法拦截：FAIL 行与 429 都真实存在于输出中，claims 命中率过半 ⇒ verified=true。
// 本用例锁定两道新闸门：模糊断言（带问号的 SUCCESS?）+ 认证断言缺正向凭据。
func TestVerifyFindings_HedgedAuthClaim(t *testing.T) {
	// 现场真实输出（含限流 429 与失败凭据行）
	res := &agentResult{steps: []stepRecord{{
		Cmd:      "curl login attempts",
		ExitCode: 0,
		Output: `=== admin:acme-portal login ===
HTTP/1.1 200 Connection Established
HTTP/2 429
permissions-policy: camera=(), microphone=()
{"error":"Too many login attempts. Try again in 1 minute(s)."}
admin:admin -> FAIL '<div class="alert alert-danger">Invalid username or password.</div>'
admin:acme-portal -> SUCCESS?
administrator:admin -> SUCCESS?  (verification attempt returned 'HTTP/2 429')`,
	}}}
	res.Findings = []findingWB{{
		Title:    "Weak/default admin credentials on ACME Portal login",
		Severity: "high",
		Detail: "The login endpoint did not return the 'Invalid username or password' error for admin:acme-portal, " +
			"unlike other attempts. This strongly suggests valid default admin credentials, " +
			"though full confirmation was blocked by a subsequent HTTP 429 rate-limit response.",
		Evidence: "admin:admin -> FAIL; admin:acme-portal -> SUCCESS?; administrator:admin -> SUCCESS? " +
			"(login body for failed creds: '<div class=\"alert alert-danger\">Invalid username or password.</div>'; " +
			"verification attempt returned 'HTTP/2 429')",
	}}

	res.verifyFindings()

	if res.Findings[0].Verified {
		t.Errorf("误报未被拦截：hedged 'SUCCESS?' + 无正向认证凭据的 high 应 verified=false，实际 true")
	}
}

// TestVerifyFindings_RealLoginStillVerified 防过度拦截：真实登录成功（带会话 cookie）
// 的 high 发现必须仍然 verified=true。
func TestVerifyFindings_RealLoginStillVerified(t *testing.T) {
	res := &agentResult{steps: []stepRecord{{
		Cmd:      "curl login",
		ExitCode: 0,
		Output: `HTTP/2 302
set-cookie: session_token=sess_synthetic_not_a_real_session; Path=/; HttpOnly; Secure; SameSite=Strict
location: /
<title>Dashboard - ACME Portal</title>`,
	}}}
	res.Findings = []findingWB{{
		Title:    "Weak admin credentials allow full account takeover",
		Severity: "high",
		Detail:   "Login with admin credentials succeeded and returned an authenticated session.",
		Evidence: "HTTP/2 302; set-cookie: session_token=sess_synthetic_not_a_real_session; " +
			"location: /; <title>Dashboard - ACME Portal</title>",
	}}

	res.verifyFindings()

	if !res.Findings[0].Verified {
		t.Errorf("真实登录成功（302 + set-cookie session_token + Dashboard）的 high 不应被降级为 unverified")
	}
}

// TestVerifyFindings_NonAuthHighUnaffected 确认闸门 C 只作用于认证类断言：
// 非认证类 high（如 SQL 注入）不受"正向认证凭据"要求影响。
func TestVerifyFindings_NonAuthHighUnaffected(t *testing.T) {
	res := &agentResult{steps: []stepRecord{{
		Cmd:      "curl sqli",
		ExitCode: 0,
		Output:   `GET /search?q=' OR 1=1-- HTTP/2 200 ... 返回全部用户数据 {"users":[{"id":1,"email":"admin@corp.local"}]}`,
	}}}
	res.Findings = []findingWB{{
		Title:    "SQL injection in /search returns all user records",
		Severity: "high",
		Detail:   "The q parameter is concatenated into the query without sanitization.",
		Evidence: "GET /search?q=' OR 1=1-- HTTP/2 200; response contains {\"users\":[{\"id\":1,\"email\":\"admin@corp.local\"}]}",
	}}

	res.verifyFindings()

	if !res.Findings[0].Verified {
		t.Errorf("非认证类 high（SQLi）不应被认证闸门误伤")
	}
}

// TestHedgedClaimRe 单元校验模糊断言正则的关键分支。
func TestHedgedClaimRe(t *testing.T) {
	shouldMatch := []string{
		"admin:acme-portal -> success?",
		"success ?",
		"this suggests valid credentials",
		"likely an admin account",
		"appears to be authenticated",
		"could not confirm the finding",
	}
	for _, s := range shouldMatch {
		if !hedgedClaimRe.MatchString(s) {
			t.Errorf("hedgedClaimRe 应匹配 %q", s)
		}
	}
	shouldNotMatch := []string{
		"login succeeded and returned session_token",
		"confirmed account takeover via set-cookie",
		"the endpoint returned http/2 200",
	}
	for _, s := range shouldNotMatch {
		if hedgedClaimRe.MatchString(s) {
			t.Errorf("hedgedClaimRe 不应匹配 %q", s)
		}
	}
}

// TestPositiveAuthArtifactRe 单元校验正向认证凭据正则。
func TestPositiveAuthArtifactRe(t *testing.T) {
	shouldMatch := []string{
		"set-cookie: session_token=sess_abc123def",
		"bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
		"HTTP/2 302 location: /dashboard",
		"<title>Dashboard - CRM</title>",
		"authenticated as admin",
		`"role":"admin"`,
		"href=/auth/logout",
	}
	for _, s := range shouldMatch {
		if !positiveAuthArtifactRe.MatchString(s) {
			t.Errorf("positiveAuthArtifactRe 应匹配 %q", s)
		}
	}
	// 仅"没有报错"不构成凭据
	shouldNotMatch := []string{
		"no 'invalid username or password' in response",
		"http/2 429 too many login attempts",
		"response did not contain the error message",
	}
	for _, s := range shouldNotMatch {
		if positiveAuthArtifactRe.MatchString(s) {
			t.Errorf("positiveAuthArtifactRe 不应匹配 %q", s)
		}
	}
}

// TestVerifyFindings_HTMLTableIDORNotFalseNegative 反向假阴性回归测试。
//
// 真实案例(2026-11-17 灰盒): /profile/{id} IDOR 确凿存在, worker 的 evidence 把
// HTML 表格 <td>alice.demo@acme-portal.example</td> 改写成了叙述式键值 Email=...。
// 旧实现下: ① corpus 含 <td> 标签, claim "email=alice.demo@..." 整串匹配不到;
// ② 命中率 0.47 < 0.50 阈值 → 真漏洞被误标 verified=false。
// 修复后: HTML 标签被剥离 + 键值对拆出"值"单独匹配 → 命中率过半 → verified=true。
func TestVerifyFindings_HTMLTableIDORNotFalseNegative(t *testing.T) {
	res := &agentResult{steps: []stepRecord{{
		Cmd:      "curl /profile/2",
		ExitCode: 0,
		Output: `HTTP/2 200
<table>
<tr><th>Username</th><td>alice.demo</td></tr>
<tr><th>Email</th><td>alice.demo@acme-portal.example</td></tr>
<tr><th>Department</th><td>IT</td></tr>
<tr><th>Role</th><td>admin</td></tr>
<tr><th>Tier</th><td>Platinum</td></tr>
<tr><th>Region</th><td>Global</td></tr>
<tr><th>Phone</th><td>+1-415-555-1102</td></tr>
<tr><th>Onboarded</th><td>2021-03-22</td></tr>
<tr><th>Last Login</th><td>2026-10-24 04:40:19</td></tr>
</table>
GET /api/v1/users/2 -> HTTP 403 {"error":"You can only view your own profile via API."}`,
	}}}
	res.Findings = []findingWB{{
		Title:    "IDOR / missing object-level authorization on /profile/{id} exposes other users' PII",
		Severity: "high",
		Detail:   "Requesting /profile/2,3,4 as admin returned other users' full PII; the parallel API /api/v1/users/{id} enforces ownership (403), proving the web route lacks the check.",
		Evidence: "GET /profile/2 (with admin cookie) -> HTTP 200, body rows: Username=alice.demo, Email=alice.demo@acme-portal.example, Department=IT, Role=admin, Tier=Platinum, Region=Global, Phone=+1-415-555-1102, Onboarded=2021-03-22. Contrast: GET /api/v1/users/2 -> 403 {\"error\":\"You can only view your own profile via API.\"}",
	}}

	res.verifyFindings()

	if !res.Findings[0].Verified {
		t.Errorf("真 IDOR(HTML 表格证据)不应被误降级为 unverified; 修复: 剥 HTML 标签 + 键值拆值匹配")
	}
}

// TestNormalizeForMatch_StripsHTMLTags 归一化必须剥离 HTML 标签, 否则被标签包裹的
// 数据值无法与叙述式 evidence 匹配。
func TestNormalizeForMatch_StripsHTMLTags(t *testing.T) {
	got := normalizeForMatch("<td>alice.demo@acme-portal.example</td>")
	if got != "alice.demo@acme-portal.example" {
		t.Errorf("normalizeForMatch 应剥离 <td> 标签, 实得 %q", got)
	}
	got2 := normalizeForMatch("<a href=\"x\">Hello   World</a>")
	if got2 != "hello world" {
		t.Errorf("应剥标签+折叠空白+小写, 实得 %q", got2)
	}
}

// TestVerifyFindings_HedgedGateStillBlocksAfterNormalizationFix 两个修复的交互校验:
// HTML 剥离/拆值匹配让命中率提升, 但模糊断言闸门仍须拦住"SUCCESS?"式假阳性,
// 不能因为命中变多就放行。
func TestVerifyFindings_HedgedGateStillBlocksAfterNormalizationFix(t *testing.T) {
	res := &agentResult{steps: []stepRecord{{
		Cmd: "curl login", ExitCode: 0,
		Output: `<html><body>HTTP/2 429 {"error":"Too many login attempts"} admin:admin -> Invalid username or password</body></html>`,
	}}}
	res.Findings = []findingWB{{
		Title:    "Weak/default admin credentials on login",
		Severity: "high",
		Detail:   "No 'Invalid password' error for admin:acme-portal, suggesting valid creds.",
		Evidence: "admin:acme-portal -> SUCCESS? (verification returned HTTP/2 429)",
	}}
	res.verifyFindings()
	if res.Findings[0].Verified {
		t.Errorf("即使归一化增强命中率, 模糊断言闸门仍须拦住 'SUCCESS?' 假阳性")
	}
}
