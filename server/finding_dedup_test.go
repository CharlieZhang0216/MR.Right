package server

import "testing"

// TestFindingFingerprint_RealIDORDuplicates 用 2026-11-17 灰盒测试中真实产生的
// 3 条重复记录做基准: 同一个 /profile/{id} IDOR, 措辞各异但必须合并为同一指纹。
func TestFindingFingerprint_RealIDORDuplicates(t *testing.T) {
	titles := []string{
		"IDOR / Missing object-level authorization on /profile/{id} exposes other users' PII",
		"IDOR / missing object-level authorization on /profile/{id} — admin session retrieves other users' PII (email, phone, role)",
		"IDOR on /profile/{id} — admin session reads arbitrary users' PII (email, phone) while API layer blocks it",
	}
	first := findingFingerprint(titles[0])
	if first == "" {
		t.Fatal("指纹不应为空")
	}
	for _, ti := range titles[1:] {
		if got := findingFingerprint(ti); got != first {
			t.Errorf("同一 IDOR 的指纹不一致:\n  %q -> %s\n  %q -> %s", titles[0], first, ti, got)
		}
	}
	t.Logf("IDOR 指纹 = %s", first)
}

// TestFindingFingerprint_ConcreteIDsNormalize 具体 id 与模板 id 归一到同一指纹。
func TestFindingFingerprint_ConcreteIDsNormalize(t *testing.T) {
	a := findingFingerprint("IDOR on /profile/2 exposes user PII")
	b := findingFingerprint("IDOR on /profile/{id} exposes user PII")
	c := findingFingerprint("IDOR on /profile/37 exposes user PII")
	if a != b || b != c {
		t.Errorf("/profile/2、/profile/{id}、/profile/37 应归一: %s %s %s", a, b, c)
	}
}

// TestFindingFingerprint_DistinctVulnsStayDistinct 不同漏洞不得被误并。
func TestFindingFingerprint_DistinctVulnsStayDistinct(t *testing.T) {
	cases := []string{
		"IDOR / missing object-level authorization on /profile/{id} exposes other users' PII",
		"Missing CSRF protection on file upload and delete endpoints",
		"Cross-user message exposure via /api/v1/messages",
		"NoSQL/array operator injection in /search query parameter causes server error",
		"Full user directory with roles exposed via /api/v1/users",
		"GraphQL alias/batch abuse — multiple aliased queries executed in one request",
	}
	seen := map[string]int{}
	for _, c := range cases {
		seen[findingFingerprint(c)]++
	}
	for fp, n := range seen {
		if n > 1 {
			t.Errorf("%d 个不同漏洞被误并为指纹 %s", n, fp)
		}
	}
	if len(seen) != len(cases) {
		t.Errorf("期望 %d 个不同指纹, 实得 %d", len(cases), len(seen))
	}
}

// TestFindingFingerprint_ClassPriorityOverSurface "CSRF on file upload" 必须归为 csrf
// 而不是 upload —— 攻击类型优先于攻击面措辞(vulnClasses 顺序的意义)。
func TestFindingFingerprint_ClassPriorityOverSurface(t *testing.T) {
	csrf := findingFingerprint("Missing CSRF protection on file upload endpoint /upload/avatar")
	upload := findingFingerprint("Unrestricted file upload allows webshell on /upload/avatar")
	if csrf == upload {
		t.Errorf("CSRF 与上传绕过被误并: %s", csrf)
	}
	if !contains(csrf, "csrf") {
		t.Errorf("CSRF 漏洞应归类 csrf, 实得 %s", csrf)
	}
	if !contains(upload, "upload") {
		t.Errorf("上传绕过应归类 upload, 实得 %s", upload)
	}
}

// TestFindingFingerprint_SameVulnDifferentWordingStillMerges 同一端点同一类别、
// 完全不同措辞时仍应合并。
func TestFindingFingerprint_SameVulnDifferentWordingStillMerges(t *testing.T) {
	a := findingFingerprint("SQL injection in /api/v1/orders search parameter")
	b := findingFingerprint("SQLi vulnerability allowing data extraction via /api/v1/orders")
	if a != b {
		t.Errorf("同一 SQLi 未合并:\n  %s\n  %s", a, b)
	}
}

// TestFindingFingerprint_FallbackToTitle 无类别无路径时退回归一化标题, 不误并。
func TestFindingFingerprint_FallbackToTitle(t *testing.T) {
	a := findingFingerprint("Something odd happens")
	b := findingFingerprint("Something else happens")
	if a == b {
		t.Errorf("无语义特征的不同标题被误并: %s", a)
	}
	if a != normalizeTitleKey("Something odd happens") {
		t.Errorf("兜底应为归一化标题, 实得 %s", a)
	}
}

// TestFindingFingerprint_VersionedPathsPreserved v1/v2 版本段不得被当作 id 归一。
func TestFindingFingerprint_VersionedPathsPreserved(t *testing.T) {
	v1 := findingFingerprint("IDOR on /api/v1/users/{id}")
	v2 := findingFingerprint("IDOR on /api/v2/users/{id}")
	if v1 == v2 {
		t.Errorf("/api/v1 与 /api/v2 被误并: %s", v1)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}
