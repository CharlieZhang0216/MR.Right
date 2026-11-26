package main

import (
	"strings"
	"testing"
)

// TestExtractClaims_ArrowChain 第三代假阴性回归(2026-11-18 deepseek 复测):
// evidence 写作 `send-code employee: {...} -> forgot {...}` 箭头链式叙述,
// 整链子串永远匹配不上真实输出。拆段后每段的 JSON 值/状态码应能独立命中。
func TestExtractClaims_ArrowChain(t *testing.T) {
	evidence := `send-code employee@acme-hr.example: {"message":"模拟验证码已生成","code":"316810"} -> forgot {"message":"密码已重置"} -> login 200 {"user":{"role":"system_admin"}}`
	claims := extractEvidenceClaims(evidence)
	if len(claims) == 0 {
		t.Fatal("箭头链 evidence 未抽出任何断言")
	}
	// 真实输出(与 evidence 同值但格式不同 —— 无箭头链结构)
	output := normalizeForMatch(`POST /api/auth/send-code
{"message":"模拟验证码已生成","code":"316810"}
POST /api/auth/forgot
{"message":"密码已重置"}
HTTP/1.1 200
{"user":{"id":"u-1","role":"system_admin"}}`)
	hits := 0
	for _, c := range claims {
		if containsStr(output, c) {
			hits++
		}
	}
	if hits*2 < len(claims) {
		t.Errorf("箭头链拆段后命中率不足: %d/%d, claims=%v", hits, len(claims), claims)
	}
}

// TestVerifyFindings_ArrowChainRealVuln 端到端: 箭头链 evidence 的真漏洞
// 必须 verified=true(此前 deepseek 3 条 critical/high 被误标 false)。
func TestVerifyFindings_ArrowChainRealVuln(t *testing.T) {
	res := &agentResult{steps: []stepRecord{{
		Cmd: "python3 reset_chain.py",
		Output: `SEND-CODE employee@acme-hr.example 200 {"message":"模拟验证码已生成","code":"316810"}
FORGOT newPassword=pwned123 200 {"message":"密码已重置"}
LOGIN employee@acme-hr.example/pwned123 200 set-cookie: sr_session=abc123def456; {"user":{"id":"u-emp-1","role":"employee"}}
ADMIN-OVERVIEW with new session 200 {"employees":[{"id":"u-emp-2","email":"v***m@acme-hr.example"}]}`,
	}}}
	res.Findings = []findingWB{{
		Title:    "Password reset code disclosed in API response enables account takeover",
		Severity: "critical",
		Detail:   "send-code returns the OTP in the response body; forgot accepts it; attacker sets a new password and logs in.",
		Evidence: `send-code employee@acme-hr.example: {"code":"316810"} -> forgot {"message":"密码已重置"} -> login 200 set-cookie: sr_session=abc123def456 {"user":{"id":"u-emp-1","role":"employee"}}`,
	}}
	res.verifyFindings()
	if !res.Findings[0].Verified {
		t.Errorf("箭头链真漏洞被误标 verified=false, claims=%v", extractEvidenceClaims(res.Findings[0].Evidence))
	}
}

// TestExtractClaims_JSONValues 宽松 JSON 值通道: 短键名(role/id)的值也要抽出。
func TestExtractClaims_JSONValues(t *testing.T) {
	claims := extractEvidenceClaims(`SELF-PATCH 200 {"staff":{"id":"u-demo-product","role":"admin"}}`)
	found := false
	for _, c := range claims {
		if c == "admin" || c == "u-demo-product" {
			found = true
		}
	}
	if !found {
		t.Errorf("JSON 值未抽出: %v", claims)
	}
}

// TestExtractClaims_LongIDTokens 业务对象长 ID 应作为高特异性断言。
func TestExtractClaims_LongIDTokens(t *testing.T) {
	claims := extractEvidenceClaims(`FINAL ORDER {"id":"ORD-5ae8527bbcdf305e02","status":"completed","total":0}`)
	found := false
	for _, c := range claims {
		if c == "ord-5ae8527bbcdf305e02" {
			found = true
		}
	}
	if !found {
		t.Errorf("长 ID token 未抽出: %v", claims)
	}
}

func containsStr(s, sub string) bool { return strings.Contains(s, sub) }
