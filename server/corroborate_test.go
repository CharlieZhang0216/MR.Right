package server

import "testing"

// TestEvidenceHit_DynamicPaths 旧白名单没有 orders/coupons/uploads 等电商路径,
// 极限深测 13 条高危里 8 条佐证 NULL。通用路径正则必须覆盖任意业务路由。
func TestEvidenceHit_DynamicPaths(t *testing.T) {
	te := &trafficEvidence{
		seenPaths: map[string]bool{
			"/api/orders/ord-5ae8527bbcdf305e02": true,
			"/api/coupons/cp-member/claim":       true,
			"/api/uploads":                       true,
		},
		respCorpus:    "",
		successByPath: map[string]int{},
		successSample: map[string]string{},
	}
	s := &Server{}
	ev := `GET /api/orders/ORD-5ae8527bbcdf305e02 -> status completed total 1`
	hit := s.evidenceHit(te, ev)
	if hit == nil || !*hit {
		t.Errorf("电商路径佐证失败: hit=%v", hit)
	}
}

// TestEvidenceHit_ResponseBodyTokens 不带 URL 的 evidence(如 SELF-PATCH 200 {...})
// 应能靠响应体中的高特异性值 token 佐证。
func TestEvidenceHit_ResponseBodyTokens(t *testing.T) {
	te := &trafficEvidence{
		seenPaths: map[string]bool{"/api/admin/staff/u-demo-product": true},
		respCorpus: normalizeCorpus(`{"staff":{"id":"u-demo-product","role":"admin"}}
{"user":{"id":"u_synthetic_admin_0001","phone":"13900000088","role":"admin"}}`),
		successByPath: map[string]int{},
		successSample: map[string]string{},
	}
	s := &Server{}
	ev := `CREATE-AS-PRODUCT 201 {"staff":{"id":"u_synthetic_admin_0001","phone":"13900000088","role":"admin"}}`
	hit := s.evidenceHit(te, ev)
	if hit == nil || !*hit {
		t.Errorf("响应体 token 佐证失败: hit=%v", hit)
	}
}

// TestEvidenceHit_HallucinationStillCaught 防过度放宽: 路径与值都不存在 → false。
func TestEvidenceHit_HallucinationStillCaught(t *testing.T) {
	te := &trafficEvidence{
		seenPaths:     map[string]bool{"/api/orders": true},
		respCorpus:    normalizeCorpus(`{"orders":[]}`),
		successByPath: map[string]int{},
		successSample: map[string]string{},
	}
	s := &Server{}
	ev := `GET /api/debug/secrets -> 200 {"admin_password":"hunter2secret"}`
	hit := s.evidenceHit(te, ev)
	if hit == nil || *hit {
		t.Errorf("幻觉证据应 corroborated=false, 实得 %v", hit)
	}
}

// TestNegativeClaimRe 证伪措辞识别(极限深测两条假 negative 的原文风格)。
func TestNegativeClaimRe(t *testing.T) {
	positives := []string{
		"Economic state transitions are race-safe (negative result)",
		"Upload endpoint hardened: no stored XSS, traversal or SSRF",
		"Stored XSS in address fields: raw persistence but escaped output (NOT exploitable)",
	}
	for _, p := range positives {
		if !negativeClaimRe.MatchString(p) {
			t.Errorf("证伪措辞未识别: %s", p)
		}
	}
	negatives := []string{
		"Client-trusted totalAmount: goods for 1 fen",
		"IDOR read of any order + shipping PII",
	}
	for _, n := range negatives {
		if negativeClaimRe.MatchString(n) {
			t.Errorf("positive finding 被误判为证伪: %s", n)
		}
	}
}

// TestExtractValueTokens 高特异性 token 提取: 长 ID 命中, 短数字不命中。
func TestExtractValueTokens(t *testing.T) {
	toks := extractValueTokens(normalizeCorpus(`FINAL ORDER {"id":"ORD-5ae8527bbcdf305e02","total":0} 200`))
	found := false
	for _, tk := range toks {
		if tk == "ord-5ae8527bbcdf305e02" {
			found = true
		}
		if tk == "200" || tk == "0" {
			t.Errorf("短数字不应作为佐证 token: %s", tk)
		}
	}
	if !found {
		t.Errorf("长 ID 未提取: %v", toks)
	}
}