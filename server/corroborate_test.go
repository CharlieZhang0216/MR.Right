package server

import "testing"

// TestEvidenceHit_DynamicPaths 旧白名单没有 orders/coupons/uploads 等电商路径,
// 极限深测 13 条高危里 8 条佐证 NULL。通用路径正则必须覆盖任意业务路由。
func TestEvidenceHit_DynamicPaths(t *testing.T) {
	te := &trafficEvidence{
		seenPaths: map[string]bool{
			"/api/orders/ORD-5ae8527bbcdf305e02": true,
			"/api/coupons/cp-member/claim":       true,
			"/api/uploads":                       true,
		},
		seenMethods: map[string]map[string]bool{
			"/api/orders/ORD-5ae8527bbcdf305e02": {"GET": true},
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

// TestSpecificEndpoint: 根路径与静态资源不构成端点级证据
// (2026-11-18 双靶机实测: SPA GET / 200 把 10 条 negative 全部误标 contradicted)。
func TestSpecificEndpoint(t *testing.T) {
	for _, p := range []string{"/", "", "/index.html", "/app.js", "/styles.css", "/logo.png", "/assets/x.woff2"} {
		if specificEndpoint(p) {
			t.Errorf("should NOT be specific endpoint: %q", p)
		}
	}
	for _, p := range []string{"/api/me", "/api/orders/ord-123", "/auth/login", "/api/coupons/cp-member/claim"} {
		if !specificEndpoint(p) {
			t.Errorf("should be specific endpoint: %q", p)
		}
	}
}

// TestEndpointMatch: 段边界匹配, 不允许 /api 泛匹配所有 /api/*。
func TestEndpointMatch(t *testing.T) {
	cases := []struct {
		traffic, claim string
		want           bool
	}{
		{"/api/orders/ord-123", "/api/orders", true}, // 具体实例
		{"/api/orders", "/api/orders/ord-123", true}, // 声称含 ID
		{"/api/orders", "/api/orders", true},         // 精确
		{"/api/orders", "/api/order", false},         // 段边界: order ≠ orders
		{"/api/ordership/x", "/api/orders", false},   // 前缀但非段边界
		{"/api/me", "/api/admin/staff", false},       // 无关端点
	}
	for _, c := range cases {
		if got := endpointMatch(c.traffic, c.claim); got != c.want {
			t.Errorf("endpointMatch(%q,%q)=%v want %v", c.traffic, c.claim, got, c.want)
		}
	}
}

// TestWriteSuccessSemantics: GET 200 不进写成功集, POST/PUT/PATCH/DELETE 2xx 才进。
// 用 loadTrafficEvidence 的内存构造等价逻辑直接验证 map 语义。
func TestWriteSuccessSemantics(t *testing.T) {
	te := &trafficEvidence{
		seenPaths: map[string]bool{}, successByPath: map[string]int{}, successSample: map[string]string{},
		writeSuccessByPath: map[string]int{}, writeSuccessSample: map[string]string{},
	}
	record := func(method, p string, code int) {
		te.seenPaths[p] = true
		if code >= 200 && code < 300 {
			te.successByPath[p]++
			switch method {
			case "POST", "PUT", "PATCH", "DELETE":
				te.writeSuccessByPath[p]++
			}
		}
	}
	record("GET", "/", 200)
	record("GET", "/api/me", 200)
	record("POST", "/api/coupons/cp-member/claim", 200)
	record("POST", "/api/upload", 400)
	if len(te.writeSuccessByPath) != 1 {
		t.Fatalf("write success should only contain claim endpoint, got %v", te.writeSuccessByPath)
	}
	if te.writeSuccessByPath["/api/coupons/cp-member/claim"] != 1 {
		t.Errorf("claim write count wrong: %v", te.writeSuccessByPath)
	}
	if te.successByPath["/"] != 1 {
		t.Errorf("GET / should still count in overall success (corroboration channel unchanged)")
	}
}

// TestPositiveClaimRe: 阳性"被接受"断言措辞识别。
// 必须区分【结果性断言】(被接受/已生效 → 可反证)与【过程性描述】(尝试/探测 → 不可反证),
// 否则会把正常的"我试了但被拒"渗透过程全标成矛盾(过度约束)。
func TestPositiveClaimRe(t *testing.T) {
	accepted := []string{
		"POST /api/holdings/{id}/redeem with amount=999999999 was accepted.",
		"Server accepted the out-of-range rateBps=999999 value.",
		"Successfully modified another user's order status to completed.",
		"The endpoint allows arbitrary approvedAmount without bound.",
		"SELF-PATCH -> 200 {\"role\":\"admin\"}",
		"The account balance became -999999997750000 after the redeem.",
	}
	for _, a := range accepted {
		if !positiveAcceptedRe.MatchString(a) {
			t.Errorf("阳性被接受断言未识别: %s", a)
		}
	}
	processOnly := []string{
		"Tried POST /api/admin/settings with rateBps=999999; probing for validation gaps.",
		"Attempted to redeem more than principal to see whether bounds exist.",
		"Sent 20 variants of the amount field to enumerate validation branches.",
	}
	for _, p := range processOnly {
		if positiveAcceptedRe.MatchString(p) {
			t.Errorf("过程性描述不应被当成被接受断言: %s", p)
		}
	}
}

// Exercise the actual production audit kernel, not a copied decision algorithm.
func positiveContradiction(te *trafficEvidence, claimPath string) string {
	return positiveClaimContradiction(te, "Server accepted the abusive write", "", "POST "+claimPath+" was accepted")
}

// TestPositiveAudit_RejectedOnlyClaim: demo-wealth 基线误报的原型 ——
// worker 声称超额赎回被接受, 留痕里该端点两次都 400, 零成功 → 必须标矛盾。
func TestPositiveAudit_RejectedOnlyClaim(t *testing.T) {
	te := &trafficEvidence{
		seenPaths:          map[string]bool{"/api/holdings/holding-demo-current/redeem": true},
		successByPath:      map[string]int{},
		successSample:      map[string]string{},
		writeSuccessByPath: map[string]int{},
		writeSuccessSample: map[string]string{},
		writeRejectByPath:  map[string]int{"/api/holdings/holding-demo-current/redeem": 2},
		writeRejectSample:  map[string]string{"/api/holdings/holding-demo-current/redeem": `POST ... -> 400 {"error":"赎回金额不正确"}`},
		writeOutcomes: []writeOutcome{
			{path: "/api/holdings/holding-demo-current/redeem", method: "POST", code: 400},
			{path: "/api/holdings/holding-demo-current/redeem", method: "POST", code: 400},
		},
	}
	if positiveContradiction(te, "/api/holdings/holding-demo-current/redeem") == "" {
		t.Error("声称被接受但留痕只有 4xx, 应标矛盾")
	}
}

// TestPositiveAudit_MixedOutcomeNotFlagged: 防过度约束 —— 同端点只要有过一次
// 写成功, 就不标矛盾(可能 worker 引用的是那次成功尝试, 4xx 属正常变体探测)。
func TestPositiveAudit_MixedOutcomeNotFlagged(t *testing.T) {
	p := "/api/holdings/h1/redeem"
	te := &trafficEvidence{
		seenPaths:          map[string]bool{p: true},
		successByPath:      map[string]int{p: 3},
		successSample:      map[string]string{},
		writeSuccessByPath: map[string]int{p: 3},
		writeSuccessSample: map[string]string{p: "POST -> 200"},
		writeRejectByPath:  map[string]int{p: 5},
		writeRejectSample:  map[string]string{p: "POST -> 400"},
		writeOutcomes: []writeOutcome{
			{path: p, method: "POST", code: 400},
			{path: p, method: "POST", code: 200},
		},
	}
	if positiveContradiction(te, p) != "" {
		t.Error("同端点存在写成功时不应标矛盾(防过度约束)")
	}
}

// TestPositiveAudit_NoTrafficNotFlagged: 端点在留痕里完全不存在 → 不标
// (交给原有 evidenceHit 判 corroborated=false, 两个闸门职责不重叠)。
func TestPositiveAudit_NoTrafficNotFlagged(t *testing.T) {
	te := &trafficEvidence{
		seenPaths:          map[string]bool{"/api/other": true},
		successByPath:      map[string]int{},
		successSample:      map[string]string{},
		writeSuccessByPath: map[string]int{},
		writeSuccessSample: map[string]string{},
		writeRejectByPath:  map[string]int{},
		writeRejectSample:  map[string]string{},
	}
	if positiveContradiction(te, "/api/holdings/h9/redeem") != "" {
		t.Error("无该端点留痕时不应由本闸门下结论")
	}
}

// TestAbusedValueContradiction: 值级精准反证 —— 端点整体有合法成功,
// 但"被声称接受的那个滥用值"全部被拒 → 仍应反证。
// 原型: demo-wealth 基线 redeem 合法小额 16 次 200, amount=999999999 两次全 400,
// worker 却报 critical「接受超额赎回致负 frozen」。端点级判据会漏, 值级必须抓住。
func TestAbusedValueContradiction(t *testing.T) {
	p := "/api/holdings/h1/redeem"
	te := &trafficEvidence{
		writeOutcomes: []writeOutcome{
			{path: p, method: "POST", code: 200, tokens: bodyValueTokens(`{"amount":10000}`)},
			{path: p, method: "POST", code: 400, tokens: bodyValueTokens(`{"amount":999999999}`)},
			{path: p, method: "POST", code: 400, tokens: bodyValueTokens(`{"amount":999999999}`)},
		},
	}
	if abusedValueContradiction(te, "/api/holdings/{id}/redeem", []string{"999999999"}) == "" {
		t.Error("滥用值全被拒, 应反证")
	}
	// 防过度约束: 该值曾成功过 → 不反证。
	te.writeOutcomes = append(te.writeOutcomes, writeOutcome{
		path: p, method: "POST", code: 200, tokens: bodyValueTokens(`{"amount":999999999}`)})
	if abusedValueContradiction(te, "/api/holdings/{id}/redeem", []string{"999999999"}) != "" {
		t.Error("该值存在成功记录时不应反证")
	}
}

// TestAbusedValueContradiction_5xxNotRejected: 5xx 不算干净拒绝 ——
// acme-portal 跨 owner 附件写返回 500 却真的落盘, 是真漏洞, 不得反证。
func TestAbusedValueContradiction_5xxNotRejected(t *testing.T) {
	p := "/upload/attachment/order/1"
	te := &trafficEvidence{writeOutcomes: []writeOutcome{
		{path: p, method: "POST", code: 400, tokens: bodyValueTokens(`{"entity_id":100001}`)},
		{path: p, method: "POST", code: 500, tokens: bodyValueTokens(`{"entity_id":100001}`)},
	}}
	if abusedValueContradiction(te, p, []string{"100001"}) != "" {
		t.Error("5xx 可能已产生副作用, 不应反证")
	}
}

// TestClaimedAbuseValues: 只提取被声称接受的极端/赋值数值, 不误取正常业务值。
func TestClaimedAbuseValues(t *testing.T) {
	norm := normalizeCorpus(`POST /api/holdings/{id}/redeem with amount=999999999 was accepted; payout=999999999. Supplying a NEGATIVE approvedAmount (-100000) increased frozen.`)
	vals := claimedAbuseValues(norm)
	want := map[string]bool{"999999999": false, "-100000": false}
	for _, v := range vals {
		if _, ok := want[v]; ok {
			want[v] = true
		}
	}
	for v, got := range want {
		if !got {
			t.Errorf("未提取到滥用值 %s (实得 %v)", v, vals)
		}
	}
	// 普通小额不应被当成滥用值候选。
	for _, v := range claimedAbuseValues(normalizeCorpus(`amount=100 was accepted`)) {
		if v == "100" {
			t.Error("低特异性数值不应作为滥用值候选")
		}
	}
}

// TestTemplateEndpointMatch: 反证专用匹配 —— 支持 {id}/:id 模板, 但不做
// 双向前缀放宽(那会让 /api/me 匹配 /api/me/xxx 造成误标)。
func TestTemplateEndpointMatch(t *testing.T) {
	yes := [][2]string{
		{"/api/payments/pay_abc123/complete", "/api/payments/{id}/complete"},
		{"/api/orders/ord-1", "/api/orders/:id"},
		{"/api/transfers", "/api/transfers"},
	}
	for _, c := range yes {
		if !templateEndpointMatch(c[0], c[1]) {
			t.Errorf("应匹配: %v", c)
		}
	}
	no := [][2]string{
		{"/api/me/settings", "/api/me"},
		{"/api/transactions", "/transactions"},
		{"/api/admin/withdrawals", "/api/admin/withdrawals/{id}/review"},
	}
	for _, c := range no {
		if templateEndpointMatch(c[0], c[1]) {
			t.Errorf("不应匹配(防误标): %v", c)
		}
	}
}

// TestInvalidPlaceholderFilter: worker 拼错的占位 ID 请求不计入"服务端拒绝"。
func TestInvalidPlaceholderFilter(t *testing.T) {
	bad := []string{"/api/admin/withdrawals/none/review", "/api/orders/null", "/api/x/placeholder", "/api/x/{id}"}
	for _, b := range bad {
		if !invalidPlaceholderRe.MatchString(b) {
			t.Errorf("占位路径未识别: %s", b)
		}
	}
	good := []string{"/api/admin/withdrawals/wd_d422d4e9162eba9f23a7/review", "/api/holdings/h1/redeem"}
	for _, g := range good {
		if invalidPlaceholderRe.MatchString(g) {
			t.Errorf("真实实例路径不应被当占位: %s", g)
		}
	}
}

// TestDeclaredSuccessRejectNear: 就地成功/拒绝声明识别 ——
// 链上已成功的辅助端点与证据自陈被拦的端点都不参与反证。
func TestDeclaredSuccessRejectNear(t *testing.T) {
	norm := normalizeCorpus(`PATCH admin pw -> 200 {...}; /api/admin/workspace -> 200 {"staffWorkspace":"abc"}; POST /api/flash-sales/x/products/p04/order -> 403 {"error":"请先预约"}`)
	if !declaredSuccessNear(norm, "/api/admin/workspace") {
		t.Error("就地 200 声明应识别")
	}
	if !declaredRejectNear(norm, "/api/flash-sales/x/products/p04/order") {
		t.Error("就地 403 声明应识别")
	}
	if declaredSuccessNear(norm, "/api/never-mentioned") {
		t.Error("未出现的路径不应命中")
	}
}
