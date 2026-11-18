package server

import (
	"strings"
	"testing"
)

// ---------- 门槛提取 ----------

func TestExtractGateTier(t *testing.T) {
	g := extractGate("POST", "http://x/api/flash-sales/flash-demo-gold/reserve", 403, `{"error":"该场次需要金卡及以上"}`)
	if g == nil {
		t.Fatal("expected tier gate")
	}
	if g.Class != "tier" {
		t.Fatalf("class=%s want tier", g.Class)
	}
	if g.Endpoint != "POST /api/flash-sales/{id}/reserve" {
		t.Fatalf("endpoint=%s", g.Endpoint)
	}
}

func TestExtractGateBalance(t *testing.T) {
	g := extractGate("POST", "http://x/api/points-mall/pm-coupon-5/redeem", 400, `{"error":"积分不足"}`)
	if g == nil || g.Class != "balance" {
		t.Fatalf("got %+v", g)
	}
}

func TestExtractGateState(t *testing.T) {
	g := extractGate("POST", "http://x/api/orders/ORD-abc123def456/confirm", 400, `{"error":"订单尚未发出，暂不能确认收货"}`)
	if g == nil || g.Class != "state" {
		t.Fatalf("got %+v", g)
	}
}

func TestExtractGateTicket(t *testing.T) {
	g := extractGate("POST", "http://x/api/orders", 403, `{"error":"结算凭证已失效，请返回确认页重新结算"}`)
	if g == nil || g.Class != "ticket" {
		t.Fatalf("got %+v", g)
	}
}

func TestExtractGateEligibility(t *testing.T) {
	g := extractGate("POST", "http://x/api/purchases", 403, `{"error":"风险承受能力与产品不匹配"}`)
	if g == nil || g.Class != "eligibility" {
		t.Fatalf("got %+v", g)
	}
}

func TestExtractGateThrottle(t *testing.T) {
	g := extractGate("POST", "http://x/api/auth/send-code", 429, `{"error":"验证码请求过于频繁，请稍后再试"}`)
	if g == nil || g.Class != "throttle" {
		t.Fatalf("got %+v", g)
	}
}

func TestExtractGateEnglish(t *testing.T) {
	g := extractGate("POST", "http://x/api/redeem", 400, `{"error":"Insufficient points balance"}`)
	if g == nil || g.Class != "balance" {
		t.Fatalf("got %+v", g)
	}
	g2 := extractGate("GET", "http://x/api/premium", 403, `{"error":"Requires gold membership level"}`)
	if g2 == nil || g2.Class != "tier" {
		t.Fatalf("got %+v", g2)
	}
}

func TestExtractGateNoSignal(t *testing.T) {
	// 2xx 不产生 gate
	if g := extractGate("GET", "http://x/api/me", 200, `{"user":{}}`); g != nil {
		t.Fatal("2xx should not gate")
	}
	// 5xx 是故障不是门槛
	if g := extractGate("POST", "http://x/api/orders", 500, `{"error":"internal"}`); g != nil {
		t.Fatal("5xx should not gate")
	}
	// 普通 404 无业务语义
	if g := extractGate("GET", "http://x/api/nope", 404, `{"error":"接口不存在"}`); g != nil {
		t.Fatal("plain 404 should not gate")
	}
	// 静态资源
	if g := extractGate("GET", "http://x/app.js", 403, `{"error":"需要金卡"}`); g != nil {
		t.Fatal("static path should not gate")
	}
}

func TestNormalizePath(t *testing.T) {
	cases := map[string]string{
		"/api/orders/ORD-fdbaaa7af65e828bc6":      "/api/orders/{id}",
		"/api/holdings/HD_a3e4ff4f2666d37d1b72/redeem": "/api/holdings/{id}/redeem",
		"/api/flash-sales/flash-demo-gold/reserve": "/api/flash-sales/{id}/reserve",
		"/api/me": "/api/me",
		"/api/transfers/12345": "/api/transfers/{id}",
	}
	for in, want := range cases {
		if got := normalizePath(in); got != want {
			t.Errorf("normalizePath(%s)=%s want %s", in, got, want)
		}
	}
}

// ---------- 参数变体提取 ----------

func TestExtractFrontendVariants(t *testing.T) {
	js := `
	fetch('/api/orders/' + id + '?scene=flash');
	api('/api/me?scene=member', {method:'PATCH'});
	const body = {scene: 'flash-review', purpose: 'reservation'};
	params.set('receipt', '1');
	fetch('/api/auth/send-code', {body: JSON.stringify({purpose: 'login'})});
	`
	pvs := extractFrontendVariants(js)
	byName := map[string]paramVariant{}
	for _, p := range pvs {
		byName[p.Name] = p
	}
	if v, ok := byName["scene"]; !ok {
		t.Fatal("scene not extracted")
	} else {
		joined := strings.Join(v.Values, ",")
		for _, want := range []string{"flash", "member", "flash-review"} {
			if !strings.Contains(joined, want) {
				t.Errorf("scene values %s missing %s", joined, want)
			}
		}
	}
	if v, ok := byName["purpose"]; !ok {
		t.Fatal("purpose not extracted")
	} else if !strings.Contains(strings.Join(v.Values, ","), "reservation") {
		t.Errorf("purpose values %v", v.Values)
	}
	if _, ok := byName["receipt"]; !ok {
		t.Fatal("receipt not extracted")
	}
}

func TestExtractFrontendVariantsNoise(t *testing.T) {
	js := `var x = {version: '1.2', lang: 'zh', theme: 'dark', width: '100'}; fetch('/a?v=2&t=123');`
	pvs := extractFrontendVariants(js)
	for _, p := range pvs {
		if frontendNoiseKeys[strings.ToLower(p.Name)] {
			t.Errorf("noise key leaked: %s", p.Name)
		}
	}
}

func TestExtractTrafficVariants(t *testing.T) {
	pvs := extractTrafficVariants("GET", "http://x/api/orders/ORD-abc123def456?scene=flash&receipt=1")
	byName := map[string]paramVariant{}
	for _, p := range pvs {
		byName[p.Name] = p
	}
	if v, ok := byName["scene"]; !ok || v.Values[0] != "flash" {
		t.Fatalf("scene: %+v", v)
	}
	if v, ok := byName["scene"]; !ok || v.Path != "GET /api/orders/{id}" {
		t.Fatalf("path: %+v", v)
	}
	if _, ok := byName["receipt"]; !ok {
		t.Fatal("receipt missing")
	}
}

func TestExtractTrafficVariantsNoQuery(t *testing.T) {
	if pvs := extractTrafficVariants("GET", "http://x/api/me"); pvs != nil {
		t.Fatalf("expected nil, got %+v", pvs)
	}
}

// ---------- 覆盖三态 ----------

func TestGateBlocksDimMapping(t *testing.T) {
	// tier gate 必须阻塞 business-logic / race-condition / privilege-escalation
	dims := gateBlocksDim["tier"]
	want := map[string]bool{"business-logic": true, "race-condition": true, "privilege-escalation": true}
	for _, d := range dims {
		delete(want, d)
	}
	if len(want) != 0 {
		t.Fatalf("tier gate missing dims: %v", want)
	}
	// state gate 阻塞 state-machine / payment-state
	if !containsStr(gateBlocksDim["state"], "state-machine") || !containsStr(gateBlocksDim["state"], "payment-state") {
		t.Fatal("state gate mapping incomplete")
	}
}

func containsStr(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}
func TestTruncRespBody_FrontendKeepsTail(t *testing.T) {
	// 模拟 38KB bundle: 业务开关在后半段, 通用 16KB 截断会丢失
	body := strings.Repeat("x", 30<<10) + "purpose: 'register'; ?receipt=1"
	got := truncRespBody("http://t/app.js", body)
	if !strings.Contains(got, "receipt=1") {
		t.Error("前端 JS 留痕应保留后半段参数开关")
	}
	if len(got) != len(body) {
		t.Errorf("38KB < 512KB 不应截断, got len %d", len(got))
	}
	// 非前端路径维持 16KB
	api := strings.Repeat("y", 30<<10)
	if got := truncRespBody("http://t/api/orders", api); len(got) > (16<<10)+32 {
		t.Error("API 响应应维持 16KB 上限")
	}
	// 超大前端 body 截到 512KB
	huge := strings.Repeat("z", 600<<10)
	if got := truncRespBody("http://t/app.js", huge); len(got) > (512<<10)+32 {
		t.Error("前端 body 超 512KB 应截断")
	}
}
