package server

// facts_semantics_test.go —— 遗留两项的离线契约:
//  ① surface na → 攻击面维度语义映射(纯形态, fail-closed);
//  ② 终态 gaps 随 established facts 刷新(确定性文本匹配, 零 LLM)。

import (
	"reflect"
	"testing"
)

func TestSurfaceSemanticDims(t *testing.T) {
	known := knownDispositionDims()
	cases := map[string][]string{
		"surface:/api/payment":     {"payment-state"},
		"surface:/api/pay":         {"payment-state"},
		"surface:/api/payments":    {"payment-state"},
		"surface:/api/checkout":    {"payment-state"},
		"surface:/api/orders/{id}/pay": {"payment-state"},
		"surface:/api/auth":        {"authentication", "session-security"},
		"surface:/api/login":       {"authentication", "session-security"},
		"surface:/api/session":     {"session-security"},
		"surface:/api/upload":      {"upload-content"},
		"surface:/api/attachments": {"upload-content"},
		"surface:/api/debug":       {"info-disclosure"},
		"surface:/api/env":         {"info-disclosure"},
		"surface:/api/backup":      {"info-disclosure"},
		"surface:/api/admin":       {"privilege-escalation"},
		"surface:/api/search":      nil, // 无维度语义: 不臆测
		"surface:/api/ping":        nil,
		"surface:/api/orders":      nil, // 泛业务词不映射(过度关闭会误伤)
		"payment-state":            nil, // 非 surface 声明不参与
	}
	for dim, want := range cases {
		got := surfaceSemanticDims(dim, known)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("surfaceSemanticDims(%q)=%v want %v", dim, got, want)
		}
	}
}

func TestSurfaceTrafficAllFailed(t *testing.T) {
	reqs := []coverageRequest{
		{URL: "http://x/api/payment", Status: 404},
		{URL: "http://x/api/payment/1", Status: 403, Denied: true},
		{URL: "http://x/api/other", Status: 200},
	}
	if !surfaceTrafficAllFailed("surface:/api/payment", reqs) {
		t.Fatal("all-4xx surface must qualify")
	}
	// 真实 2xx 出现 → 不满足(面存在, 语义映射必须撤销)
	reqs = append(reqs, coverageRequest{URL: "http://x/api/payment", Status: 200})
	if surfaceTrafficAllFailed("surface:/api/payment", reqs) {
		t.Fatal("real 2xx on the surface must disqualify")
	}
	// 零流量 → fail-closed 不映射(读不到证据 ≠ 面不存在)
	if surfaceTrafficAllFailed("surface:/api/nothing", reqs) {
		t.Fatal("zero traffic must fail closed")
	}
	// 子路径 2xx 同样否决
	reqs2 := []coverageRequest{
		{URL: "http://x/api/payment", Status: 404},
		{URL: "http://x/api/payment/confirm", Status: 200},
	}
	if surfaceTrafficAllFailed("surface:/api/payment", reqs2) {
		t.Fatal("subpath 2xx must disqualify")
	}
}

func TestGapResolvedByFacts(t *testing.T) {
	// 语料按事实行组织(键 = 值 证据), 判定按行匹配 ——
	// admin 行不能替 operator 缺口背书。
	corpus := "session.admin = admin session token tok-abc (evidence: post /auth/login -> 200 role=admin)\n" +
		"tier.gold = gold (evidence: get /me -> 200 tier=gold)"
	cases := []struct {
		gap  string
		want bool
	}{
		{"No authenticated admin session obtained", true},
		{"gap: no admin session yet", true},
		{"admin credentials not available", true},
		{"missing admin token", true},
		{"No authenticated operator session obtained", false}, // 角色未建立
		{"no payment domain on target", false},                 // 无角色语义
		{"", false},
		{"admin", false}, // 裸角色名无缺口语义, 不臆断
	}
	for _, c := range cases {
		if got := gapResolvedByFacts(c.gap, corpus); got != c.want {
			t.Errorf("gapResolvedByFacts(%q)=%v want %v", c.gap, got, c.want)
		}
	}
	// 空语料 fail-closed: 任何缺口都不算已解决
	if gapResolvedByFacts("No authenticated admin session obtained", "") {
		t.Fatal("empty fact corpus must resolve nothing")
	}
	// 跨行不背书: 只有 tier.gold 行(无 admin)时 admin 缺口不解决
	if gapResolvedByFacts("missing admin token", "tier.gold = gold (evidence: get /me -> 200)") {
		t.Fatal("facts about another subject must not resolve the gap")
	}
}

func TestFilterResolvedPlanGaps(t *testing.T) {
	p := &testPlan{Gaps: []string{
		"No authenticated admin session obtained",
		"missing-role:operator",
		"no payment domain on target",
	}}
	corpus := "session.admin = admin session established"
	got := filterResolvedPlanGaps(p.Gaps, corpus)
	want := []string{"missing-role:operator", "no payment domain on target"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("filter: got %v want %v", got, want)
	}
	// 原切片不被修改(原始声明保留可审)
	if p.Gaps[0] != "No authenticated admin session obtained" {
		t.Fatal("original gaps must stay intact for audit")
	}
}