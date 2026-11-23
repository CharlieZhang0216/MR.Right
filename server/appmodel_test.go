package server

import (
	"encoding/json"
	"testing"
)

// 闸门判据: 空模型/无端点/无角色不过闸; 小模型(1 模块 1 角色带端点)过闸。
func TestModelCompleteGate(t *testing.T) {
	cases := []struct {
		name string
		m    *appModel
		want bool
	}{
		{"nil", nil, false},
		{"empty", &appModel{}, false},
		{"modules-no-endpoints", &appModel{
			Modules: []modelModule{{Name: "orders"}},
			Roles:   []modelRole{{Name: "user", Access: "reachable"}},
		}, false},
		{"no-roles", &appModel{
			Modules: []modelModule{{Name: "orders", Endpoints: []string{"GET /orders"}}},
		}, false},
		{"small-valid", &appModel{
			Modules: []modelModule{{Name: "orders", Endpoints: []string{"GET /orders"}}},
			Roles:   []modelRole{{Name: "user", Access: "reachable"}},
		}, true},
	}
	for _, c := range cases {
		if got := c.m.modelComplete(); got != c.want {
			t.Errorf("%s: modelComplete()=%v want %v", c.name, got, c.want)
		}
	}
}

// 建模轮上限自适应: 小预算保底 2, 大预算 1/3 派生封顶 6。
func TestModelingCap(t *testing.T) {
	cases := []struct{ max, want int }{
		{3, 2}, {6, 2}, {9, 3}, {12, 4}, {30, 6}, {100, 6},
	}
	for _, c := range cases {
		if got := modelingCap(budget{MaxRounds: c.max}); got != c.want {
			t.Errorf("max=%d: cap=%d want %d", c.max, got, c.want)
		}
	}
}

func TestModelingEnabled(t *testing.T) {
	if !modelingEnabled(budget{}) {
		t.Error("default should enable modeling")
	}
	if modelingEnabled(budget{Modeling: "off"}) {
		t.Error("explicit off should disable")
	}
	if modelingEnabled(budget{Modeling: "OFF"}) {
		t.Error("off should be case-insensitive")
	}
}

// unionStr: 并集去重保序, 空串过滤, 上限 60。
func TestUnionStr(t *testing.T) {
	got := unionStr([]string{"a", "b", ""}, []string{"b", "c"})
	if len(got) != 3 || got[0] != "a" || got[2] != "c" {
		t.Errorf("unionStr=%v", got)
	}
	var big []string
	for i := 0; i < 100; i++ {
		big = append(big, string(rune('a'+i%26))+string(rune('0'+i/26)))
	}
	if len(unionStr(big, nil)) > 60 {
		t.Error("unionStr should cap at 60")
	}
}

// 建模低风险写白名单: 注册/登录/创建豁免; 删除/支付/转账一律不豁免。
func TestModelingWriteWhitelist(t *testing.T) {
	allow := []string{
		`curl -X POST http://t/auth/register -d '{"username":"test2"}'`,
		`curl -X POST http://t/api/orders -d '{"item":"x"}'`, // create 语义? 无关键词 → 不豁免
		`curl -X POST http://t/signup -d 'u=a&p=b'`,
		`curl -c jar -X POST http://t/auth/login -d 'u=a&p=b'`,
	}
	// 注: 第二条无白名单关键词, 应不豁免 —— 单独断言
	if modelingWriteWhitelisted(allow[1]) {
		t.Error("plain POST without whitelist keyword should not be exempted")
	}
	for _, c := range []string{allow[0], allow[2], allow[3]} {
		if !modelingWriteWhitelisted(c) {
			t.Errorf("should whitelist: %s", c)
		}
	}
	deny := []string{
		`curl -X DELETE http://t/api/orders/1`,
		`curl -X POST http://t/api/register -d '{}' && curl -X POST http://t/api/transfer -d '{}'`,
		`curl -X POST http://t/orders/1/refund`,
		`curl http://t/health`, // 无写语义
	}
	for _, c := range deny {
		if modelingWriteWhitelisted(c) {
			t.Errorf("should NOT whitelist: %s", c)
		}
	}
}

// 前端非 /api 路由收割: href/action/fetch 字面量提取(根因③确定性兜底)。
func TestFrontendModulePathRe(t *testing.T) {
	body := `<a href="/graphql">GraphQL</a> <a href="/admin">Admin</a>
	<form action="/orders/create"> <script>fetch("/notes/list")</script>
	<link href="/static/app.css"> <a href="/api/v1/x">api</a>`
	hits := map[string]bool{}
	for _, m := range reFrontendModulePath.FindAllStringSubmatch(body, -1) {
		p := m[1]
		if p == "" {
			p = m[2]
		}
		hits[p] = true
	}
	for _, want := range []string{"/graphql", "/admin", "/orders/create", "/notes/list"} {
		if !hits[want] {
			t.Errorf("missing harvest: %s (got %v)", want, hits)
		}
	}
}

// 模型 JSON 往返: schema 字段完整保留。
func TestAppModelJSONRoundtrip(t *testing.T) {
	m := appModel{
		Summary: "CRM app",
		Modules: []modelModule{{Name: "orders", BasePath: "/orders", Endpoints: []string{"GET /orders"}, Roles: []string{"manager"}, UIVisible: true}},
		Roles:   []modelRole{{Name: "admin", Access: "missing"}},
		Flows:   []modelFlow{{Name: "order lifecycle", Steps: []string{"create", "pay"}, States: []string{"pending", "paid"}}},
		Gaps:    []string{"no admin credentials"},
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var back appModel
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if back.Modules[0].BasePath != "/orders" || back.Roles[0].Access != "missing" || len(back.Flows[0].States) != 2 {
		t.Errorf("roundtrip lost fields: %+v", back)
	}
}