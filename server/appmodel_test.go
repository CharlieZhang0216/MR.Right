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