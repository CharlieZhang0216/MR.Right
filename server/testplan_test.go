package server

import "testing"

// 矩阵编译: 每模块 3 格; 全 missing 角色模块标 gap; 预算只抬高不压低。
func TestCompileTestPlan(t *testing.T) {
	m := &appModel{
		Modules: []modelModule{
			{Name: "orders", BasePath: "/orders", Roles: []string{"manager"}},
			{Name: "admin", BasePath: "/admin", Roles: []string{"admin"}},
		},
		Roles: []modelRole{
			{Name: "manager", Access: "reachable"},
			{Name: "admin", Access: "missing"},
		},
		Gaps: []string{"no admin credentials"},
	}
	p := compileTestPlan(m, budget{MaxRounds: 3, Workers: 2})
	if p == nil {
		t.Fatal("plan should compile")
	}
	if len(p.Cells) != 6 {
		t.Fatalf("cells=%d want 6 (2 modules × 3 dims)", len(p.Cells))
	}
	gapCells, pendCells := 0, 0
	for _, c := range p.Cells {
		if c.Module == "admin" {
			if c.Status != "gap" {
				t.Errorf("admin cell %s should be gap, got %s", c.Dim, c.Status)
			}
			gapCells++
		} else if c.Status == "pending" {
			pendCells++
		}
	}
	if gapCells != 3 || pendCells != 3 {
		t.Errorf("gap=%d pending=%d want 3/3", gapCells, pendCells)
	}
	// 派生预算: 3 可测格 / 2 workers → (1+1)*2=4 > 用户 3 → 抬高到 4
	if p.DerivedRounds != 4 {
		t.Errorf("derived=%d want 4", p.DerivedRounds)
	}
	// 用户显式大预算不被压低
	p2 := compileTestPlan(m, budget{MaxRounds: 20, Workers: 2})
	if p2.DerivedRounds != 20 {
		t.Errorf("derived should not lower explicit budget: %d", p2.DerivedRounds)
	}
	// 无模型不编译
	if compileTestPlan(nil, budget{}) != nil {
		t.Error("nil model should not compile")
	}
}

// 无角色标注的模块: 有任一可用凭据 → 可测; 全缺 → gap。
func TestCompilePlanNoRoleModules(t *testing.T) {
	m := &appModel{
		Modules: []modelModule{{Name: "public"}},
		Roles:   []modelRole{{Name: "admin", Access: "missing"}},
	}
	p := compileTestPlan(m, budget{MaxRounds: 3, Workers: 1})
	for _, c := range p.Cells {
		if c.Status != "gap" {
			t.Errorf("no reachable creds: cell should be gap, got %s", c.Status)
		}
	}
	m.Roles = append(m.Roles, modelRole{Name: "user", Access: "reachable"})
	p = compileTestPlan(m, budget{MaxRounds: 3, Workers: 1})
	for _, c := range p.Cells {
		if c.Status != "pending" {
			t.Errorf("with reachable creds: cell should be pending, got %s", c.Status)
		}
	}
}

// 预算派生封顶: 异常大模型不烧穿预算。
func TestDerivedRoundsCap(t *testing.T) {
	m := &appModel{Roles: []modelRole{{Name: "u", Access: "reachable"}}}
	for i := 0; i < 100; i++ {
		m.Modules = append(m.Modules, modelModule{Name: string(rune('a' + i%26)) + string(rune('0' + i/26)), Roles: []string{"u"}})
	}
	p := compileTestPlan(m, budget{MaxRounds: 3, Workers: 2})
	if p.DerivedRounds > 40 {
		t.Errorf("derived rounds should cap at 40, got %d", p.DerivedRounds)
	}
}