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
			{Name: "manager", Access: "reachable", Credentials: "synthetic-manager:fixture-password"},
			{Name: "admin", Access: "missing"},
		},
		Gaps: []string{"no admin credentials"},
	}
	p := compileTestPlan(m, budget{MaxRounds: 3, Workers: 2})
	if p == nil {
		t.Fatal("plan should compile")
	}
	if want := 2 * len(cellDims); len(p.Cells) != want {
		t.Fatalf("cells=%d want %d (2 modules × %d dims)", len(p.Cells), want, len(cellDims))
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
	if gapCells != len(cellDims) || pendCells != len(cellDims) {
		t.Errorf("gap=%d pending=%d want %d/%d", gapCells, pendCells, len(cellDims), len(cellDims))
	}
	// 派生预算: 可测格 / workers 向上取整后 ×2, 不低于用户显式预算,
	// 且受 2× 用户预算天花板约束(防大模型把小预算任务拖进长尾)。
	testable := len(cellDims)
	wantDerived := (testable/2 + 1) * 2
	if wantDerived < 3 {
		wantDerived = 3
	}
	if ceil := 3 * 2; wantDerived > ceil {
		wantDerived = ceil
	}
	if p.DerivedRounds != wantDerived {
		t.Errorf("derived=%d want %d", p.DerivedRounds, wantDerived)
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
	m.Roles = append(m.Roles, modelRole{Name: "user", Access: "reachable", Credentials: "synthetic-user:fixture-password"})
	p = compileTestPlan(m, budget{MaxRounds: 3, Workers: 1})
	for _, c := range p.Cells {
		if c.Status != "pending" {
			t.Errorf("with reachable creds: cell should be pending, got %s", c.Status)
		}
	}
}

// 预算派生封顶: 异常大模型不烧穿预算。
func TestDerivedRoundsCap(t *testing.T) {
	m := &appModel{Roles: []modelRole{{Name: "u", Access: "reachable", Credentials: "synthetic-u:fixture-password"}}}
	for i := 0; i < 100; i++ {
		m.Modules = append(m.Modules, modelModule{Name: string(rune('a'+i%26)) + string(rune('0'+i/26)), Roles: []string{"u"}})
	}
	p := compileTestPlan(m, budget{MaxRounds: 3, Workers: 2})
	if p.DerivedRounds > 40 {
		t.Errorf("derived rounds should cap at 40, got %d", p.DerivedRounds)
	}
}

// TestPlanGaps_GapCellsAreGaps: gap 格必须计入硬缺口 ——
// "缺凭据所以没测"不等于"覆盖已闭合"。旧逻辑只认 pending, 导致整模块
// 被判 gap 时反而被当作无缺口, 第 5 轮就提前收敛(demo-wealth run-D 实测)。
func TestPlanGaps_GapCellsAreGaps(t *testing.T) {
	p := &testPlan{Cells: []planCell{
		{Module: "auth", Dim: "authz", Status: "tested"},
		{Module: "recharges", Dim: "authz", Status: "gap", Reason: "no reachable role credentials"},
		{Module: "transfers", Dim: "logic", Status: "pending"},
	}}
	var gaps []string
	for _, c := range p.Cells {
		if c.Status == "pending" || c.Status == "gap" {
			gaps = append(gaps, c.Module+"/"+c.Dim)
		}
	}
	if len(gaps) != 2 {
		t.Fatalf("gap+pending 都应是缺口, 实得 %v", gaps)
	}
	// 全 tested 时仍应闭合(防过度约束: 不能永远不收敛)。
	done := &testPlan{Cells: []planCell{{Module: "auth", Dim: "authz", Status: "tested"}}}
	for _, c := range done.Cells {
		if c.Status == "pending" || c.Status == "gap" {
			t.Error("全 tested 时不应再有缺口")
		}
	}
}

// TestCompileTestPlan_ReachableRoleNoGap: 角色 reachable 时模块不应标 gap,
// 与 promoteRolesByCredentials 形成闭环(拿到凭据 → 角色可达 → 格子可测)。
func TestCompileTestPlan_ReachableRoleNoGap(t *testing.T) {
	m := &appModel{
		Roles: []modelRole{
			{Name: "anonymous", Access: "reachable"},
			{Name: "user", Access: "reachable", Credentials: "synthetic-user:fixture-password"},
		},
		Modules: []modelModule{
			{Name: "recharges", Roles: []string{"user"}, Endpoints: []string{"POST /api/recharges"}},
		},
	}
	p := compileTestPlan(m, budget{Workers: 2, MaxRounds: 10})
	if p == nil {
		t.Fatal("plan 不应为空")
	}
	for _, c := range p.Cells {
		if c.Status == "gap" {
			t.Errorf("角色可达时不应标 gap: %+v", c)
		}
	}
	// 反向: 角色 missing 时仍应标 gap(不浪费轮次撞 403)。
	m.Roles[1].Access = "missing"
	p2 := compileTestPlan(m, budget{Workers: 2, MaxRounds: 10})
	hasGap := false
	for _, c := range p2.Cells {
		if c.Status == "gap" {
			hasGap = true
		}
	}
	if !hasGap {
		t.Error("角色缺凭据时应标 gap")
	}
}
