package server

// planner_ceiling_test.go —— 续跑预算天花板契约(2026-12-26)。
//
// 背景(4K 商业演示 pause/resume 段实测): 对已收敛任务点 Start 续跑, planner
// 在首个 LLM 调用前就收尾, running 窗口极短 → Pause/Resume 按钮一闪即逝。
// 根因: roundCeiling 在 Phase B 计划编译**之前**用原始 MaxRounds 算定,
// Phase B 把 base 抬到派生值后 ceiling 没同步抬高 —— 续跑水位落在
// [原始ceiling, 派生base+extend] 区间时, limit=min(base+extend,ceiling) 被
// 原始 ceiling 卡死, 循环几乎不进即收尾。
//
// 信任边界: 与靶机/模型/轮数无关。ceiling 必须跟随**有效 base**(派生后),
// 且仍受 2×/40 防烧钱封顶约束; 不得因续跑水位而无界抬高。

import "testing"

// PC-01: 派生抬高 base 后, ceiling 必须跟随有效 base —— 续跑不被原始 ceiling 卡死。
func TestPlannerRoundCeilingFollowsDerivedBase(t *testing.T) {
	// demo 实况: 原始 max_rounds=4, extend=2, 派生 base=8。
	// 旧逻辑 ceiling=min(4*2,40)+2=10 → 续跑水位 10 时 limit=min(8+2,10)=10, 瞬间收尾。
	// 新逻辑 ceiling=min(8*2,40)+2=18 → limit=min(8+2,18)=10, 续跑有真实窗口。
	if got := plannerRoundCeiling(8, 2); got != 18 {
		t.Fatalf("ceiling must follow derived base 8: got %d want 18", got)
	}
	// 原始 base=4 时 ceiling=10(零回归: 小预算任务不被抬高)。
	if got := plannerRoundCeiling(4, 2); got != 10 {
		t.Fatalf("small budget ceiling must stay 10: got %d", got)
	}
}

// PC-02: 防烧钱封顶不回归 —— 派生 cap 受 2×base 与 40 双重约束。
// 注意: 40 只封顶**派生抬升幅度**, 不压低用户显式 base(与 compileTestPlan
// "只抬高不压低"一致) —— 显式给 100 轮预算的用户不被静默砍到 40。
func TestPlannerRoundCeilingCapsPreserved(t *testing.T) {
	// base=30: 2×=60 但 40 绝对上限约束派生 cap → max(30,40)=40, +extend=42。
	if got := plannerRoundCeiling(30, 2); got != 42 {
		t.Fatalf("40 cap on derived lift: got %d want 42", got)
	}
	// base=20: 2×=40 恰好触顶 → max(20,40)=40, +2=42。
	if got := plannerRoundCeiling(20, 2); got != 42 {
		t.Fatalf("2x cap boundary: got %d want 42", got)
	}
	// base=8: 2×=16<40 → max(8,16)=16, +2=18(派生抬升不受 40 影响)。
	if got := plannerRoundCeiling(8, 2); got != 18 {
		t.Fatalf("small base 2x lift: got %d want 18", got)
	}
	// 显式大 base=100: 派生 cap=min(200,40)=40<100 不抬高 → ceiling=100+2=102。
	// 用户显式预算不被静默压低(防烧钱靠 compileTestPlan 派生封顶, 不靠砍显式值)。
	if got := plannerRoundCeiling(100, 2); got != 102 {
		t.Fatalf("explicit base must not be lowered: got %d want 102", got)
	}
	// extend=0(显式禁用): ceiling=max(base,min(base*2,40))。
	if got := plannerRoundCeiling(8, 0); got != 16 {
		t.Fatalf("extend disabled: got %d want 16", got)
	}
}

// PC-03: ceiling 不得低于 base(否则 limit<base, 派生轮永远跑不到)。
func TestPlannerRoundCeilingNeverBelowBase(t *testing.T) {
	for _, base := range []int{1, 4, 8, 20, 40} {
		for _, extend := range []int{0, 1, 2} {
			if got := plannerRoundCeiling(base, extend); got < base {
				t.Fatalf("ceiling %d below base %d (extend %d)", got, base, extend)
			}
		}
	}
}