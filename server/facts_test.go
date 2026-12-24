package server

// facts_test.go —— P0 事实驱动攻击链 / not-applicable / P1 全局资产图 离线契约。
// 全部纯函数, 无 DB 依赖, 进 CI 必跑段。

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

func TestFactRequirementsMet(t *testing.T) {
	est := map[string]bool{"session.alice": true, "tier.gold": true}
	cases := []struct {
		name string
		req  []string
		want bool
	}{
		{"no requires always ready", nil, true},
		{"empty slice ready", []string{}, true},
		{"all established", []string{"session.alice", "tier.gold"}, true},
		{"one missing blocks", []string{"session.alice", "order.paid"}, false},
		{"nil map fail-closed", []string{"session.alice"}, false},
		{"blank keys ignored", []string{" ", ""}, true},
	}
	for _, c := range cases {
		m := est
		if c.name == "nil map fail-closed" {
			m = nil
		}
		if got := factRequirementsMet(c.req, m); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

func TestNormalizeFactKey(t *testing.T) {
	cases := map[string]string{
		"Session.Alice":     "session.alice",
		"  tier gold  ":     "tier-gold",
		"order#paid!":       "orderpaid",
		"--x--":             "x",
		"":                  "",
		"!!!":               "",
		"a\tb":              "a-b",
		"SESSION_TOKEN:abc": "session_token:abc",
	}
	for in, want := range cases {
		if got := normalizeFactKey(in); got != want {
			t.Errorf("normalizeFactKey(%q)=%q want %q", in, got, want)
		}
	}
}

func TestSanitizeRequires(t *testing.T) {
	in := []string{"Session.Alice", "session.alice", "", "!!!", "tier.gold"}
	want := []string{"session.alice", "tier.gold"}
	if got := sanitizeRequires(in); !reflect.DeepEqual(got, want) {
		t.Fatalf("dedup+normalize: got %v want %v", got, want)
	}
	// 上限 8
	var many []string
	for i := 0; i < 20; i++ {
		many = append(many, "k"+string(rune('a'+i)))
	}
	if got := sanitizeRequires(many); len(got) != 8 {
		t.Fatalf("cap 8: got %d", len(got))
	}
	// 超长键丢弃
	if got := sanitizeRequires([]string{strings.Repeat("x", 81)}); len(got) != 0 {
		t.Fatalf("oversize key must be dropped, got %v", got)
	}
}

func TestValidateFact(t *testing.T) {
	// 无证据一律拒绝 —— 空口白话不能解锁攻击链
	if _, err := validateFact(wbFact{Key: "session.alice", Value: "tok"}); err == nil {
		t.Fatal("fact without evidence must be rejected")
	}
	if _, err := validateFact(wbFact{Key: "session.alice", Value: "tok", Evidence: "   "}); err == nil {
		t.Fatal("whitespace evidence must be rejected")
	}
	if _, err := validateFact(wbFact{Key: "!!!", Evidence: "real output"}); err == nil {
		t.Fatal("invalid key must be rejected")
	}
	if _, err := validateFact(wbFact{Key: "k", Value: strings.Repeat("v", 2001), Evidence: "e"}); err == nil {
		t.Fatal("oversize value must be rejected")
	}
	if _, err := validateFact(wbFact{Key: "k", Evidence: strings.Repeat("e", 4001)}); err == nil {
		t.Fatal("oversize evidence must be rejected")
	}
	key, err := validateFact(wbFact{Key: "Session.Alice", Value: "tok", Evidence: "POST /login -> 302 Set-Cookie"})
	if err != nil || key != "session.alice" {
		t.Fatalf("valid fact: key=%q err=%v", key, err)
	}
	// invalidate 同样要证据
	if _, err := validateFact(wbFact{Key: "session.alice", Invalidate: true}); err == nil {
		t.Fatal("invalidation without evidence must be rejected")
	}
}

func TestValidDispositionDimension(t *testing.T) {
	known := knownDispositionDims()
	ok := []string{"authentication", "authz", "surface:/api/invoices", "surface:/admin/panel", "orders", "orders/tamper", "payment-state"}
	for _, d := range ok {
		if !validDispositionDimension(d, known) {
			t.Errorf("must accept %q", d)
		}
	}
	bad := []string{"", "x", "surface:relative", "surface:/api/x y", "orders/unknown-dim", "Orders", strings.Repeat("a", 121), "surface:/api/<x>"}
	for _, d := range bad {
		if validDispositionDimension(d, known) {
			t.Errorf("must reject %q", d)
		}
	}
}

// 真实任务观察: worker 会把描述写进 dimension("surface:/backup.sql.gz full SQL dump")、
// 用未收录的复合维度名("payment-state/numeric-precision")。形态归一必须确定性
// 救回这些合法声明, 而不是让证据闸门把可用性问题误伤成"无证据"。
func TestNormalizeDispositionDimension(t *testing.T) {
	cases := map[string]string{
		// 描述性尾巴剥离(路径本身合法)
		"surface:/backup.sql.gz full SQL dump":                 "surface:/backup.sql.gz",
		"surface:/admin (write/tamper endpoints)":              "surface:/admin",
		"surface:/api/invoices — route family absent, all 404": "surface:/api/invoices",
		// 前导空白
		"  surface:/api/orders  ": "surface:/api/orders",
		// 已规范的原样(幂等)
		"surface:/api/invoices": "surface:/api/invoices",
		"payment-state":         "payment-state",
		"orders/tamper":         "orders/tamper",
	}
	for in, want := range cases {
		if got := normalizeDispositionDimension(in); got != want {
			t.Errorf("normalize(%q) = %q, want %q", in, got, want)
		}
	}
	// 救不回的保持原样(交给校验拒绝, 不静默吞掉)
	for _, in := range []string{
		"surface:/api/users,/api/orders,/api/accounts", // 多路径列表: 语义不明确, 拒
		"authz:/api/login",             // 自造前缀: 拒
		"directory-listing:/api/files", // 自造前缀: 拒
		"", "garbage",
	} {
		if got := normalizeDispositionDimension(in); got != strings.TrimSpace(in) {
			t.Errorf("normalize(%q) must stay unchanged, got %q", in, got)
		}
	}
}

// 复合覆盖维度: "payment-state/numeric-precision" 两段都是已知 attackSurface
// 维度时是合法声明(两个维度同时不适用), 不得当成矩阵单格拒绝。
func TestValidDispositionCompoundCoverageDims(t *testing.T) {
	known := knownDispositionDims()
	for _, d := range []string{"payment-state/numeric-precision", "race-condition/payment-state"} {
		if !validDispositionDimension(d, known) {
			t.Errorf("compound coverage dims must be accepted: %q", d)
		}
	}
	// 混合形态仍拒: 一段是模块一段是覆盖维度没有确定语义
	if validDispositionDimension("orders/payment-state", known) {
		t.Error("module/coverage-dim mix must stay rejected")
	}
}

func TestDispositionContradicts(t *testing.T) {
	kws := []string{"invoice"}
	ok2xx := coverageRequest{URL: "http://t/api/invoices", Status: 200}
	denied := coverageRequest{URL: "http://t/api/invoices", Status: 200, Denied: true}
	notFound := coverageRequest{URL: "http://t/api/invoices", Status: 404}
	other := coverageRequest{URL: "http://t/api/orders", Status: 200}
	// 只有真实成功交互构成矛盾; 404/被拒不重开(打不进去恰是不适用常态)
	if !dispositionContradicts("surface:/api/invoices", kws, []coverageRequest{ok2xx}) {
		t.Fatal("real 2xx on the declared surface must contradict")
	}
	if dispositionContradicts("surface:/api/invoices", kws, []coverageRequest{denied, notFound}) {
		t.Fatal("denied/404 traffic must NOT reopen the disposition")
	}
	if dispositionContradicts("surface:/api/invoices", kws, []coverageRequest{other}) {
		t.Fatal("2xx on another surface must not reopen")
	}
	// 子路径同样构成矛盾
	sub := coverageRequest{URL: "http://t/api/invoices/42", Status: 200}
	if !dispositionContradicts("surface:/api/invoices", kws, []coverageRequest{sub}) {
		t.Fatal("2xx on subpath must contradict")
	}
	// 前缀不得误伤: /api/invoices-extra 不是 /api/invoices 的子面
	sib := coverageRequest{URL: "http://t/api/invoices-extra", Status: 200}
	if dispositionContradicts("surface:/api/invoices", kws, []coverageRequest{sib}) {
		t.Fatal("sibling prefix must not contradict")
	}
	// 维度关键词口径: 2xx 响应含关键词才重开
	dimHit := coverageRequest{URL: "http://t/api/x", Status: 200, RespBody: `{"invoice_id":1}`}
	if !dispositionContradicts("info-disclosure", []string{"invoice"}, []coverageRequest{dimHit}) {
		t.Fatal("keyword hit in real 2xx must contradict dimension disposition")
	}
}

func TestScopeHostKeyAndIntersects(t *testing.T) {
	cases := map[string]string{
		"http://Shop.Example:8080/api": "shop.example",
		"https://a.b/path?q=1":         "a.b",
		"target:3000":                  "target",
		"10.0.0.5:80":                  "10.0.0.5",
		" plain-host ":                 "plain-host",
	}
	for in, want := range cases {
		if got := scopeHostKey(in); got != want {
			t.Errorf("scopeHostKey(%q)=%q want %q", in, got, want)
		}
	}
	if !scopeIntersects([]string{"http://a:3000"}, []string{"https://a/x"}) {
		t.Fatal("same host different port/scheme must intersect")
	}
	if scopeIntersects([]string{"a.example"}, []string{"evil-a.example"}) {
		t.Fatal("different hosts must NOT intersect (no credential borrowing)")
	}
}

func TestAssetHosts(t *testing.T) {
	hosts := map[string]bool{"shop.example": true}
	// scope 内 URL → 该主机
	if got := assetHosts("endpoint", "http://shop.example/api/x", hosts); !reflect.DeepEqual(got, []string{"shop.example"}) {
		t.Fatalf("in-scope URL: %v", got)
	}
	// 越界 URL 不入库(资产不得携带 scope 外目标)
	if got := assetHosts("endpoint", "http://evil.example/api/x", hosts); got != nil {
		t.Fatalf("out-of-scope URL must not promote: %v", got)
	}
	// 无主机语义资产挂全部 scope 主机
	if got := assetHosts("credential", "alice:pw", hosts); !reflect.DeepEqual(got, []string{"shop.example"}) {
		t.Fatalf("credential attaches to scope hosts: %v", got)
	}
}

func TestApplyPlanDispositions(t *testing.T) {
	p := &testPlan{Cells: []planCell{
		{Module: "orders", Dim: "authz", Status: "pending"},
		{Module: "orders", Dim: "tamper", Status: "tested", Reason: "real evidence"},
		{Module: "invoices", Dim: "authz", Status: "pending"},
		{Module: "payments", Dim: "logic", Status: "gap", Reason: "no reachable role credentials for this module"},
	}}
	disp := map[string]string{
		"orders/authz":          "no authz boundary on public catalog",
		"surface:/api/invoices": "route family absent, all 404",
	}
	if !applyPlanDispositions(p, disp) {
		t.Fatal("must mark cells")
	}
	if p.Cells[0].Status != "gap" || !strings.HasPrefix(p.Cells[0].Reason, "not-applicable:") {
		t.Fatalf("cell-scoped disposition: %+v", p.Cells[0])
	}
	if p.Cells[1].Status != "tested" {
		t.Fatal("tested evidence must outrank any disposition")
	}
	if p.Cells[2].Status != "gap" || !strings.HasPrefix(p.Cells[2].Reason, "not-applicable:") {
		t.Fatalf("surface disposition must close module row: %+v", p.Cells[2])
	}
	if p.Cells[3].Reason != "no reachable role credentials for this module" {
		t.Fatal("untouched cells keep their real reason")
	}
	// 缺口口径: not-applicable 不再阻塞收敛, 其余照旧
	gaps := planCellGaps(p)
	for _, g := range gaps {
		if g == "orders/authz" || g == "invoices/authz" {
			t.Fatalf("not-applicable cell must not count as gap: %v", gaps)
		}
	}
	if len(gaps) == 0 {
		t.Fatal("remaining real gaps must stay")
	}
	// 声明重开(从 map 消失) → 标注擦除, 不留过期 not-applicable
	if !applyPlanDispositions(p, map[string]string{}) {
		t.Fatal("reopened dispositions must clear stale marks")
	}
	for _, c := range p.Cells {
		if strings.HasPrefix(c.Reason, "not-applicable:") {
			t.Fatalf("stale mark left after reopen: %+v", c)
		}
	}
	if !containsStr(planCellGaps(p), "orders/authz") {
		t.Fatal("reopened cell must count as gap again")
	}
}

func TestDispositionCoversEndpoint(t *testing.T) {
	disp := map[string]string{"surface:/api/invoices": "absent", "orders": "module absent"}
	if !dispositionCoversEndpoint(disp, "POST /api/invoices/42/pay") {
		t.Fatal("subpath endpoint must be covered")
	}
	if !dispositionCoversEndpoint(disp, "/api/invoices") {
		t.Fatal("bare path must be covered")
	}
	if dispositionCoversEndpoint(disp, "GET /api/invoices-extra") {
		t.Fatal("sibling prefix must not be covered")
	}
	if dispositionCoversEndpoint(disp, "GET /api/orders") {
		t.Fatal("module-level disposition must not close action endpoints (matrix handles it)")
	}
}

// dispatch 分支不得破坏既有轮次闸门语义: nil=旧行为; true=有真实执行不问 LLM。
func TestRunPlannerRoundsDispatchBranch(t *testing.T) {
	calls := []string{}
	ops := plannerRoundOps{
		refresh: func() int { return 4 },
		gaps:    func() []string { return nil },
		decide: func(round, limit int, notice string) (*plannerDecision, error) {
			calls = append(calls, "decide")
			return &plannerDecision{done: true, summary: "converged"}, nil
		},
		execute: func(round int, d *plannerDecision) error { calls = append(calls, "execute"); return nil },
	}
	// nil dispatch: 与引入前完全一致
	status, _ := runPlannerRounds(context.Background(), 1, 4, 0, 4, ops)
	if status != "done" || len(calls) != 1 || calls[0] != "decide" {
		t.Fatalf("nil dispatch must keep legacy behavior: %s %v", status, calls)
	}
	// dispatch 前两轮放行挂起意图 → 不烧 LLM 决策; 第三轮无挂起 → 正常收敛
	calls = nil
	dispatched := 0
	ops.dispatch = func(round int) bool {
		calls = append(calls, "dispatch")
		if dispatched < 2 {
			dispatched++
			return true
		}
		return false
	}
	status, _ = runPlannerRounds(context.Background(), 1, 4, 0, 4, ops)
	if status != "done" {
		t.Fatalf("status=%s", status)
	}
	want := []string{"dispatch", "dispatch", "dispatch", "decide"}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("call order: %v want %v", calls, want)
	}
}
