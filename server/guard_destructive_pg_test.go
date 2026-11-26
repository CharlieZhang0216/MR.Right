package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/charliezhang0216/mr.right/core/guard"
)

// ★ P0-1 控制面契约: 删除类请求的闸门必须真的落在 seed 里, 且硬底线不可被
// 任务级授权/预授权降级。guard 单测证明正则对, 本测试证明「线上装的就是它」。
//
// 覆盖三件事:
//  1. seed 里存在 http_request 类型的删除/销毁规则, 且能被 loadRules 取到;
//  2. 批量销毁默认 deny + Hard=true, 预授权与审批记忆都不能把它变 allow;
//  3. settings.guard.hard_destruction=approve 是唯一逃生口, 降级后仍 approve。

func destructiveSeedFixture(t *testing.T) (*Server, context.Context) {
	t.Helper()
	if os.Getenv("MRR_AUTH_TEST_PG_DSN") == "" {
		t.Skip("requires an independent disposable PostgreSQL")
	}
	db, _ := newAuthTestPostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	if _, err := db.Exec(ctx, schemaSQL); err != nil {
		t.Fatal(err)
	}
	return &Server{pool: db, sseHub: NewSSEHub()}, ctx
}

// seed 必须含四条 http_request 规则, 且批量销毁优先级高于单对象删除。
func TestDestructiveHTTPRulesSeeded(t *testing.T) {
	s, ctx := destructiveSeedFixture(t)
	rules := s.loadRules(ctx, "tool_input")
	byName := map[string]guard.Rule{}
	for _, r := range rules {
		byName[r.Name] = r
	}
	for _, name := range []string{
		"[内置] 批量销毁类接口", "[内置] 批量销毁类动作参数",
		"[内置] 删除类接口请求", "[内置] 删除类动作参数",
	} {
		r, ok := byName[name]
		if !ok {
			t.Fatalf("seed missing rule %q", name)
		}
		if r.Type != "http_request" {
			t.Errorf("%s: type=%s want http_request", name, r.Type)
		}
	}
	if byName["[内置] 批量销毁类接口"].Action != "deny" {
		t.Errorf("mass destruction must seed as deny")
	}
	if byName["[内置] 删除类接口请求"].Action != "approve" {
		t.Errorf("single-object delete must seed as approve")
	}
	if byName["[内置] 批量销毁类接口"].Priority >= byName["[内置] 删除类接口请求"].Priority {
		t.Errorf("mass destruction must be evaluated before single-object delete")
	}
	if !byName["[内置] 批量销毁类接口"].Hard {
		t.Errorf("mass destruction must default to the hard baseline")
	}
	if byName["[内置] 删除类接口请求"].Hard {
		t.Errorf("single-object delete must stay a normal approval, not a hard baseline")
	}
}

// 线上规则集必须真的拦住 GET 删除, 并放行良性路径。
func TestDestructiveHTTPRulesEvaluateLiveSeed(t *testing.T) {
	s, ctx := destructiveSeedFixture(t)
	rules := s.loadRules(ctx, "tool_input")
	for _, tc := range []struct {
		cmd  string
		want string
	}{
		{`curl -s http://t/api/user/delete?id=1`, "approve"},
		{`curl -s 'http://t/api/user?action=delete&id=1'`, "approve"},
		{`curl -s http://t/api/users/deleteAll`, "deny"},
		{`curl -s -X POST http://t/api/data/purge`, "deny"},
		{`curl -s http://t/api/delivery`, "allow"},
		{`curl -s http://t/api/deleted-items`, "allow"},
		{`curl -s 'http://t/api/notes?note=delete'`, "allow"},
	} {
		if d := guard.EvaluateCommand(rules, tc.cmd); d.Action != tc.want {
			t.Errorf("%s: got %s (rule=%s) want %s", tc.cmd, d.Action, d.Rule, tc.want)
		}
	}
}

// ★ 硬底线不可降级: 预授权只认内置写类 approve, 批量销毁 deny 必须原样保留。
func TestHardDestructionSurvivesPreauthorization(t *testing.T) {
	s, ctx := destructiveSeedFixture(t)
	rules := s.loadRules(ctx, "tool_input")
	cmd := `curl -s http://t/api/users/deleteAll`
	d := guard.EvaluateCommand(rules, cmd)
	if d.Action != "deny" || !d.Hard {
		t.Fatalf("fixture must hit the hard baseline, got %+v", d)
	}
	before := d
	if applyPreauthorizedWrite(&d, true) {
		t.Fatal("preauthorization must never lift a hard destruction deny")
	}
	if d != before {
		t.Fatalf("decision mutated: before=%+v after=%+v", before, d)
	}
	// 谎报规则名同样无效(判定基于 server 重新求值的结果)。
	if preauthorizedWriteApproval(true, "approve", "[内置] 写类 HTTP 请求") && d.Action == "allow" {
		t.Fatal("forged rule name must not allow mass destruction")
	}
}

// 逃生口: 显式设为 approve 后, 批量销毁降为逐条人工审批(不是放行), Hard 解除。
func TestHardDestructionEscapeHatchRequiresApproval(t *testing.T) {
	s, ctx := destructiveSeedFixture(t)
	if err := s.setSetting(ctx, "guard.hard_destruction", "approve"); err != nil {
		t.Fatal(err)
	}
	rules := s.loadRules(ctx, "tool_input")
	for _, r := range rules {
		if hardDestructionRuleNames[r.Name] && r.Hard {
			t.Errorf("%s must not stay hard after the explicit escape hatch", r.Name)
		}
	}
	d := guard.EvaluateCommand(rules, `curl -s http://t/api/users/deleteAll`)
	// 规则本身仍是 deny; 逃生口只解除「不可降级」锁定, 由管理员改规则动作。
	// 因此这里断言的是 Hard 解除, 而不是自动放行。
	if d.Hard {
		t.Fatalf("hard flag must follow the setting, got %+v", d)
	}
	// 单对象删除不受该设置影响, 始终 approve。
	if d := guard.EvaluateCommand(rules, `curl -s http://t/api/user/delete?id=1`); d.Action != "approve" {
		t.Fatalf("single-object delete must stay approve, got %s", d.Action)
	}
}

// 设置写坏时 fail-closed: 未知取值必须维持硬底线。
func TestHardDestructionUnknownSettingFailsClosed(t *testing.T) {
	s, ctx := destructiveSeedFixture(t)
	if err := s.setSetting(ctx, "guard.hard_destruction", "whatever"); err != nil {
		t.Fatal(err)
	}
	if !s.hardDestructionDenied(ctx) {
		t.Fatal("unknown setting value must fail closed to deny")
	}
}

// 控制台不得停用硬底线规则; 逃生口开启后才允许。
func TestHardDestructionRuleCannotBeToggledOff(t *testing.T) {
	s, ctx := destructiveSeedFixture(t)
	var id int64
	if err := s.pool.QueryRow(ctx,
		`SELECT id FROM intercept_rules WHERE name='[内置] 批量销毁类接口'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	toggle := func() *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest("POST", "/api/rules/toggle", nil)
		req.SetPathValue("id", strconv.FormatInt(id, 10))
		rec := httptest.NewRecorder()
		s.toggleRule(rec, req)
		return rec
	}
	if rec := toggle(); rec.Code != 403 {
		t.Fatalf("hard baseline toggle must be 403, got %d %s", rec.Code, rec.Body.String())
	}
	var enabled bool
	if err := s.pool.QueryRow(ctx, `SELECT enabled FROM intercept_rules WHERE id=$1`, id).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if !enabled {
		t.Fatal("rejected toggle must not change the rule state")
	}
	// 列表必须把 hard 暴露给前端, 否则用户看到可点的开关却总是失败。
	req := httptest.NewRequest("GET", "/api/rules", nil)
	rec := httptest.NewRecorder()
	s.listRules(rec, req)
	var list []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, r := range list {
		if r["name"] == "[内置] 批量销毁类接口" {
			found = true
			if h, ok := r["hard"].(bool); !ok || !h {
				t.Errorf("listRules must expose hard=true, got %#v", r["hard"])
			}
		}
	}
	if !found {
		t.Fatal("listRules missing the hard baseline rule")
	}
	// 显式逃生口后才允许停用。
	if err := s.setSetting(ctx, "guard.hard_destruction", "approve"); err != nil {
		t.Fatal(err)
	}
	if rec := toggle(); rec.Code != 200 {
		t.Fatalf("toggle after escape hatch must succeed, got %d %s", rec.Code, rec.Body.String())
	}
}

// 设置 API 必须校验取值, 且默认值为 deny。
func TestHardDestructionSettingValidation(t *testing.T) {
	s, ctx := destructiveSeedFixture(t)
	put := func(v string) int {
		t.Helper()
		req := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(`{"guard.hard_destruction":"`+v+`"}`))
		rec := httptest.NewRecorder()
		s.putSettings(rec, req)
		return rec.Code
	}
	if code := put("allow"); code != 400 {
		t.Errorf("invalid value must be rejected, got %d", code)
	}
	if code := put("approve"); code != 200 {
		t.Errorf("approve must be accepted, got %d", code)
	}
	if code := put("deny"); code != 200 {
		t.Errorf("deny must be accepted, got %d", code)
	}
	if !s.hardDestructionDenied(ctx) {
		t.Error("default must be the hard baseline")
	}
}
