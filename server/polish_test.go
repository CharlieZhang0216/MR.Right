package server

import (
	"encoding/json"
	"strings"
	"testing"
)

// ★ 意图润色(scope polish)的离线硬校验契约。
//
// 用户给一句自然语言意图(如「深度 web 渗透、灰盒、重点业务安全」), LLM 产出
// 规范化任务草案(title/goal/scope 建议/budget)。与 planner 同一纪律:
// **不信任 LLM 输出** —— 越界/非法 scope 条目丢弃并留痕, 预算钳制到控制台
// 表单同口径的区间, 授权门(acknowledged/preauth)绝不因润色被自动打开。
// 这些判定是纯函数, 不依赖 PG/网络, 离线即可锁死。

// 合法条目原样保留(归一化); 非法条目丢弃并记入 dropped(可解释, 不静默)。
// 硬门禁与 createTask 同一套 scope.ParseEntryString, 另加通用卫生规则
// (空白/控制字符、URL 归一为 host) —— 只收紧不放宽; 最终建任务仍走
// createTask 全量校验, polish 只是建议层(用户约束: 通用, 不靶机特化)。
func TestPolishScopeSanitizeKeepsValidDropsInvalid(t *testing.T) {
	in := []string{"mr-range", "  Example.COM:8080  ", "10.0.0.0/24", "", "has space", "http://"}
	got, dropped := sanitizePolishScope(in)
	want := []string{"mr-range", "example.com:8080", "10.0.0.0/24"}
	if len(got) != len(want) {
		t.Fatalf("valid entries must survive verbatim(normalized), got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry %d: got %q want %q", i, got[i], want[i])
		}
	}
	if len(dropped) != 3 {
		t.Errorf("invalid entries must be dropped with reasons, got %v", dropped)
	}
}

// URL 不是 scope 条目: LLM 常回 http://host/path, 应提取 host[:port] 而非整条丢弃
// (通用行为, 不针对特定靶机); 提取后仍走同一合法性校验。
func TestPolishScopeSanitizeExtractsHostFromURL(t *testing.T) {
	got, dropped := sanitizePolishScope([]string{"https://Shop.Example.com:8443/admin/login", "http://10.1.2.3/x?y=1"})
	if len(dropped) != 0 || len(got) != 2 {
		t.Fatalf("URLs must be reduced to host[:port], got %v dropped %v", got, dropped)
	}
	if got[0] != "shop.example.com:8443" || got[1] != "10.1.2.3" {
		t.Errorf("host extraction wrong: %v", got)
	}
}

// 去重: LLM 重复条目不得让 scope 膨胀(大小写/端口归一后同条目算重复)。
func TestPolishScopeSanitizeDedupes(t *testing.T) {
	got, _ := sanitizePolishScope([]string{"a.com", "A.COM", " a.com "})
	if len(got) != 1 || got[0] != "a.com" {
		t.Errorf("duplicates must collapse, got %v", got)
	}
}

// 预算钳制: 与控制台表单区间同口径(rounds 1..20, workers 1..5, turns 4..40,
// extend 0..6)。0/缺省回落平台默认 5/2/14/2, 超界钳到边界, 负数不是「禁用」
// 的暗号(extend 除外: 负数=显式禁用, 与 plannerLoop 同语义)。
func TestPolishBudgetClamp(t *testing.T) {
	cases := []struct {
		name    string
		in      polishBudget
		want    polishBudget
	}{
		{"zero falls back to platform defaults", polishBudget{}, polishBudget{MaxRounds: 5, Workers: 2, MaxTurns: 14, ExtendRounds: 2}},
		{"over ceiling clamps", polishBudget{MaxRounds: 999, Workers: 50, MaxTurns: 400, ExtendRounds: 60}, polishBudget{MaxRounds: 20, Workers: 5, MaxTurns: 40, ExtendRounds: 6}},
		{"negative rounds/workers/turns clamp to floor", polishBudget{MaxRounds: -3, Workers: -1, MaxTurns: -9}, polishBudget{MaxRounds: 1, Workers: 1, MaxTurns: 4, ExtendRounds: 2}},
		{"negative extend means disabled (plannerLoop semantics)", polishBudget{MaxRounds: 5, Workers: 2, MaxTurns: 14, ExtendRounds: -2}, polishBudget{MaxRounds: 5, Workers: 2, MaxTurns: 14, ExtendRounds: -1}},
		{"in-range values respected verbatim", polishBudget{MaxRounds: 8, Workers: 3, MaxTurns: 20, ExtendRounds: 4}, polishBudget{MaxRounds: 8, Workers: 3, MaxTurns: 20, ExtendRounds: 4}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := clampPolishBudget(c.in)
			if got != c.want {
				t.Errorf("got %+v want %+v", got, c.want)
			}
		})
	}
}

// LLM 输出解析: 容忍 ```json 围栏与前后废话(core/llm.ExtractJSON 同范式),
// 无 JSON / 坏 JSON 必须报错而不是静默给空草案。
func TestParsePolishResponse(t *testing.T) {
	ok := "```json\n{\"title\":\"T\",\"goal\":\"G\",\"scope\":[\"mr-range\"],\"budget\":{\"max_rounds\":6},\"notes\":\"n\"}\n```"
	d, err := parsePolishResponse(ok)
	if err != nil {
		t.Fatalf("fenced JSON must parse: %v", err)
	}
	if d.Title != "T" || d.Goal != "G" || len(d.Scope) != 1 || d.Budget.MaxRounds != 6 {
		t.Errorf("fields lost: %+v", d)
	}
	for _, bad := range []string{"", "no json here", "{truncated", `{"title":123}`} {
		if _, err := parsePolishResponse(bad); err == nil {
			t.Errorf("malformed output must error, got nil for %q", bad)
		}
	}
}

// 草案硬校验总入口: 非法/越界 scope 丢弃留痕、预算钳制、授权字段一律不产出
// (润色只产建议, acknowledged/preauth 是人的显式决定, LLM 无权代答)。
func TestPolishDraftHardValidation(t *testing.T) {
	d := &polishDraft{
		Title: "  ", Goal: "deep grey-box web pentest",
		Scope:  []string{"mr-range", "has space", "https://a.com/x"},
		Budget: polishBudget{MaxRounds: 999, Workers: 0, MaxTurns: 14, ExtendRounds: 2},
	}
	out := validatePolishDraft(d, "我的意图")
	if out.Title == "" {
		t.Error("empty title must fall back to intent-derived text, not stay empty")
	}
	if out.Goal == "" {
		t.Error("empty goal must fall back to the user intent, not stay empty")
	}
	if len(out.Scope) != 2 || out.Scope[0] != "mr-range" || out.Scope[1] != "a.com" {
		t.Errorf("scope must keep valid + URL-extracted entries only, got %v", out.Scope)
	}
	if len(out.Dropped) == 0 {
		t.Error("dropped entries must be reported for the user to see")
	}
	if out.Budget.MaxRounds != 20 || out.Budget.Workers != 2 {
		t.Errorf("budget must clamp/fallback, got %+v", out.Budget)
	}
	// 输出结构里不得存在授权开关字段 —— 编译期由类型锁死, 这里锁 JSON 形状。
	b, _ := json.Marshal(out)
	for _, forbidden := range []string{`"acknowledged"`, `"preauth_writes"`, `"authorization"`} {
		if strings.Contains(string(b), forbidden) {
			t.Errorf("polish draft must never carry authorization switches, found %s", forbidden)
		}
	}
}

// 意图为空/超长: 空意图 400 语义(返回错误), 超长截断到上限而不是撑爆 prompt。
func TestPolishIntentBounds(t *testing.T) {
	if _, err := normalizePolishIntent("   "); err == nil {
		t.Error("blank intent must be rejected")
	}
	long := strings.Repeat("深", polishIntentMaxChars+500)
	got, err := normalizePolishIntent(long)
	if err != nil {
		t.Fatalf("long intent must be truncated, not rejected: %v", err)
	}
	if n := len([]rune(got)); n > polishIntentMaxChars {
		t.Errorf("intent must cap at %d runes, got %d", polishIntentMaxChars, n)
	}
}