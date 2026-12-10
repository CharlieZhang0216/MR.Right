package server

import (
	"encoding/json"
	"strings"
	"testing"
)

// ★ Skeptic 确定性对照验证的离线契约。
//
// 与 corroborate(查留痕里有没有)互补: Skeptic 问「重放还成立吗 + 干净对照
// 不成立吗 + 重复稳定吗」。三关全过才 verified_tp; 可重放但未确认/对照脏 =
// verified_fp; 不可重放(传输失败/被拦/缺素材) = needs_human —— 诚实降级,
// 绝不把「没测成」说成「安全」。判定是纯函数, 不依赖 PG/网络。
//
// 通用纪律: 不针对特定靶机/漏洞类型; 不自动改写人工裁决(status);
// 振荡(历史 tp/fp 交替)不自动定案。

func TestSkepticVerdictThreeGates(t *testing.T) {
	cases := []struct {
		name string
		obs  skepticObservation
		want string
	}{
		{"all gates pass", skepticObservation{Confirm: true, Stable: true, ControlClean: true, Reproducible: true}, "verified_tp"},
		{"replay ran but signal gone", skepticObservation{Confirm: false, Stable: true, ControlClean: true, Reproducible: true}, "verified_fp"},
		{"control also shows signal", skepticObservation{Confirm: true, Stable: true, ControlClean: false, Reproducible: true}, "verified_fp"},
		{"flaky repeats", skepticObservation{Confirm: true, Stable: false, ControlClean: true, Reproducible: true}, "verified_fp"},
		{"transport failed", skepticObservation{Reproducible: false}, "needs_human"},
		{"confirm ok but control errored", skepticObservation{Confirm: true, Stable: true, ControlClean: false, Reproducible: false}, "needs_human"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := skepticVerdict(c.obs); got != c.want {
				t.Errorf("got %q want %q", got, c.want)
			}
		})
	}
}

// 振荡检测: 同一 finding 历史裁决 tp/fp 交替达到上限 → oscillating,
// 永不自动定案(与 Luffy ADR 同语义, 判定权留给人)。
func TestSkepticOscillation(t *testing.T) {
	if !skepticOscillates([]string{"verified_tp", "verified_fp", "verified_tp"}, 3) {
		t.Error("alternating tp/fp at cap must be oscillating")
	}
	if skepticOscillates([]string{"verified_tp", "verified_tp", "verified_tp"}, 3) {
		t.Error("consistent history must not oscillate")
	}
	if skepticOscillates([]string{"verified_tp", "verified_fp"}, 3) {
		t.Error("below cap must not oscillate yet")
	}
	if skepticOscillates([]string{"needs_human", "needs_human", "needs_human"}, 3) {
		t.Error("needs_human is not a tp/fp flip")
	}
}

// 绝对 URL 还原: egress 留痕的 url 可能是 path-only(代理形态),
// 重放必须还原 scheme://host —— host 列是事实来源, 端口保留。
func TestSkepticReplayURL(t *testing.T) {
	cases := []struct{ raw, host, want string }{
		{"/api/orders?id=1", "shop.example.com:8080", "http://shop.example.com:8080/api/orders?id=1"},
		{"http://mr-range/login", "mr-range", "http://mr-range/login"},
		{"https://a.com/x", "a.com", "https://a.com/x"},
		{"/", "10.0.0.5", "http://10.0.0.5/"},
	}
	for _, c := range cases {
		if got := skepticReplayURL(c.raw, c.host); got != c.want {
			t.Errorf("raw=%q host=%q got %q want %q", c.raw, c.host, got, c.want)
		}
	}
}

// 对照请求构造: 通用规则, 零靶机特化 ——
//   - 有 baseline 绑定 → 对照就是基线请求本身(角色化证据的本职);
//   - 无 baseline 的 GET → 同 URL 去掉查询串(干净参数对照);
//   - 无 baseline 的写请求 → 不构造对照(不能猜「合法值」), ControlClean
//     由「无对照可跑」显式标注, 裁决降级 needs_human 而非伪造 clean。
func TestSkepticControlPlan(t *testing.T) {
	proof := skepticRequest{Method: "GET", URL: "http://x/api/user?id=2", Host: "x"}
	base := &skepticRequest{Method: "GET", URL: "http://x/api/user?id=1", Host: "x"}
	if c := skepticControlFor(proof, base); c == nil || c.URL != base.URL {
		t.Errorf("baseline binding must be the control, got %+v", c)
	}
	if c := skepticControlFor(proof, nil); c == nil || c.URL != "http://x/api/user" {
		t.Errorf("GET without baseline must strip query, got %+v", c)
	}
	write := skepticRequest{Method: "POST", URL: "http://x/api/redeem", Host: "x", Body: `{"amount":999}`}
	if c := skepticControlFor(write, nil); c != nil {
		t.Errorf("write without baseline must NOT invent a control, got %+v", c)
	}
	// 无查询串的 GET 也没有对照可跑(同 URL 重放不是对照)。
	plain := skepticRequest{Method: "GET", URL: "http://x/api/list", Host: "x"}
	if c := skepticControlFor(plain, nil); c != nil {
		t.Errorf("query-less GET has no control, got %+v", c)
	}
}

// 信号判定: 重放响应必须「重现原证据的阳性特征」才算 confirm ——
// 状态码同档 + 原响应中的可区分特征仍在。特征提取通用(不硬编码漏洞类型):
// 原响应 2xx 且重放也 2xx 是必要非充分; 原响应里的长 token(值/标识)须重现。
func TestSkepticSignalMatch(t *testing.T) {
	orig := skepticResponse{Code: 200, Body: `{"balance":-500,"owner":"victim-account-77"}`}
	if !skepticSignalMatches(orig, skepticResponse{Code: 200, Body: `{"balance":-500,"owner":"victim-account-77"}`}) {
		t.Error("identical replay must confirm")
	}
	if skepticSignalMatches(orig, skepticResponse{Code: 403, Body: `{"error":"forbidden"}`}) {
		t.Error("403 replay must not confirm a 200 claim")
	}
	if skepticSignalMatches(orig, skepticResponse{Code: 200, Body: `{"balance":100,"owner":"self"}`}) {
		t.Error("2xx alone is not enough — distinguishing tokens must recur")
	}
	// 5xx 崩溃类: 状态码同档即特征(响应体可能是随机堆栈)。
	crash := skepticResponse{Code: 500, Body: "panic at 0xdeadbeef"}
	if !skepticSignalMatches(crash, skepticResponse{Code: 502, Body: "bad gateway"}) {
		t.Error("5xx-class claims match on status class")
	}
}

// 线上实证回归(mr-range 反射型 XSS): 攻击响应 <script>alert(1)</script>
// 被反射, 干净对照没有 —— 旧实现把 boilerplate 英文词当特征, 对照误判脏。
// 修复: 可区分 token 必须混合字母+数字; 纯标记注入由「攻击独有标记在
// 对照中也出现」的标记层判定兜底。通用规则, 零靶机特化。
func TestSkepticReflectedMarkupControl(t *testing.T) {
	orig := skepticResponse{Code: 200, Body: `<html><body><h2>Results for: <script>alert(1)</script></h2><p>No documents matched.</p></body></html>`}
	clean := skepticResponse{Code: 200, Body: `<html><body><h2>Results for: </h2><p>No documents matched.</p></body></html>`}
	dirty := skepticResponse{Code: 200, Body: `<html><body><h2>Results for: <script>alert(1)</script></h2><p>No documents matched.</p></body></html>`}
	// 攻击重放仍须确认(同响应)。
	if !skepticSignalMatches(orig, orig) {
		t.Error("identical replay must confirm even without mixed tokens")
	}
	// 干净对照: 无混合 token 重现、无攻击独有标记 → 干净。
	if skepticControlDirty(orig, clean, clean) {
		t.Error("clean control without the reflected markup must stay clean")
	}
	// 脏对照: 干净请求也反射了同样的 <script>(相对基线多出的标记) → 脏。
	if !skepticControlDirty(orig, clean, dirty) {
		t.Error("control reflecting the same attack markup must be dirty")
	}
	// 无绑定基线时标记层跳过, 不伪造参照(去查询串对照的干净由构造保证)。
	if skepticControlDirty(orig, skepticResponse{}, clean) {
		t.Error("without a baseline reference the markup layer must not invent dirt")
	}
	// 纯英文词不得成为可区分特征(boilerplate 误判回归)。
	for _, tok := range skepticDistinguishingTokens(orig.Body) {
		if tok == "documents" || tok == "Results" {
			t.Errorf("plain word %q must not be a distinguishing token", tok)
		}
	}
}

// 裁决落库形状: 只写 skeptic_* 列, 绝不携带 status(人工裁决字段)。
func TestSkepticResultShapeNeverTouchesHumanStatus(t *testing.T) {
	r := skepticResult{Verdict: "verified_tp", Reason: "3/3 confirm, control clean", Probes: 3}
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), `"status"`) {
		t.Error("skeptic result must not carry the human adjudication field")
	}
	if !strings.Contains(string(b), `"verdict"`) {
		t.Error("verdict must be present")
	}
}

// 重放预算: 次数有界(默认 confirm×2 + control×1), 上限钳制 ——
// 不允许调用方传 999 把靶机打爆(通用护栏, 不放宽)。
func TestSkepticProbeBudgetClamp(t *testing.T) {
	if n := clampSkepticProbes(0); n != 2 {
		t.Errorf("default probes must be 2, got %d", n)
	}
	if n := clampSkepticProbes(999); n != 5 {
		t.Errorf("probes must cap at 5, got %d", n)
	}
	if n := clampSkepticProbes(-3); n != 1 {
		t.Errorf("probes floor is 1, got %d", n)
	}
	if n := clampSkepticProbes(3); n != 3 {
		t.Errorf("in-range respected, got %d", n)
	}
}