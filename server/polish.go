package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/charliezhang0216/mr.right/core/llm"
	"github.com/charliezhang0216/mr.right/core/scope"
)

// ★ 意图润色(scope polish): 把用户一句自然语言意图(「深度 web 渗透、灰盒、
// 重点业务安全」)转成规范化任务草案(title/goal/scope 建议/budget)。
//
// 定位是**建议层**, 不是执行层:
//   - 只读: 不建任务、不启动 planner、不落任何任务数据(用量记账除外);
//   - 不信任 LLM 输出: 与 planner 同一纪律 —— scope 条目走 createTask 同款
//     合法性校验(另加通用卫生规则, 只收紧不放宽), 预算钳制到控制台表单区间;
//   - 授权门绝不代答: acknowledged / preauth_writes / authorization 是人的
//     显式决定, 草案结构里根本没有这些字段(编译期锁死);
//   - 诚实降级: 未配置 LLM / LLM 全灭 / 输出不是 JSON 时 polished=false +
//     原因 + 用户输入原样骨架, 不编造内容。
//
// 外部目标提示: 草案 scope 含公网目标时回传 external=true, 前端据此亮授权门,
// 但最终强制仍在 createTask(ADR-012) —— polish 不绕过也不替代授权断言。

const polishIntentMaxChars = 2000

// polishBudget 与 createTask 的 budget 字段同形(建模开关除外 —— 润色不改
// 执行策略, modeling 留给用户在表单里决定)。
type polishBudget struct {
	MaxRounds    int `json:"max_rounds"`
	Workers      int `json:"workers"`
	MaxTurns     int `json:"max_turns"`
	ExtendRounds int `json:"extend_rounds"`
}

// polishDraft 是 LLM 产出的原始草案(未校验)。注意: 没有授权开关字段。
type polishDraft struct {
	Title  string       `json:"title"`
	Goal   string       `json:"goal"`
	Scope  []string     `json:"scope"`
	Budget polishBudget `json:"budget"`
	Notes  string       `json:"notes"`
}

// polishResult 是硬校验后的回传形状。Dropped 保留被丢弃条目及原因(可解释)。
type polishResult struct {
	Title    string       `json:"title"`
	Goal     string       `json:"goal"`
	Scope    []string     `json:"scope"`
	Budget   polishBudget `json:"budget"`
	Notes    string       `json:"notes"`
	Dropped  []string     `json:"dropped"`
	External bool         `json:"external"`
}

const polishSystem = `You are the task-intake assistant of Mr.Right, an autonomous penetration-testing platform operating ONLY against explicitly authorized targets.
The user describes a testing intent in natural language (possibly Chinese). Turn it into a normalized task draft.

Rules:
- title: short (<= 20 chars for CJK, <= 60 for Latin), specific to the intent.
- goal: a precise, actionable testing objective for an autonomous planner. Preserve the user's emphasis (e.g. grey-box, business-logic focus, depth). Write it in the SAME language as the user's intent. Mention coverage priorities (authn/authz, tampering, business flows, info disclosure) when the intent implies them. Do NOT invent credentials or targets.
- scope: ONLY hosts the user explicitly named or that appear in the provided scope hint. NEVER invent, expand or guess targets. If the user named none and the hint is empty, return an empty scope array. Entries must be host / host:port / IP / CIDR / container-alias — strip URL schemes and paths.
- budget: suggest max_rounds (1-20), workers (1-5), max_turns (4-40), extend_rounds (0-6). Deep business-logic intents need deeper budgets (rounds>=5, turns>=14); quick classic-vuln sweeps can be lighter. Omit fields you have no opinion on.
- notes: one short sentence of practical advice (e.g. supply role credentials for grey-box), in the user's language. Empty if nothing to add.
- You are a suggestion layer: never claim authorization, never tick acknowledgement, never decide write pre-authorization.

Respond with ONLY a JSON object:
{"title":"...","goal":"...","scope":["..."],"budget":{"max_rounds":5,"workers":2,"max_turns":14,"extend_rounds":2},"notes":"..."}`

// normalizePolishIntent: 空白拒绝, 超长按 rune 截断(不撑爆 prompt)。
func normalizePolishIntent(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("intent is required")
	}
	r := []rune(s)
	if len(r) > polishIntentMaxChars {
		r = r[:polishIntentMaxChars]
	}
	return string(r), nil
}

// sanitizePolishScope: 通用卫生规则 + createTask 同款合法性门禁。
//   - URL 归一为 host[:port](LLM 常回完整 URL, 提取而非整条丢弃);
//   - 含空白/控制字符的条目丢弃(不是合法 host 表达);
//   - 其余走 scope.ParseEntryString —— 与建任务校验同一事实来源;
//   - 归一化(小写/去空格)后去重。
//
// 只收紧不放宽: 最终建任务仍走 createTask 全量校验。
func sanitizePolishScope(items []string) (kept []string, dropped []string) {
	seen := map[string]bool{}
	for _, raw := range items {
		it := strings.ToLower(strings.TrimSpace(raw))
		if it == "" {
			// 空/纯空白条目是 LLM 的无效建议, 留痕丢弃(可解释, 不静默)。
			dropped = append(dropped, raw+" (blank entry)")
			continue
		}
		if strings.HasPrefix(it, "http://") || strings.HasPrefix(it, "https://") {
			rest := strings.TrimPrefix(strings.TrimPrefix(it, "https://"), "http://")
			if i := strings.IndexAny(rest, "/?#"); i >= 0 {
				rest = rest[:i]
			}
			it = rest
		}
		if it == "" || strings.ContainsAny(it, " \t\r\n") || strings.ContainsFunc(it, func(r rune) bool { return r < 0x20 }) {
			dropped = append(dropped, raw+" (not a valid host entry)")
			continue
		}
		if !scope.ParseEntryString(it) {
			dropped = append(dropped, raw+" (invalid scope entry)")
			continue
		}
		if seen[it] {
			continue
		}
		seen[it] = true
		kept = append(kept, it)
	}
	return kept, dropped
}

// clampPolishBudget: 与控制台表单区间同口径(1..20 / 1..5 / 4..40 / 0..6)。
// 0/缺省回落平台默认 5/2/14/2(ADR-010 长思考校准); extend 负数=显式禁用,
// 归一为 -1 保留 plannerLoop 的「负数禁用」语义(0 在 planner 里是「默认2」)。
func clampPolishBudget(b polishBudget) polishBudget {
	clamp := func(v, def, lo, hi int) int {
		if v == 0 {
			return def
		}
		if v < lo {
			return lo
		}
		if v > hi {
			return hi
		}
		return v
	}
	out := polishBudget{
		MaxRounds: clamp(b.MaxRounds, 5, 1, 20),
		Workers:   clamp(b.Workers, 2, 1, 5),
		MaxTurns:  clamp(b.MaxTurns, 14, 4, 40),
	}
	switch {
	case b.ExtendRounds < 0:
		out.ExtendRounds = -1
	case b.ExtendRounds == 0:
		out.ExtendRounds = 2
	case b.ExtendRounds > 6:
		out.ExtendRounds = 6
	default:
		out.ExtendRounds = b.ExtendRounds
	}
	return out
}

// parsePolishResponse: ExtractJSON 同范式(容忍围栏/废话), 无 JSON/坏 JSON 报错。
func parsePolishResponse(text string) (*polishDraft, error) {
	raw := llm.ExtractJSON(text)
	if raw == "" {
		return nil, fmt.Errorf("polish returned no JSON: %s", truncateStr(text, 200))
	}
	var d polishDraft
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		return nil, fmt.Errorf("polish JSON invalid: %w (raw=%.200s)", err, raw)
	}
	return &d, nil
}

// validatePolishDraft: 硬校验总入口。空 title/goal 回落用户意图(不编造),
// scope 清洗留痕, 预算钳制, external 按 scope.IsExternal 判定(与授权门同源)。
func validatePolishDraft(d *polishDraft, intent string) polishResult {
	kept, dropped := sanitizePolishScope(d.Scope)
	title := strings.TrimSpace(d.Title)
	if title == "" {
		title = truncateStr(intent, 60)
	}
	goal := strings.TrimSpace(d.Goal)
	if goal == "" {
		goal = intent
	}
	external := false
	for _, it := range kept {
		if scope.IsExternal(it) {
			external = true
		}
	}
	return polishResult{
		Title:    title,
		Goal:     goal,
		Scope:    kept,
		Budget:   clampPolishBudget(d.Budget),
		Notes:    strings.TrimSpace(d.Notes),
		Dropped:  dropped,
		External: external,
	}
}

// polishFallback: 诚实降级骨架 —— 用户输入原样回传, 不编造。
func polishFallback(intent string, hint []string) polishResult {
	kept, dropped := sanitizePolishScope(hint)
	external := false
	for _, it := range kept {
		if scope.IsExternal(it) {
			external = true
		}
	}
	return polishResult{
		Title:    truncateStr(intent, 60),
		Goal:     intent,
		Scope:    kept,
		Budget:   clampPolishBudget(polishBudget{}),
		Dropped:  dropped,
		External: external,
	}
}

// polishTask: POST /api/tasks/polish —— 只读建议, 走 requireAuth(routes.go)。
func (s *Server) polishTask(w http.ResponseWriter, r *http.Request) {
	req, err := decode[struct {
		Intent    string   `json:"intent"`
		ScopeHint []string `json:"scope_hint"`
	}](r)
	if err != nil {
		writeErr(w, 400, "invalid JSON body")
		return
	}
	intent, err := normalizePolishIntent(req.Intent)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}

	prov, err := s.llmPool(r.Context())
	if err != nil {
		writeJSON(w, 200, map[string]any{
			"polished": false, "reason": err.Error(),
			"draft": polishFallback(intent, req.ScopeHint),
		})
		return
	}
	user := fmt.Sprintf("User intent: %s\nScope hint (targets the user already listed, may be empty): %s",
		intent, strings.Join(req.ScopeHint, ", "))
	// 6000: 与 planner 同口径 —— 长思考模型 reasoning 占输出额度, 草案 JSON
	// 本身很小, 上限只是给思考留余量(1500/3000 曾截断致 failed, ADR-010)。
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	resp, err := prov.Complete(ctx, polishSystem, []llm.Message{{Role: "user", Content: user}}, 6000)
	if err != nil {
		writeJSON(w, 200, map[string]any{
			"polished": false, "reason": err.Error(),
			"draft": polishFallback(intent, req.ScopeHint),
		})
		return
	}
	s.recordLLMUsage(r.Context(), "", "polish", resp.Model, resp.Usage)
	d, err := parsePolishResponse(resp.Text)
	if err != nil {
		writeJSON(w, 200, map[string]any{
			"polished": false, "reason": err.Error(),
			"draft": polishFallback(intent, req.ScopeHint),
		})
		return
	}
	writeJSON(w, 200, map[string]any{"polished": true, "draft": validatePolishDraft(d, intent)})
}