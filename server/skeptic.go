package server

import (
	"context"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/charliezhang0216/mr.right/core/guard"
)

// ★ Skeptic 确定性对照验证(借鉴 Luffy skeptic, 判定语义同构、执行面走自家边界)。
//
// 与 corroborate(查留痕里有没有)互补: Skeptic 问「重放还成立吗 + 干净对照
// 不成立吗 + 重复稳定吗」。三关全过才 verified_tp; 可重放但未确认/对照脏 =
// verified_fp; 不可重放(传输失败/被拦/缺素材) = needs_human —— 诚实降级,
// 绝不把「没测成」说成「安全」。
//
// 边界纪律(全部复用既有机制, 不另开豁免):
//   - 重放只经 egress 代理, 任务身份凭据 + 该任务自己的 scope(fail-closed);
//   - 终态任务的 scope 授予是显式短时效的 skeptic_grants(留痕可审计,
//     到期自动失效, 不改任务 status、不扩 scope);
//   - 写请求重放走 guard.EvaluateCommand + 任务预授权同一口径;
//     deny/自定义审批一律 needs_human, 不发请求;
//   - 裁决只写 skeptic_* 列与 finding_skeptic_runs, 绝不触碰人工 status;
//   - 振荡(历史 tp/fp 交替)不自动定案 → oscillating, 判定权留给人。

// ---------- 纯函数判定(离线契约见 skeptic_test.go) ----------

type skepticObservation struct {
	Confirm      bool // 攻击重放重现原证据阳性特征
	Stable       bool // 全部重复次数结果一致
	ControlClean bool // 干净对照未出现阳性特征
	Reproducible bool // 重放链路真实可达(传输成功且未被代理拦截)
}

func skepticVerdict(obs skepticObservation) string {
	if !obs.Reproducible {
		return "needs_human"
	}
	if obs.Confirm && obs.Stable && obs.ControlClean {
		return "verified_tp"
	}
	return "verified_fp"
}

// skepticOscillates: 历史裁决 tp/fp 交替达到上限 → 永不自动定案。
// needs_human 不是 tp/fp 翻转, 不参与振荡计数。
func skepticOscillates(history []string, cap int) bool {
	if cap < 2 || len(history) < cap {
		return false
	}
	tail := history[len(history)-cap:]
	for i, v := range tail {
		if v != "verified_tp" && v != "verified_fp" {
			return false
		}
		if i > 0 && v == tail[i-1] {
			return false
		}
	}
	return true
}

const skepticOscillationCap = 3

// skepticReplayURL: egress 留痕的 url 可能是 path-only(代理形态),
// 重放必须还原 scheme://host —— host 列是事实来源, 端口保留。
func skepticReplayURL(raw, host string) string {
	if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") {
		return raw
	}
	if !strings.HasPrefix(raw, "/") {
		raw = "/" + raw
	}
	return "http://" + host + raw
}

type skepticRequest struct {
	Method string
	URL    string
	Host   string
	Body   string
}

// skepticControlFor: 对照请求构造, 通用规则零靶机特化 ——
//   - 有 baseline 绑定 → 对照就是基线请求本身(角色化证据的本职);
//   - 无 baseline 的 GET → 同 URL 去掉查询串(干净参数对照);
//   - 无 baseline 的写请求 → 不构造对照(不能猜「合法值」);
//   - 无查询串的 GET → 同 URL 重放不是对照, 也没有对照可跑。
func skepticControlFor(proof skepticRequest, base *skepticRequest) *skepticRequest {
	if base != nil {
		c := *base
		return &c
	}
	if proof.Method != "GET" {
		return nil
	}
	u, err := url.Parse(proof.URL)
	if err != nil || u.RawQuery == "" {
		return nil
	}
	u.RawQuery = ""
	c := proof
	c.URL = u.String()
	c.Body = ""
	return &c
}

type skepticResponse struct {
	Code int
	Body string
}

// skepticTokenRe: 可区分特征 = 混合字母与数字的长 token(账号/ID/哈希/
// shadow 口令位等)。通用提取, 不硬编码漏洞类型; 纯字母(普通英文词)与
// 纯数字(余额/计数)不算 —— 它们太常见, 不足以区分「攻击阳性」与「正常响应」。
// 线上实证教训: 反射型 XSS 的 <script>alert(1)</script> 提不出混合 token,
// 旧实现把 boilerplate 英文词当特征 → 对照误判脏。纯标记注入由下面的
// 标记级差异兜底。
var skepticTokenRe = regexp.MustCompile(`[A-Za-z0-9][A-Za-z0-9_-]{7,}`)

func skepticDistinguishingTokens(body string) []string {
	var out []string
	seen := map[string]bool{}
	for _, tok := range skepticTokenRe.FindAllString(body, -1) {
		if seen[tok] {
			continue
		}
		hasLetter, hasDigit := false, false
		for _, c := range tok {
			if c >= '0' && c <= '9' {
				hasDigit = true
			} else if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
				hasLetter = true
			}
		}
		if hasLetter && hasDigit {
			seen[tok] = true
			out = append(out, tok)
		}
	}
	return out
}

// skepticTagRe: HTML/XML 标记(反射注入类漏洞的通用信号面)。
var skepticTagRe = regexp.MustCompile(`<[^>]{1,200}>`)

// skepticExtraTags: 攻击响应有、干净基线没有的标记 —— 反射型 XSS/HTML
// 注入的阳性特征是「攻击载荷的标记被反射进响应」, 不是某个英文词。
func skepticExtraTags(attack, baseline string) []string {
	inBase := map[string]bool{}
	for _, tag := range skepticTagRe.FindAllString(baseline, -1) {
		inBase[strings.ToLower(tag)] = true
	}
	var out []string
	seen := map[string]bool{}
	for _, tag := range skepticTagRe.FindAllString(attack, -1) {
		k := strings.ToLower(tag)
		if !inBase[k] && !seen[k] {
			seen[k] = true
			out = append(out, tag)
		}
	}
	return out
}

// skepticSignalMatches: 重放响应必须「重现原证据的阳性特征」才算 confirm。
//   - 5xx 崩溃类: 状态码同档即特征(响应体可能是随机堆栈);
//   - 其余: 状态码同档是必要非充分, 原响应里的可区分混合 token 须全部重现。
func skepticSignalMatches(orig, replay skepticResponse) bool {
	if orig.Code/100 == 5 {
		return replay.Code/100 == 5
	}
	if orig.Code/100 != replay.Code/100 {
		return false
	}
	for _, tok := range skepticDistinguishingTokens(orig.Body) {
		if !strings.Contains(replay.Body, tok) {
			return false
		}
	}
	return true
}

// skepticControlDirty: 对照是否也出现阳性特征(脏对照)。两层通用判定:
//  1. 混合 token 层: 攻击响应的可区分 token 在对照里也出现 → 脏
//     (这些 token 可能本来就是页面共有内容, 不足以证明攻击成立);
//  2. 标记层: 攻击响应相对干净基线多出的标记(如反射的 <script>),
//     在对照响应里也出现 → 脏(干净请求也触发了同样的反射)。
//
// baseline 是绑定的基线请求响应(事实参照); 无绑定时传空, 标记层跳过 ——
// 去查询串对照的「干净」由构造保证(同 URL 无攻击参数), 不伪造参照。
func skepticControlDirty(orig, baseline, control skepticResponse) bool {
	for _, tok := range skepticDistinguishingTokens(orig.Body) {
		if strings.Contains(control.Body, tok) {
			return true
		}
	}
	if baseline.Body != "" {
		for _, tag := range skepticExtraTags(orig.Body, baseline.Body) {
			if strings.Contains(strings.ToLower(control.Body), strings.ToLower(tag)) {
				return true
			}
		}
	}
	return false
}

// skepticSessionLoss: 会话丢失形态判定(通用, 只看状态码) ——
// 原证据 2xx(带登录态), 重放拿 401/403。traffic 表没有 headers 列,
// 重放还原不了原始 Authorization/Cookie, 无法区分「缺会话」与
// 「访问控制已修复」→ 必须 needs_human, 绝不判 verified_fp 冒充安全。
// 原本就是 401/403 的证据(阴性证明类)不受影响。
func skepticSessionLoss(orig, replay skepticResponse) bool {
	return orig.Code/100 == 2 && (replay.Code == 401 || replay.Code == 403)
}

// ---------- 时间差 oracle(时间盲注类, 借鉴 Luffy _replay_time_based) ----------

// skepticTimeObservation: 纯函数时间差判定。
//   - confirm       = (攻击延迟 − 对照延迟) ≥ 期望延迟 − 容差
//   - stable        = 全部重复与首次一致(容差内)
//   - control_clean = 对照延迟 ≤ 正常参照 + 容差
//
// normalMS 是证据自身记录的正常延迟(traffic.duration_ms 的对照参照)。
// normalMS ≤ 0 时没有事实参照 —— 不伪造 clean(ControlClean=false),
// 由 handler 降级 needs_human。绝不拿对照自身当参照(循环论证)。
func skepticTimeObservation(testDelays []float64, controlMS, normalMS, expectedMS, tolMS float64) skepticObservation {
	obs := skepticObservation{Reproducible: len(testDelays) > 0}
	if len(testDelays) == 0 {
		return obs
	}
	first := testDelays[0]
	obs.Stable = true
	for _, d := range testDelays[1:] {
		if math.Abs(d-first) > tolMS {
			obs.Stable = false
		}
	}
	obs.Confirm = (first - controlMS) >= (expectedMS - tolMS)
	obs.ControlClean = normalMS > 0 && controlMS <= normalMS+tolMS
	return obs
}

// clampSkepticDelayMS: 期望注入延迟钳制(0=标记模式; 上限 10s ——
// 不允许调用方传天文数字把重放变成 DoS)。
func clampSkepticDelayMS(ms int) int {
	if ms <= 0 {
		return 0
	}
	if ms > 10000 {
		return 10000
	}
	return ms
}

// clampSkepticToleranceMS: 抖动容差(默认 200ms, 上限不超过期望延迟,
// 硬上限 2s)。负数/零归一默认。
func clampSkepticToleranceMS(ms, delayMS int) int {
	if ms <= 0 {
		ms = 200
	}
	if ms > delayMS {
		ms = delayMS
	}
	if ms > 2000 {
		ms = 2000
	}
	if ms < 1 {
		ms = 1
	}
	return ms
}

// clampSkepticProbes: 重放次数有界(默认 2, 区间 1-5) ——
// 不允许调用方传 999 把靶机打爆(通用护栏, 不放宽)。
func clampSkepticProbes(n int) int {
	if n == 0 {
		return 2
	}
	if n < 1 {
		return 1
	}
	if n > 5 {
		return 5
	}
	return n
}

// skepticResult: 裁决落库形状。只携带 skeptic_* 语义,
// 绝不含 status(人工裁决字段) —— 编译期锁死。
type skepticResult struct {
	Verdict string `json:"verdict"`
	Reason  string `json:"reason"`
	Probes  int    `json:"probes"`
}

// ---------- 重放执行(经 egress, 任务身份) ----------

// skepticProxyOutcome: 一次重放的结果。blocked 区分「代理拦截」与
// 「目标真实响应」—— 被拦是链路问题(needs_human), 不是目标的安全信号。
type skepticProxyOutcome struct {
	resp      skepticResponse
	blocked   bool // 代理拒绝(407/403-policy/502-upstream)或传输失败
	note      string
	elapsedMS float64 // 请求耗时(时间差 oracle 用; 含代理转发开销)
}

// skepticProxyReplay: 用任务凭据经 egress 代理重放一条请求。
// 代理形态与 cmd/egress handleHTTP 对齐: Basic auth(username=taskID,
// password=internal token), 绝对 URL, 不跟随重定向(第一跳即证据)。
func (s *Server) skepticProxyReplay(ctx context.Context, taskID string, req skepticRequest) skepticProxyOutcome {
	if s.skepticProxyURL == "" {
		return skepticProxyOutcome{blocked: true, note: "egress proxy not configured (MRRIGHT_SKEPTIC_PROXY)"}
	}
	proxyURL, err := url.Parse(s.skepticProxyURL)
	if err != nil {
		return skepticProxyOutcome{blocked: true, note: "invalid egress proxy url: " + err.Error()}
	}
	proxyURL.User = url.UserPassword(taskID, s.cfg.InternalToken)
	body := io.Reader(nil)
	if req.Body != "" {
		body = strings.NewReader(req.Body)
	}
	out, err := http.NewRequestWithContext(ctx, req.Method, req.URL, body)
	if err != nil {
		return skepticProxyOutcome{blocked: true, note: "bad replay request: " + err.Error()}
	}
	if req.Body != "" {
		out.Header.Set("Content-Type", "application/json")
	}
	// 时间差 oracle 需要真实耗时; 上限覆盖最大期望延迟(10s)+余量。
	client := &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		// 与 egress/worker 同语义: 第一跳即证据, 不替目标跟随重定向。
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	start := time.Now()
	resp, err := client.Do(out)
	if err != nil {
		return skepticProxyOutcome{blocked: true, note: "replay transport failed: " + err.Error()}
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	elapsed := float64(time.Since(start).Microseconds()) / 1000.0
	r := skepticResponse{Code: resp.StatusCode, Body: string(rb)}
	// 代理自身拒绝的响应形态(cmd/egress handleHTTP): 407 凭据缺失/非法、
	// 403 "blocked by egress policy"、502 "egress upstream error"。
	// 目标真实返回的 403/502 不带这些标记, 不受影响。
	switch {
	case resp.StatusCode == http.StatusProxyAuthRequired:
		return skepticProxyOutcome{resp: r, blocked: true, note: "proxy rejected task credentials", elapsedMS: elapsed}
	case resp.StatusCode == http.StatusForbidden && strings.Contains(r.Body, "blocked by egress policy"):
		return skepticProxyOutcome{resp: r, blocked: true, note: "blocked by egress scope policy", elapsedMS: elapsed}
	case resp.StatusCode == http.StatusBadGateway && strings.Contains(r.Body, "egress upstream error"):
		return skepticProxyOutcome{resp: r, blocked: true, note: "egress could not reach target", elapsedMS: elapsed}
	}
	return skepticProxyOutcome{resp: r, elapsedMS: elapsed}
}

// skepticShellQuote: 把重放请求渲染成 curl 命令文本, 供 guard 规则求值。
// 与 runner 的工具调用同形态 —— 规则匹配的是命令文本, 不是抽象请求。
func skepticShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func skepticCurlCommand(req skepticRequest) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "curl -s -X %s %s", req.Method, skepticShellQuote(req.URL))
	if req.Body != "" {
		fmt.Fprintf(&sb, " -H 'Content-Type: application/json' --data %s", skepticShellQuote(req.Body))
	}
	return sb.String()
}

// skepticGuardCheck: 写请求重放前的审批判定, 与 internalPrecheck 同口径 ——
// server 侧用命令文本重新求值(不信任任何回传 rule 名), 任务预授权只豁免
// 内置写类 HTTP 审批; deny 与自定义审批不受影响。
// 返回 (放行?, 拦截原因)。
func (s *Server) skepticGuardCheck(ctx context.Context, taskID string, req skepticRequest) (bool, string) {
	if req.Method == "GET" || req.Method == "HEAD" || req.Method == "OPTIONS" {
		return true, ""
	}
	cmd := skepticCurlCommand(req)
	d := guard.EvaluateCommand(s.loadRules(ctx, "tool_input"), cmd)
	if applyPreauthorizedWrite(&d, s.taskPreauthWrites(ctx, taskID)) {
		s.logActivity(ctx, taskID, "", "system", map[string]any{
			"msg": "skeptic write replay auto-approved (task preauthorization)",
			"rule": d.Rule, "command": truncateStr(cmd, 200),
		})
		return true, ""
	}
	if d.Action != "allow" {
		return false, fmt.Sprintf("skeptic write replay blocked by guard rule %q (%s)", d.Rule, d.Action)
	}
	return true, ""
}

// ---------- scope 授予(终态任务重放的显式短时效授权) ----------

// grantSkepticScope: 为重放显式授予该任务自己的 scope(不改任务 status)。
// egress internalScopes 会带上持有未过期授予的任务; 到期自动失效(fail-closed
// 兜底), 运行结束立即撤销。授予/撤销都留痕, 可按任务审计。
func (s *Server) grantSkepticScope(ctx context.Context, taskID, fid string) (string, error) {
	var id string
	err := s.pool.QueryRow(ctx, `
		INSERT INTO skeptic_grants(task_id, finding_id, expires_at)
		VALUES($1,$2, now() + interval '2 minutes') RETURNING id`, taskID, fid).Scan(&id)
	if err != nil {
		return "", err
	}
	s.logActivity(ctx, taskID, "", "system", map[string]any{
		"msg": "skeptic scope granted (2min, task scope only)", "finding_id": fid, "grant_id": id,
	})
	s.auditSkepticGrant(ctx, taskID, fid, id, "grant")
	return id, nil
}

func (s *Server) revokeSkepticScope(ctx context.Context, taskID, grantID string) {
	if grantID == "" {
		return
	}
	var fid string
	_ = s.pool.QueryRow(ctx, `SELECT finding_id FROM skeptic_grants WHERE id=$1`, grantID).Scan(&fid)
	_, _ = s.pool.Exec(ctx, `DELETE FROM skeptic_grants WHERE id=$1`, grantID)
	s.logActivity(ctx, taskID, "", "system", map[string]any{
		"msg": "skeptic scope revoked", "grant_id": grantID,
	})
	s.auditSkepticGrant(ctx, taskID, fid, grantID, "revoke")
}

// ---------- handler ----------

// skepticVerify: POST /api/findings/{id}/skeptic — 对已绑定证据的发现
// 发起确定性对照验证。同步执行(重放预算 ≤5 次 + 对照 1 次, 秒级)。
func (s *Server) skepticVerify(w http.ResponseWriter, r *http.Request) {
	fid := r.PathValue("id")
	req, _ := decode[struct {
		Probes      int  `json:"probes"`
		TimeBased   bool `json:"time_based"`
		DelayMS     int  `json:"delay_ms"`
		ToleranceMS int  `json:"tolerance_ms"`
	}](r)
	probes := clampSkepticProbes(req.Probes)
	// 时间差 oracle: time_based 且期望延迟 >0 才启用(否则标记模式)。
	delayMS := clampSkepticDelayMS(req.DelayMS)
	timeMode := req.TimeBased && delayMS > 0
	tolMS := clampSkepticToleranceMS(req.ToleranceMS, delayMS)
	ctx := r.Context()
	taskID, err := s.findingTask(ctx, fid)
	if err != nil {
		writeErr(w, 404, "finding not found")
		return
	}
	binds := s.loadEvidenceBindings(ctx, taskID)[fid]
	if len(binds) == 0 {
		writeErr(w, 409, "bind at least one traffic record as evidence before running skeptic verification")
		return
	}
	// 证据选取与 retestFinding 同口径: proof 优先(取绑定顺序第一条 proof),
	// 其次第一条; baseline 绑定天然是对照请求。
	primary := binds[0]
	var baseline *evidenceBinding
	for i := range binds {
		if binds[i].Role == "proof" && primary.Role != "proof" {
			primary = binds[i]
		}
		if binds[i].Role == "baseline" && baseline == nil {
			baseline = &binds[i]
		}
	}
	if primary.Denied {
		writeErr(w, 409, "primary evidence was denied by egress; nothing replayable")
		return
	}
	proof, err := s.skepticRequestFromTraffic(ctx, primary.TrafficID)
	if err != nil {
		writeErr(w, 409, "bound evidence has no usable request URL")
		return
	}
	var control *skepticRequest
	if baseline != nil {
		if c, err := s.skepticRequestFromTraffic(ctx, baseline.TrafficID); err == nil {
			control = &c
		}
	}
	if control == nil {
		control = skepticControlFor(proof, nil)
	}

	// 写请求先过审批(与 runner 同口径); deny/自定义审批 → needs_human, 不发请求。
	if ok, why := s.skepticGuardCheck(ctx, taskID, proof); !ok {
		s.persistSkeptic(ctx, taskID, fid, skepticResult{
			Verdict: "needs_human", Reason: why, Probes: 0,
		})
		writeJSON(w, 200, skepticResult{Verdict: "needs_human", Reason: why, Probes: 0})
		return
	}
	if control != nil {
		if ok, why := s.skepticGuardCheck(ctx, taskID, *control); !ok {
			s.persistSkeptic(ctx, taskID, fid, skepticResult{
				Verdict: "needs_human", Reason: "control request blocked: " + why, Probes: 0,
			})
			writeJSON(w, 200, skepticResult{Verdict: "needs_human", Reason: "control request blocked: " + why, Probes: 0})
			return
		}
	}

	grantID, err := s.grantSkepticScope(ctx, taskID, fid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer s.revokeSkepticScope(ctx, taskID, grantID)

	orig := skepticResponse{Code: primary.StatusCode}
	_ = s.pool.QueryRow(ctx, `SELECT resp_body FROM traffic WHERE id=$1`, primary.TrafficID).Scan(&orig.Body)
	// 基线响应(标记层的事实参照); 无绑定基线时为空, 标记层跳过。
	baseResp := skepticResponse{}
	if baseline != nil {
		_ = s.pool.QueryRow(ctx, `SELECT status_code, resp_body FROM traffic WHERE id=$1`, baseline.TrafficID).
			Scan(&baseResp.Code, &baseResp.Body)
	}

	// 重放: 全部次数都必须真实到达目标才算可重放 —— 部分成功部分失败是
	// 链路不稳定, 不能拿半截结果下结论(needs_human, 不是 verified_fp)。
	obs := skepticObservation{Reproducible: true}
	var reasons []string
	confirmCount := 0
	var testDelays []float64
	sessionLoss := false
	for i := 0; i < probes; i++ {
		out := s.skepticProxyReplay(ctx, taskID, proof)
		if out.blocked {
			obs.Reproducible = false
			reasons = append(reasons, out.note)
			continue
		}
		testDelays = append(testDelays, out.elapsedMS)
		if skepticSessionLoss(orig, out.resp) {
			sessionLoss = true
		}
		if skepticSignalMatches(orig, out.resp) {
			confirmCount++
		}
	}
	// ★ 会话硬化: 原证据 2xx 而重放拿 401/403 —— 缺会话与访问控制修复
	// 无法区分, 没测成必须 needs_human, 绝不判 verified_fp 冒充安全。
	if sessionLoss {
		reason := "replay got an auth challenge (401/403) while the recorded evidence was 2xx — the original session/credentials cannot be restored from the traffic log; cannot distinguish session loss from an access-control fix"
		s.persistSkeptic(ctx, taskID, fid, skepticResult{Verdict: "needs_human", Reason: reason, Probes: probes})
		writeJSON(w, 200, skepticResult{Verdict: "needs_human", Reason: reason, Probes: probes})
		return
	}
	obs.Confirm = confirmCount > 0
	obs.Stable = confirmCount == probes
	if !obs.Reproducible {
		reason := "replay did not reliably reach the target: " + strings.Join(reasons, "; ")
		s.persistSkeptic(ctx, taskID, fid, skepticResult{Verdict: "needs_human", Reason: reason, Probes: probes})
		writeJSON(w, 200, skepticResult{Verdict: "needs_human", Reason: reason, Probes: probes})
		return
	}
	if control == nil {
		// 无对照可跑(写请求无 baseline / 无查询串 GET): 不能伪造 clean,
		// 也不能把「没对照」说成安全 —— 诚实降级 needs_human。
		reason := fmt.Sprintf("attack replay %d/%d confirmed, but no clean control is constructible (bind a baseline request to enable full verification)", confirmCount, probes)
		s.persistSkeptic(ctx, taskID, fid, skepticResult{Verdict: "needs_human", Reason: reason, Probes: probes})
		writeJSON(w, 200, skepticResult{Verdict: "needs_human", Reason: reason, Probes: probes})
		return
	}
	ctrlOut := s.skepticProxyReplay(ctx, taskID, *control)
	if ctrlOut.blocked {
		reason := "control replay blocked: " + ctrlOut.note
		s.persistSkeptic(ctx, taskID, fid, skepticResult{Verdict: "needs_human", Reason: reason, Probes: probes + 1})
		writeJSON(w, 200, skepticResult{Verdict: "needs_human", Reason: reason, Probes: probes + 1})
		return
	}

	var verdict, reason string
	if timeMode {
		// 时间差 oracle: 正常延迟参照取自证据记录(对照绑定的 duration_ms
		// 优先, 否则攻击证据自身记录减去期望注入延迟不可靠 → 用对照绑定)。
		// 无事实参照时 skepticTimeObservation 给 ControlClean=false →
		// 这里显式降级 needs_human, 不伪造 clean。
		normalMS := s.skepticNormalLatency(ctx, baseline)
		tobs := skepticTimeObservation(testDelays, ctrlOut.elapsedMS, normalMS, float64(delayMS), float64(tolMS))
		tobs.Reproducible = obs.Reproducible
		if normalMS <= 0 {
			reason := fmt.Sprintf("time-based oracle ran (test %.0fms vs control %.0fms, expected %dms) but no recorded normal-latency reference exists — bind a baseline request with duration_ms to enable clean-control judgment", testDelays[0], ctrlOut.elapsedMS, delayMS)
			s.persistSkeptic(ctx, taskID, fid, skepticResult{Verdict: "needs_human", Reason: reason, Probes: probes + 1})
			writeJSON(w, 200, skepticResult{Verdict: "needs_human", Reason: reason, Probes: probes + 1})
			return
		}
		verdict = skepticVerdict(tobs)
		reason = fmt.Sprintf("time-based: test %.0fms vs control %.0fms (expected %dms ±%dms, normal ref %.0fms), confirm=%v stable=%v control_clean=%v",
			testDelays[0], ctrlOut.elapsedMS, delayMS, tolMS, normalMS, tobs.Confirm, tobs.Stable, tobs.ControlClean)
	} else {
		obs.ControlClean = !skepticControlDirty(orig, baseResp, ctrlOut.resp)
		verdict = skepticVerdict(obs)
		reason = fmt.Sprintf("attack replay %d/%d confirmed, stable=%v, control_clean=%v", confirmCount, probes, obs.Stable, obs.ControlClean)
	}
	// 振荡: 历史 tp/fp 交替达上限 → 不自动定案, 判定权留给人。
	history := s.skepticRunHistory(ctx, fid)
	if skepticOscillates(append(history, verdict), skepticOscillationCap) {
		verdict = "oscillating"
		reason = "verdicts flip-flop between tp/fp across runs; no auto-resolution — human adjudication required. latest: " + reason
	}
	res := skepticResult{Verdict: verdict, Reason: reason, Probes: probes + 1}
	s.persistSkeptic(ctx, taskID, fid, res)
	writeJSON(w, 200, res)
}

// skepticNormalLatency: 时间差 oracle 的正常延迟参照 —— 取自绑定的
// baseline 请求记录的 duration_ms(事实来源)。无 baseline 或记录为 0
// 时返回 0(无参照), 由调用方降级 needs_human, 不伪造。
func (s *Server) skepticNormalLatency(ctx context.Context, baseline *evidenceBinding) float64 {
	if baseline == nil {
		return 0
	}
	var ms int64
	if err := s.pool.QueryRow(ctx, `SELECT duration_ms FROM traffic WHERE id=$1`, baseline.TrafficID).Scan(&ms); err != nil {
		return 0
	}
	return float64(ms)
}

// skepticRequestFromTraffic: 从留痕还原重放请求。host 列是事实来源,
// path-only url 按 host 还原绝对地址(端口保留)。
func (s *Server) skepticRequestFromTraffic(ctx context.Context, trafficID int64) (skepticRequest, error) {
	var host, method, rawURL, reqBody string
	if err := s.pool.QueryRow(ctx,
		`SELECT host, method, url, req_body FROM traffic WHERE id=$1`, trafficID).
		Scan(&host, &method, &rawURL, &reqBody); err != nil {
		return skepticRequest{}, err
	}
	if host == "" || rawURL == "" {
		return skepticRequest{}, fmt.Errorf("traffic %d has no host/url", trafficID)
	}
	if method == "" {
		method = "GET"
	}
	return skepticRequest{Method: method, URL: skepticReplayURL(rawURL, host), Host: host, Body: reqBody}, nil
}

// persistSkeptic: 裁决落库 —— 只写 skeptic_* 列 + 追加运行历史,
// 绝不触碰 findings.status(人工裁决字段)。
func (s *Server) persistSkeptic(ctx context.Context, taskID, fid string, res skepticResult) {
	if _, err := s.pool.Exec(ctx, `
		UPDATE findings SET skeptic_verdict=$2, skeptic_reason=$3, skeptic_probes=$4, skeptic_at=now()
		WHERE id=$1`, fid, res.Verdict, res.Reason, res.Probes); err != nil {
		return
	}
	_, _ = s.pool.Exec(ctx, `
		INSERT INTO finding_skeptic_runs(finding_id, verdict, reason, probes) VALUES($1,$2,$3,$4)`,
		fid, res.Verdict, res.Reason, res.Probes)
	s.logActivity(ctx, taskID, "", "system", map[string]any{
		"msg": "skeptic verification finished", "finding_id": fid,
		"verdict": res.Verdict, "reason": res.Reason, "probes": res.Probes,
		"adjudication": "machine verdict only — human status is untouched",
	})
	// 裁决入审计链, 带证据内容摘要 —— 事后改证据文本即可被发现。
	s.auditSkepticVerdict(ctx, taskID, fid, res)
}

// skepticRunHistory: 该发现的历史裁决(旧→新), 供振荡检测。
func (s *Server) skepticRunHistory(ctx context.Context, fid string) []string {
	rows, err := s.pool.Query(ctx,
		`SELECT verdict FROM finding_skeptic_runs WHERE finding_id=$1 ORDER BY created_at, id`, fid)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if rows.Scan(&v) == nil {
			out = append(out, v)
		}
	}
	return out
}

// skepticHistory: GET /api/findings/{id}/skeptic — 裁决历史可查。
func (s *Server) skepticHistory(w http.ResponseWriter, r *http.Request) {
	fid := r.PathValue("id")
	ctx := r.Context()
	if _, err := s.findingTask(ctx, fid); err != nil {
		writeErr(w, 404, "finding not found")
		return
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, verdict, reason, probes, created_at FROM finding_skeptic_runs
		WHERE finding_id=$1 ORDER BY created_at DESC, id DESC LIMIT 50`, fid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, verdict, reason string
		var probes int
		var ts time.Time
		if err := rows.Scan(&id, &verdict, &reason, &probes, &ts); err != nil {
			continue
		}
		items = append(items, map[string]any{
			"id": id, "verdict": verdict, "reason": reason, "probes": probes, "created_at": ts,
		})
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

