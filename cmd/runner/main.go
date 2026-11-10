// MR.Right runner: 跑在一次性沙箱内的执行 agent。
// 架构原则(ADR-001/004): runner 不直连 DB、不持有 LLM 密钥、出网强制经 HTTP_PROXY(egress)。
// 循环: 领意图 → LLM 决策工具调用 → [precheck guard: deny阻断/approve长轮询等审批] → 执行 bash
//
//	→ 观察回喂 LLM → ... 直到 LLM 给出 report 或预算耗尽 → 写回资产/漏洞 → finish。
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"
)

type Config struct {
	Server  string
	Token   string
	TaskID  string
	Intents []string
	MaxTurn int
}

type Client struct {
	cfg  Config
	http *http.Client
}

func main() {
	cfg := Config{
		Server:  envOr("MRRIGHT_SERVER", "http://host.docker.internal:8790"),
		Token:   os.Getenv("MRRIGHT_INTERNAL_TOKEN"),
		TaskID:  os.Getenv("MRRIGHT_TASK_ID"),
		MaxTurn: atoiOr(os.Getenv("MRRIGHT_MAX_TURNS"), 8),
	}
	for _, id := range strings.Split(os.Getenv("MRRIGHT_INTENT_IDS"), ",") {
		if id = strings.TrimSpace(id); id != "" {
			cfg.Intents = append(cfg.Intents, id)
		}
	}
	c := &Client{cfg: cfg, http: &http.Client{
		Timeout: 200 * time.Second,
		// ★ runner 访问控制面 server 必须直连: 容器内 HTTP_PROXY 指向 egress,
		// 若走代理会形成 runner→egress→server 的循环且被 host ACL 误拦。
		// 只有 runner fork 的 bash 子进程(继承 HTTP_PROXY)才走 egress 出网。
		Transport: &http.Transport{Proxy: nil},
	}}

	fmt.Printf("[runner] start: task=%s intents=%v max_turns=%d proxy=%s\n",
		cfg.TaskID, cfg.Intents, cfg.MaxTurn, envOr("HTTP_PROXY", "(none)"))

	ok := 0
	for _, intentID := range cfg.Intents {
		if c.runIntent(intentID) {
			ok++
		}
	}
	fmt.Printf("[runner] done: %d/%d intents completed\n", ok, len(cfg.Intents))
}

func (c *Client) runIntent(intentID string) bool {
	claim, err := c.claim(intentID)
	if err != nil {
		fmt.Printf("[runner] claim %s failed: %v\n", intentID, err)
		return false
	}
	c.step(intentID, "system", map[string]any{"msg": "worker started", "objective": claim.Objective, "target": claim.Target})

	result := c.agentLoop(intentID, *claim)

	c.writeback(intentID, result)
	c.finish(intentID, result)
	c.step(intentID, "system", map[string]any{"msg": "worker finished", "summary": result.Summary})
	return true
}

type claimResp struct {
	IntentID  string   `json:"intent_id"`
	TaskID    string   `json:"task_id"`
	Objective string   `json:"objective"`
	Target    string   `json:"target"`
	Goal      string   `json:"goal"`
	Scope     []string `json:"scope"`
}

type agentResult struct {
	Summary  string         `json:"summary"`
	Assets   []assetWB      `json:"assets"`
	Findings []findingWB    `json:"findings"`
	steps    []stepRecord
}

type assetWB struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
	Meta  string `json:"meta"`
}

type findingWB struct {
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Detail   string `json:"detail"`
	Evidence string `json:"evidence"`
}

type stepRecord struct {
	Cmd      string `json:"cmd"`
	ExitCode int    `json:"exit_code"`
	Output   string `json:"output"`
}

const workerSystem = `You are a penetration-testing worker agent inside MR.Right, operating ONLY on authorized targets in a sandbox.
You receive one objective. Use the bash tool to investigate the target with standard tools (curl, wget, nc, python3, dig, etc).
NOTE: outbound network goes through a recording egress proxy (HTTP_PROXY is preset) — just use tools normally.

Each turn respond with ONLY a JSON object, one of:
1) Run a command:  {"action":"bash","command":"<shell command>","thought":"<why>"}
2) Report & finish: {"action":"report","summary":"<what you found>",
   "assets":[{"kind":"host|service|endpoint|credential|note","value":"<id>","meta":"<detail>"}],
   "findings":[{"title":"<vuln>","severity":"critical|high|medium|low|info","detail":"<explanation>","evidence":"<proof: command output/response snippet>"}]}

Rules:
- Be methodical but EFFICIENT: recon -> probe -> verify. You have a limited turn budget (shown below); aim to report within it.
- Combine independent checks into ONE command (e.g. loop over paths/credentials in a single bash call) to save turns.
- Only report a finding if you have concrete evidence (actual response proving exploitability). No speculation.
- A finding's evidence must contain the real command output or HTTP response that proves it.
- AS SOON as you have verified findings (or exhausted promising leads), call report IMMEDIATELY — do not keep exploring for perfection. A partial report with solid findings beats an empty report after budget exhaustion.
- Dangerous commands may require human approval — that's normal, just proceed; if denied, adapt.
- Do not attempt to access anything outside the given target/scope.
- When the objective is satisfied (or clearly not achievable), call report.`

func (c *Client) agentLoop(intentID string, claim claimResp) *agentResult {
	res := &agentResult{}
	msgs := []map[string]string{
		{"role": "user", "content": fmt.Sprintf(
			"Overall goal: %s\nYour objective: %s\nTarget: %s\nAuthorized scope: %s\nTurn budget: %d tool calls max — be efficient, combine checks, and report as soon as you have verified findings.\n\nBegin. Respond with a JSON action.",
			claim.Goal, claim.Objective, claim.Target, strings.Join(claim.Scope, ", "), c.cfg.MaxTurn)},
	}

	for turn := 0; turn < c.cfg.MaxTurn; turn++ {
		text, err := c.llm(intentID, msgs)
		if err != nil {
			c.step(intentID, "system", map[string]any{"msg": "llm error", "err": err.Error()})
			res.Summary = "llm error: " + err.Error()
			return res
		}
		action := parseAction(text)
		msgs = append(msgs, map[string]string{"role": "assistant", "content": text})

		switch action.Action {
		case "report":
			res.Summary = action.Summary
			res.Assets = action.Assets
			res.Findings = action.Findings
			c.step(intentID, "observation", map[string]any{"msg": "worker reporting", "findings": len(res.Findings), "assets": len(res.Assets)})
			return res

		case "bash":
			cmd := action.Command
			c.step(intentID, "tool_call", map[string]any{"tool": "bash", "command": cmd, "thought": action.Thought})

			out, exitCode, blocked := c.execGuarded(intentID, cmd)
			rec := stepRecord{Cmd: cmd, ExitCode: exitCode, Output: out}
			res.steps = append(res.steps, rec)

			if blocked {
				obs := fmt.Sprintf("[BLOCKED] command was not executed: %s\nAdapt your approach.", out)
				msgs = append(msgs, map[string]string{"role": "user", "content": obs})
				c.step(intentID, "observation", map[string]any{"blocked": true, "reason": out})
				continue
			}
			c.step(intentID, "observation", map[string]any{"exit_code": exitCode, "output": clip(out, 4000)})
			obs := fmt.Sprintf("exit=%d\noutput:\n%s", exitCode, clip(out, 6000))
			// 预算逼近时提醒收敛, 避免耗尽轮数一无所获
			if remaining := c.cfg.MaxTurn - turn - 1; remaining == 2 {
				obs += "\n\n[SYSTEM] Only 2 tool calls left in budget. Verify your best finding now, then call {\"action\":\"report\"} with what you have."
			} else if remaining == 1 {
				obs += "\n\n[SYSTEM] LAST tool call. Respond with {\"action\":\"report\"} now summarizing verified findings."
			}
			msgs = append(msgs, map[string]string{"role": "user", "content": obs})

		default:
			msgs = append(msgs, map[string]string{"role": "user", "content": "Invalid action. Respond with {\"action\":\"bash\",...} or {\"action\":\"report\",...}."})
		}
	}
	res.Summary = "turn budget exhausted"
	c.step(intentID, "system", map[string]any{"msg": "turn budget exhausted"})
	return res
}

// execGuarded: precheck(guard) → deny直接拦 / approve走审批长轮询 / allow直接执行。
func (c *Client) execGuarded(intentID, cmd string) (output string, exitCode int, blocked bool) {
	dec, err := c.precheck(cmd)
	if err != nil {
		return "precheck error: " + err.Error(), -1, true
	}
	switch dec.Action {
	case "deny":
		return fmt.Sprintf("denied by rule [%s]: %s", dec.Rule, dec.Message), 126, true
	case "approve":
		st, err := c.waitApproval(intentID, cmd, dec.Rule, dec.Message)
		if err != nil {
			return "approval error: " + err.Error(), -1, true
		}
		if st != "approved" {
			return fmt.Sprintf("approval %s for rule [%s]", st, dec.Rule), 126, true
		}
		// approved → 落到下面执行
	}
	out, code := c.execBash(intentID, cmd)
	return out, code, false
}

func (c *Client) execBash(intentID, cmd string) (string, int) {
	ctxCmd := exec.Command("bash", "-c", cmd)
	ctxCmd.Env = os.Environ() // 继承 HTTP_PROXY 等
	var buf bytes.Buffer
	ctxCmd.Stdout = &buf
	ctxCmd.Stderr = &buf
	// 超时保护
	done := make(chan error, 1)
	go func() { done <- ctxCmd.Run() }()
	select {
	case err := <-done:
		code := 0
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				code = -1
			}
		}
		return buf.String(), code
	case <-time.After(120 * time.Second):
		_ = ctxCmd.Process.Kill()
		return buf.String() + "\n[timeout after 120s]", 124
	}
}

// ---------- server 内部 API 调用 ----------

func (c *Client) post(path string, body any) ([]byte, int, error) {
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", c.cfg.Server+path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Internal-Token", c.cfg.Token)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return rb, resp.StatusCode, nil
}

func (c *Client) claim(intentID string) (*claimResp, error) {
	rb, code, err := c.post("/api/internal/claim", map[string]string{"intent_id": intentID})
	if err != nil {
		return nil, err
	}
	if code != 200 {
		return nil, fmt.Errorf("claim http %d: %s", code, string(rb))
	}
	var cr claimResp
	json.Unmarshal(rb, &cr)
	return &cr, nil
}

type decision struct {
	Action  string `json:"action"`
	Rule    string `json:"rule"`
	Message string `json:"message"`
}

func (c *Client) precheck(cmd string) (*decision, error) {
	rb, code, err := c.post("/api/internal/precheck", map[string]string{"command": cmd})
	if err != nil {
		return nil, err
	}
	if code != 200 {
		return nil, fmt.Errorf("precheck http %d", code)
	}
	var d decision
	json.Unmarshal(rb, &d)
	return &d, nil
}

func (c *Client) waitApproval(intentID, cmd, rule, msg string) (string, error) {
	c.step(intentID, "approval_wait", map[string]any{"command": cmd, "rule": rule, "message": msg})
	rb, code, err := c.post("/api/internal/approval", map[string]string{
		"task_id": c.cfg.TaskID, "intent_id": intentID, "command": cmd, "rule": rule, "message": msg,
	})
	if err != nil {
		return "", err
	}
	if code != 200 {
		return "", fmt.Errorf("approval http %d", code)
	}
	var r struct {
		Status string `json:"status"`
	}
	json.Unmarshal(rb, &r)
	return r.Status, nil
}

func (c *Client) step(intentID, kind string, payload map[string]any) {
	c.post("/api/internal/step", map[string]any{
		"task_id": c.cfg.TaskID, "intent_id": intentID, "kind": kind, "payload": payload,
	})
}

func (c *Client) writeback(intentID string, res *agentResult) {
	c.post("/api/internal/writeback", map[string]any{
		"task_id": c.cfg.TaskID, "intent_id": intentID,
		"assets": res.Assets, "findings": res.Findings,
	})
}

func (c *Client) finish(intentID string, res *agentResult) {
	status := "done"
	if strings.Contains(res.Summary, "budget exhausted") || strings.Contains(res.Summary, "llm error") {
		status = "failed"
	}
	c.post("/api/internal/finish", map[string]any{
		"intent_id": intentID, "status": status, "summary": res.Summary,
	})
}

func (c *Client) llm(intentID string, msgs []map[string]string) (string, error) {
	llmMsgs := make([]map[string]string, len(msgs))
	copy(llmMsgs, msgs)
	rb, code, err := c.post("/api/internal/llm", map[string]any{
		"task_id": c.cfg.TaskID, "role": "worker",
		"system": workerSystem, "messages": llmMsgs, "max_tokens": 1200,
	})
	if err != nil {
		return "", err
	}
	if code != 200 {
		return "", fmt.Errorf("llm http %d: %s", code, clip(string(rb), 200))
	}
	var r struct {
		Text string `json:"text"`
	}
	json.Unmarshal(rb, &r)
	return r.Text, nil
}

// ---------- action 解析 ----------

type action struct {
	Action   string      `json:"action"`
	Command  string      `json:"command"`
	Thought  string      `json:"thought"`
	Summary  string      `json:"summary"`
	Assets   []assetWB   `json:"assets"`
	Findings []findingWB `json:"findings"`
}

func parseAction(text string) action {
	var a action
	raw := extractJSON(text)
	if raw == "" {
		return action{Action: "invalid"}
	}
	if err := json.Unmarshal([]byte(raw), &a); err != nil {
		return action{Action: "invalid"}
	}
	if a.Action == "" {
		return action{Action: "invalid"}
	}
	return a
}

func extractJSON(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "```"); i >= 0 {
		rest := s[i+3:]
		if j := strings.Index(rest, "\n"); j >= 0 {
			rest = rest[j+1:]
		}
		if k := strings.Index(rest, "```"); k >= 0 {
			s = strings.TrimSpace(rest[:k])
		} else {
			s = strings.TrimSpace(rest)
		}
	}
	start := strings.Index(s, "{")
	if start < 0 {
		return ""
	}
	depth, inStr, esc := 0, false, false
	for i := start; i < len(s); i++ {
		ch := s[i]
		if inStr {
			if esc {
				esc = false
			} else if ch == '\\' {
				esc = true
			} else if ch == '"' {
				inStr = false
			}
			continue
		}
		switch ch {
		case '"':
			inStr = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return s[start : i+1]
			}
		}
	}
	return s[start:]
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…[truncated]"
	}
	return s
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func atoiOr(s string, def int) int {
	var n int
	if _, err := fmt.Sscanf(s, "%d", &n); err != nil || n <= 0 {
		return def
	}
	return n
}
