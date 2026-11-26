package main

import (
	"strings"
	"testing"
)

// TestFactLines_HTTPAndJSON: 事实抽取应抓到状态行、JSON 关键值、认证物证与长 ID。
func TestFactLines_HTTPAndJSON(t *testing.T) {
	out := `HTTP/1.1 200 OK
Set-Cookie: pn_session=abc123def456; Path=/
{"role":"admin","balance":100,"order_id":"ORD-9f8e7d6c5b4a"}
HTTP/1.1 403 Forbidden`
	facts := factLines(out)
	joined := strings.Join(facts, "\n")
	for _, want := range []string{"http/1.1 200", "http/1.1 403", "set-cookie:", `"role":"admin"`, "ord-9f8e7d6c5b4a"} {
		if !strings.Contains(joined, want) {
			t.Errorf("factLines missing %q; got:\n%s", want, joined)
		}
	}
	if len(facts) > 12 {
		t.Errorf("factLines exceeded cap: %d", len(facts))
	}
}

// TestFactLines_Dedup: 重复输出(循环探测同一端点)不应产生重复事实行。
func TestFactLines_Dedup(t *testing.T) {
	out := strings.Repeat("HTTP/1.1 404 Not Found\n", 30)
	facts := factLines(out)
	if len(facts) != 1 {
		t.Errorf("expected 1 deduped fact, got %d: %v", len(facts), facts)
	}
}

// TestDigestTurn_CommandAndFacts: 回合摘要应含命令原文与关键事实。
func TestDigestTurn_CommandAndFacts(t *testing.T) {
	assistant := `{"action":"bash","command":"curl -s http://t/api/orders/ORD-12345678ab","thought":"probe idor"}`
	obs := "exit=0\noutput:\nHTTP/1.1 200 OK\n{\"total\":1}"
	d := digestTurn(assistant, obs)
	if !strings.Contains(d, "curl -s http://t/api/orders/ord-12345678ab") && !strings.Contains(d, "curl -s http://t/api/orders/ORD-12345678ab") {
		t.Errorf("digest missing command; got:\n%s", d)
	}
	if !strings.Contains(d, "exit=0") {
		t.Errorf("digest missing exit line; got:\n%s", d)
	}
	if !strings.Contains(d, "http/1.1 200") {
		t.Errorf("digest missing status fact; got:\n%s", d)
	}
}

// TestCmdFromAssistant: report/invalid action 不应产出命令。
func TestCmdFromAssistant(t *testing.T) {
	if cmd := cmdFromAssistant(`{"action":"report","summary":"done"}`); cmd != "" {
		t.Errorf("report should yield no command, got %q", cmd)
	}
	if cmd := cmdFromAssistant(`garbage`); cmd != "" {
		t.Errorf("invalid should yield no command, got %q", cmd)
	}
	if cmd := cmdFromAssistant(`{"action":"bash","command":"ls"}`); cmd != "ls" {
		t.Errorf("bash command mismatch: %q", cmd)
	}
}

// TestSalvageMsgs_FullEvidence: salvage 重建必须包含全部步骤的真实输出,
// 即使循环 prompt 已压缩 —— 否则被压掉的证据无法抢救成 finding。
func TestSalvageMsgs_FullEvidence(t *testing.T) {
	c := &Client{}
	res := &agentResult{steps: []stepRecord{
		{Cmd: "curl http://t/pay", ExitCode: 0, Output: "HTTP/1.1 200 OK\n{\"total\":1}"},
		{Cmd: "curl http://t/admin", ExitCode: 0, Output: "HTTP/1.1 200 OK\nadmin panel"},
	}}
	msgs := []map[string]string{
		{"role": "user", "content": "initial"},
		{"role": "assistant", "content": "a1"}, {"role": "user", "content": "o1"},
		{"role": "assistant", "content": "a2"}, {"role": "user", "content": "o2"},
	}
	out := c.salvageMsgs("initial", "- ran: old stuff\n", []string{"old cmd"}, msgs, res)
	var all strings.Builder
	for _, m := range out {
		all.WriteString(m["content"])
		all.WriteString("\n")
	}
	s := all.String()
	for _, want := range []string{`"total":1`, "admin panel", "old stuff", "curl http://t/pay"} {
		if !strings.Contains(s, want) {
			t.Errorf("salvage msgs missing %q", want)
		}
	}
}
