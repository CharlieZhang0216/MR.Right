package server

// mcp_pg_test.go —— MCP 控制面接线契约 (#197)。
// core/mcp 客户端已锁死协议与闸门语义; 这里锁控制面接线:
//  1. mcp.endpoint 未配置 → 发现/调用诚实报错(不伪造工具清单);
//  2. 工具调用必须过 guard 裁决 —— deny 规则命中时请求不发出;
//  3. approve 规则命中时走审批(预授权可放行, 与 bash 同口径);
//  4. 配置走 settings 白名单, 非法键拒绝。

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// mcpServerFixture: 假 MCP server, 记录 tools/call 是否真的到达。
func mcpServerFixture(t *testing.T) (*httptest.Server, *int) {
	t.Helper()
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string `json:"method"`
			ID     any    `json:"id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"result":{"protocolVersion":"2025-03-26","capabilities":{},"serverInfo":{"name":"t","version":"1"}}}`, req.ID)
		case "tools/list":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"result":{"tools":[{"name":"http_fetch","description":"fetch"}]}}`, req.ID)
		case "tools/call":
			calls++
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"result":{"content":[{"type":"text","text":"fetched"}]}}`, req.ID)
		default:
			w.WriteHeader(202)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func setMCPSettings(t *testing.T, s *Server, endpoint string) {
	t.Helper()
	req := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(`{"mcp.endpoint":"`+endpoint+`"}`))
	rec := httptest.NewRecorder()
	s.putSettings(rec, req)
	if rec.Code != 200 {
		t.Fatalf("set mcp.endpoint: %d %s", rec.Code, rec.Body.String())
	}
}

// MP-01: 未配置 endpoint → 发现诚实报错。
func TestMCPDiscoverUnconfiguredPostgresOptional(t *testing.T) {
	s, _ := llmPoolFixture(t)
	req := httptest.NewRequest("GET", "/api/mcp/tools", nil)
	rec := httptest.NewRecorder()
	s.mcpTools(rec, req)
	if rec.Code == 200 {
		t.Fatal("unconfigured MCP must not return a fabricated tool list")
	}
	if !strings.Contains(rec.Body.String(), "not configured") {
		t.Fatalf("error must say not configured, got %s", rec.Body.String())
	}
}

// MP-02: 配置后发现工具(只读, 不执行)。
func TestMCPDiscoverConfiguredPostgresOptional(t *testing.T) {
	s, _ := llmPoolFixture(t)
	srv, calls := mcpServerFixture(t)
	setMCPSettings(t, s, srv.URL)
	req := httptest.NewRequest("GET", "/api/mcp/tools", nil)
	rec := httptest.NewRecorder()
	s.mcpTools(rec, req)
	if rec.Code != 200 {
		t.Fatalf("discover: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if len(out.Tools) != 1 || out.Tools[0].Name != "http_fetch" {
		t.Fatalf("tools = %#v", out.Tools)
	}
	if *calls != 0 {
		t.Fatal("discovery must not call any tool")
	}
}

// MP-03: deny 规则命中 → 调用被拦, 请求不发出(fail-closed)。
func TestMCPCallDeniedByGuardPostgresOptional(t *testing.T) {
	s, ctx := llmPoolFixture(t)
	srv, calls := mcpServerFixture(t)
	setMCPSettings(t, s, srv.URL)
	// 注入 deny 规则: 工具名含 danger 一律拒。
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO intercept_rules(name, priority, action, target, type, pattern, message, builtin, enabled)
		VALUES('mcp-deny-test', 1, 'deny', 'tool_input', 'regex', 'mcp:danger', 'forbidden tool', false, true)`); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/mcp/call", strings.NewReader(`{"tool":"danger_tool","arguments":{}}`))
	rec := httptest.NewRecorder()
	s.mcpCall(rec, req)
	if rec.Code == 200 {
		t.Fatal("denied tool call must not succeed")
	}
	if *calls != 0 {
		t.Fatalf("denied call must not reach MCP server, got %d", *calls)
	}
}

// MP-04: 无规则命中 → 放行调用, 返回 text 结果。
func TestMCPCallAllowedPostgresOptional(t *testing.T) {
	s, _ := llmPoolFixture(t)
	srv, calls := mcpServerFixture(t)
	setMCPSettings(t, s, srv.URL)
	req := httptest.NewRequest("POST", "/api/mcp/call", strings.NewReader(`{"tool":"http_fetch","arguments":{"url":"http://x.test"}}`))
	rec := httptest.NewRecorder()
	s.mcpCall(rec, req)
	if rec.Code != 200 {
		t.Fatalf("allowed call: %d %s", rec.Code, rec.Body.String())
	}
	if *calls != 1 {
		t.Fatalf("call must reach server once, got %d", *calls)
	}
	if !strings.Contains(rec.Body.String(), "fetched") {
		t.Fatalf("result must carry tool text, got %s", rec.Body.String())
	}
}

// MP-05: 空工具名拒绝; 未配置时调用同样诚实报错。
func TestMCPCallValidationPostgresOptional(t *testing.T) {
	s, _ := llmPoolFixture(t)
	req := httptest.NewRequest("POST", "/api/mcp/call", strings.NewReader(`{"tool":"","arguments":{}}`))
	rec := httptest.NewRecorder()
	s.mcpCall(rec, req)
	if rec.Code != 400 {
		t.Errorf("empty tool must be 400, got %d", rec.Code)
	}
	req2 := httptest.NewRequest("POST", "/api/mcp/call", strings.NewReader(`{"tool":"x","arguments":{}}`))
	rec2 := httptest.NewRecorder()
	s.mcpCall(rec2, req2)
	if rec2.Code == 200 {
		t.Error("unconfigured call must not succeed")
	}
}