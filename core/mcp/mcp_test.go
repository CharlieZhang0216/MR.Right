package mcp

// mcp_test.go —— MCP streamable HTTP 最小客户端契约 (#197)。
// 信任边界:
//  1. 工具发现只读: initialize → tools/list, 不执行任何工具;
//  2. 工具调用必须经调用方注入的审批闸门(guard precheck 同范式),
//     闸门拒绝则不发请求 —— MCP 不是绕过审批的后门;
//  3. 响应解析诚实: JSON-RPC error / SSE 帧 / 非 JSON 都如实报错,
//     不伪造工具结果;
//  4. 超时与大小上限: 不无限等待、不撑爆内存。

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// MC-01: 工具发现 —— initialize + tools/list 两步, 返回工具清单。
func TestDiscoverTools(t *testing.T) {
	var methods []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string `json:"method"`
			ID     any    `json:"id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		methods = append(methods, req.Method)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"test-mcp","version":"1.0"}}}`, req.ID)
		case "notifications/initialized":
			w.WriteHeader(202)
		case "tools/list":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"result":{"tools":[{"name":"http_fetch","description":"fetch a url","inputSchema":{"type":"object","properties":{"url":{"type":"string"}}}}]}}`, req.ID)
		default:
			w.WriteHeader(400)
		}
	}))
	defer srv.Close()
	c := NewClient(srv.URL, "")
	tools, err := c.DiscoverTools(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 1 || tools[0].Name != "http_fetch" {
		t.Fatalf("tools = %#v", tools)
	}
	if len(methods) < 2 || methods[0] != "initialize" {
		t.Fatalf("must initialize first, got %v", methods)
	}
	found := false
	for _, m := range methods {
		if m == "tools/list" {
			found = true
		}
	}
	if !found {
		t.Fatalf("tools/list must be called, got %v", methods)
	}
}

// MC-02: 审批闸门 —— 拒绝时不发 tools/call 请求。
func TestCallToolRequiresApproval(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`)
	}))
	defer srv.Close()
	c := NewClient(srv.URL, "")
	denied := func(tool string, args map[string]any) error {
		return fmt.Errorf("guard: approval required for %s", tool)
	}
	_, err := c.CallTool(context.Background(), "http_fetch", map[string]any{"url": "http://x.test"}, denied)
	if err == nil || !strings.Contains(err.Error(), "approval") {
		t.Fatalf("denied gate must surface, got %v", err)
	}
	if calls != 0 {
		t.Fatalf("denied call must not reach the server, got %d requests", calls)
	}
	// 放行则正常调用。
	allowed := func(tool string, args map[string]any) error { return nil }
	res, err := c.CallTool(context.Background(), "http_fetch", map[string]any{"url": "http://x.test"}, allowed)
	if err != nil {
		t.Fatal(err)
	}
	if res != "ok" {
		t.Fatalf("result = %q", res)
	}
	if calls != 1 {
		t.Fatalf("allowed call must reach server exactly once, got %d", calls)
	}
}

// MC-03: nil 闸门 = fail-closed(不是默认放行)。
func TestNilGateFailsClosed(t *testing.T) {
	c := NewClient("http://127.0.0.1:1", "")
	_, err := c.CallTool(context.Background(), "x", nil, nil)
	if err == nil {
		t.Fatal("nil gate must fail closed, not silently allow")
	}
}

// MC-04: JSON-RPC error 如实报错, 不伪造结果。
func TestRPCErrorSurfaces(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"unknown tool"}}`)
	}))
	defer srv.Close()
	c := NewClient(srv.URL, "")
	_, err := c.CallTool(context.Background(), "nope", nil, func(string, map[string]any) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "unknown tool") {
		t.Fatalf("rpc error must surface, got %v", err)
	}
}

// MC-05: SSE 帧响应(streamable HTTP 的 text/event-stream)可解析。
func TestSSEFrameParsing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"from-sse\"}]}}\n\n")
	}))
	defer srv.Close()
	c := NewClient(srv.URL, "")
	res, err := c.CallTool(context.Background(), "x", nil, func(string, map[string]any) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if res != "from-sse" {
		t.Fatalf("sse result = %q", res)
	}
}

// MC-06: 非 JSON / 空响应诚实报错。
func TestGarbageResponseFails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html>gateway error</html>")
	}))
	defer srv.Close()
	c := NewClient(srv.URL, "")
	_, err := c.CallTool(context.Background(), "x", nil, func(string, map[string]any) error { return nil })
	if err == nil {
		t.Fatal("garbage must fail, not fabricate a result")
	}
}

// MC-07: 鉴权头透传(Bearer token), 且超时受控。
func TestAuthHeaderAndTimeout(t *testing.T) {
	// 客户端超时返回后 handler 仍在运行, 读写必须加锁(race 门禁)。
	var mu sync.Mutex
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotAuth = r.Header.Get("Authorization")
		mu.Unlock()
		time.Sleep(200 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`)
	}))
	defer srv.Close()
	c := NewClient(srv.URL, "tok-123")
	c.HTTP.Timeout = 50 * time.Millisecond
	_, err := c.CallTool(context.Background(), "x", nil, func(string, map[string]any) error { return nil })
	if err == nil {
		t.Fatal("slow server must time out under the client deadline")
	}
	mu.Lock()
	auth := gotAuth
	mu.Unlock()
	if auth != "Bearer tok-123" {
		t.Fatalf("auth header = %q", auth)
	}
}

// MC-08: 工具结果只取 text content; 多段拼接; 无 text 诚实空串+标注。
func TestContentExtraction(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"image","data":"base64..."},{"type":"text","text":"part1"},{"type":"text","text":"part2"}]}}`)
	}))
	defer srv.Close()
	c := NewClient(srv.URL, "")
	res, err := c.CallTool(context.Background(), "x", nil, func(string, map[string]any) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if res != "part1\npart2" {
		t.Fatalf("text parts must join, got %q", res)
	}
}