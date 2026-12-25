// Package mcp: MCP (Model Context Protocol) streamable HTTP 最小客户端 (#197)。
//
// 能力边界(刻意最小):
//   - 工具发现: initialize → notifications/initialized → tools/list(只读);
//   - 工具调用: tools/call, 但必须经调用方注入的审批闸门 ——
//     闸门拒绝则请求根本不发出。MCP 不是绕过 guard/审批的后门:
//     控制面把 guard.EvaluateCommand + 审批长轮询包成 GateFunc 注入,
//     与 bash/browser 同一套裁决。nil 闸门 fail-closed。
//
// 传输: 单端点 POST JSON-RPC 2.0; 响应兼容 application/json 与
// text/event-stream(SSE 帧)。不做订阅/采样/roots 等扩展能力。
package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

// Tool: 工具元数据(发现结果)。InputSchema 原样保留供调用方构造参数。
type Tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
}

// GateFunc: 审批闸门。返回 nil = 放行; 返回 error = 拒绝(错误如实回传)。
// 控制面注入 guard precheck + 人工审批; 测试注入确定性函数。
type GateFunc func(tool string, args map[string]any) error

type Client struct {
	Endpoint string
	Token    string // 可选 Bearer; 空 = 不带鉴权头
	HTTP     *http.Client
	seq      atomic.Int64
}

func NewClient(endpoint, token string) *Client {
	return &Client{
		Endpoint: endpoint,
		Token:    token,
		HTTP: &http.Client{
			Timeout:   60 * time.Second,
			Transport: &http.Transport{Proxy: nil}, // 与 llm.Provider 同原则: 不读环境代理
		},
	}
}

type rpcReq struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int64  `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type rpcResp struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// post: 发一条 JSON-RPC 请求并解析响应(兼容 JSON 与 SSE 帧)。
// 通知(无 ID)返回 nil result。响应体上限 8MB, 与 llm 同口径。
func (c *Client) post(ctx context.Context, method string, params any, notify bool) (json.RawMessage, error) {
	req := rpcReq{JSONRPC: "2.0", Method: method, Params: params}
	if !notify {
		req.ID = c.seq.Add(1)
	}
	body, _ := json.Marshal(req)
	hreq, err := http.NewRequestWithContext(ctx, "POST", c.Endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	hreq.Header.Set("Content-Type", "application/json")
	hreq.Header.Set("Accept", "application/json, text/event-stream")
	if c.Token != "" {
		hreq.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTP.Do(hreq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("mcp http %d: %s", resp.StatusCode, truncate(string(raw), 200))
	}
	if notify {
		return nil, nil // 202/空体: 通知无需结果
	}
	frame := extractRPCFrame(raw, resp.Header.Get("Content-Type"))
	if frame == nil {
		return nil, fmt.Errorf("mcp: no JSON-RPC frame in response (%s)", truncate(string(raw), 120))
	}
	var rr rpcResp
	if err := json.Unmarshal(frame, &rr); err != nil {
		return nil, fmt.Errorf("mcp bad json: %w", err)
	}
	if rr.Error != nil {
		return nil, fmt.Errorf("mcp rpc error %d: %s", rr.Error.Code, rr.Error.Message)
	}
	return rr.Result, nil
}

// extractRPCFrame: application/json 直接取体; SSE 取第一条 data: 帧。
// 非 JSON 非 SSE → nil(调用方诚实报错, 不猜)。
func extractRPCFrame(raw []byte, contentType string) []byte {
	s := strings.TrimSpace(string(raw))
	if strings.HasPrefix(s, "{") {
		return []byte(s)
	}
	if strings.Contains(contentType, "text/event-stream") || strings.HasPrefix(s, "event:") || strings.HasPrefix(s, "data:") {
		for _, line := range strings.Split(s, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "data:") {
				data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
				if strings.HasPrefix(data, "{") {
					return []byte(data)
				}
			}
		}
	}
	return nil
}

// DiscoverTools: initialize → initialized 通知 → tools/list。只读, 不执行工具。
func (c *Client) DiscoverTools(ctx context.Context) ([]Tool, error) {
	if _, err := c.post(ctx, "initialize", map[string]any{
		"protocolVersion": "2025-03-26",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "mr.right", "version": "1.0"},
	}, false); err != nil {
		return nil, fmt.Errorf("mcp initialize: %w", err)
	}
	// initialized 通知失败不致命(部分实现省略), 但 tools/list 必须成功。
	_, _ = c.post(ctx, "notifications/initialized", map[string]any{}, true)
	raw, err := c.post(ctx, "tools/list", map[string]any{}, false)
	if err != nil {
		return nil, fmt.Errorf("mcp tools/list: %w", err)
	}
	var out struct {
		Tools []Tool `json:"tools"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("mcp tools parse: %w", err)
	}
	return out.Tools, nil
}

// CallTool: 经审批闸门调用工具, 返回拼接的 text content。
// nil 闸门 fail-closed —— 没有审批通道就不执行, 绝不默认放行。
func (c *Client) CallTool(ctx context.Context, name string, args map[string]any, gate GateFunc) (string, error) {
	if gate == nil {
		return "", fmt.Errorf("mcp: no approval gate configured — failing closed (tool %q not called)", name)
	}
	if err := gate(name, args); err != nil {
		return "", err
	}
	raw, err := c.post(ctx, "tools/call", map[string]any{"name": name, "arguments": args}, false)
	if err != nil {
		return "", err
	}
	var out struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("mcp result parse: %w", err)
	}
	var texts []string
	for _, ct := range out.Content {
		if ct.Type == "text" && ct.Text != "" {
			texts = append(texts, ct.Text)
		}
	}
	joined := strings.Join(texts, "\n")
	if out.IsError {
		return joined, fmt.Errorf("mcp tool reported error: %s", truncate(joined, 300))
	}
	return joined, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}