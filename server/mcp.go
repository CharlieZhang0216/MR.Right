package server

// mcp.go —— MCP 控制面接线 (#197)。
//
// core/mcp 是最小 streamable HTTP 客户端(发现+调用); 这里把它接进
// 控制面并套上同一套 guard 裁决:
//   - 工具发现(GET /api/mcp/tools): 只读, 未配置诚实报错;
//   - 工具调用(POST /api/mcp/call): 把 "mcp:<tool> <args-json>" 作为
//     命令字面量过 guard.EvaluateCommand —— deny 拦截不发请求,
//     approve 走人工审批长轮询(与 bash 同一审批队列), allow 放行。
//     MCP 不是绕过审批的后门: 裁决在控制面, 客户端闸门只是执行点。
//
// 配置走 settings 白名单: mcp.endpoint / mcp.token(掩码回传)。
import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/charliezhang0216/mr.right/core/guard"
	"github.com/charliezhang0216/mr.right/core/mcp"
)

// mcpClientFromSettings: 未配置 endpoint 返回 nil(调用方诚实报错)。
func (s *Server) mcpClientFromSettings(ctx context.Context) *mcp.Client {
	endpoint := strings.TrimSpace(s.setting(ctx, "mcp.endpoint", ""))
	if endpoint == "" {
		return nil
	}
	return mcp.NewClient(endpoint, s.setting(ctx, "mcp.token", ""))
}

// mcpTools: 工具发现(只读)。
func (s *Server) mcpTools(w http.ResponseWriter, r *http.Request) {
	c := s.mcpClientFromSettings(r.Context())
	if c == nil {
		writeErr(w, 400, "MCP endpoint not configured (settings: mcp.endpoint)")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	tools, err := c.DiscoverTools(ctx)
	if err != nil {
		writeErr(w, 502, "mcp discovery failed: "+err.Error())
		return
	}
	if tools == nil {
		tools = []mcp.Tool{}
	}
	writeJSON(w, 200, map[string]any{"tools": tools})
}

// mcpCall: 经 guard 裁决的工具调用。
func (s *Server) mcpCall(w http.ResponseWriter, r *http.Request) {
	req, err := decode[struct {
		TaskID    string         `json:"task_id"`
		Tool      string         `json:"tool"`
		Arguments map[string]any `json:"arguments"`
	}](r)
	if err != nil || strings.TrimSpace(req.Tool) == "" {
		writeErr(w, 400, "tool is required")
		return
	}
	c := s.mcpClientFromSettings(r.Context())
	if c == nil {
		writeErr(w, 400, "MCP endpoint not configured (settings: mcp.endpoint)")
		return
	}
	// 命令字面量: guard 规则按 "mcp:<tool> <args>" 匹配 —— 用户可以对
	// 特定工具/参数写 deny/approve 规则, 与 bash 命令同一套规则引擎。
	argsJSON, _ := json.Marshal(req.Arguments)
	cmdLiteral := "mcp:" + req.Tool + " " + string(argsJSON)
	d := guard.EvaluateCommand(s.loadRules(r.Context(), "tool_input"), cmdLiteral)
	if d.Action == "deny" {
		s.logActivity(r.Context(), req.TaskID, "", "system", map[string]any{
			"msg": "mcp call denied by guard", "tool": req.Tool, "rule": d.Rule,
		})
		writeErr(w, 403, "denied by guard rule: "+d.Rule)
		return
	}
	if d.Action == "approve" {
		ok, status := s.mcpWaitApproval(r.Context(), req.TaskID, cmdLiteral, d.Rule, d.Message)
		if !ok {
			writeErr(w, 403, "mcp call not approved ("+status+")")
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	// 客户端闸门: 控制面已完成裁决, 这里注入"已裁决"闸门。
	// nil 会 fail-closed(core/mcp 契约), 所以必须显式注入。
	gate := func(tool string, args map[string]any) error { return nil }
	result, err := c.CallTool(ctx, req.Tool, req.Arguments, gate)
	if err != nil {
		writeErr(w, 502, "mcp call failed: "+err.Error())
		return
	}
	s.logActivity(r.Context(), req.TaskID, "", "system", map[string]any{
		"msg": "mcp tool called", "tool": req.Tool, "result_bytes": len(result),
	})
	writeJSON(w, 200, map[string]any{"tool": req.Tool, "result": result})
}

// mcpWaitApproval: 与 bash 同一审批队列(approvals 表), 长轮询 180s。
// 审批记忆同口径: 同任务同规则已有终局决定直接复用。
func (s *Server) mcpWaitApproval(ctx context.Context, taskID, cmd, rule, message string) (bool, string) {
	if s.approvalMemoryOn(ctx) {
		var memStatus string
		err := s.pool.QueryRow(ctx, `
			SELECT status FROM approvals
			WHERE task_id=$1 AND rule_name=$2 AND status IN ('approved','denied')
			ORDER BY coalesce(decided_at, created_at) DESC LIMIT 1`, taskID, rule).Scan(&memStatus)
		if err == nil {
			return memStatus == "approved", memStatus
		}
	}
	var id string
	if err := s.pool.QueryRow(ctx, `
		INSERT INTO approvals(task_id, tool, command, rule_name)
		VALUES($1,'mcp',$2,$3) RETURNING id`, taskID, cmd, rule).Scan(&id); err != nil {
		return false, "error"
	}
	s.logActivity(ctx, taskID, "", "approval_wait", map[string]any{
		"approval_id": id, "command": cmd, "rule": rule, "message": message,
	})
	deadline := time.Now().Add(180 * time.Second)
	for time.Now().Before(deadline) {
		var status string
		_ = s.pool.QueryRow(ctx, `SELECT status FROM approvals WHERE id=$1`, id).Scan(&status)
		if status != "pending" {
			return status == "approved", status
		}
		select {
		case <-ctx.Done():
			return false, "canceled"
		case <-time.After(1 * time.Second):
		}
	}
	_, _ = s.pool.Exec(ctx, `UPDATE approvals SET status='expired' WHERE id=$1 AND status='pending'`, id)
	return false, "expired"
}

// mcpCommandLiteral 供审计/测试: 与 mcpCall 内部构造同口径。
func mcpCommandLiteral(tool string, args map[string]any) string {
	argsJSON, _ := json.Marshal(args)
	return fmt.Sprintf("mcp:%s %s", tool, string(argsJSON))
}