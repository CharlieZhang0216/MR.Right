# ADR-022: MCP tool calls adjudicated by the same guard rules and approval queue

## Context

External MCP (Model Context Protocol) tool servers extend the platform's reach, but an external tool channel is exactly where an approval bypass would hide: a worker (or operator) could invoke a destructive remote tool while every local command is gated. The integration must add capability without adding a privilege path.

## Decision

- A minimal streamable-HTTP JSON-RPC client (`core/mcp`): `initialize` → `notifications/initialized` → `tools/list` for discovery (read-only, never executes a tool); `tools/call` for invocation. Responses accept both plain JSON and SSE `data:` frames; RPC errors, garbage bodies and oversized responses fail honestly. Bearer auth and a bounded HTTP timeout are enforced.
- **`CallTool` is fail-closed without a gate**: a nil gate is an error, not a free pass. A rejecting gate means the HTTP request is never sent.
- The control plane converts each call into the command literal `mcp:<tool> <argsJSON>` and runs it through the **same `guard.EvaluateCommand` engine** as shell commands: deny rules return 403 before any request; approve rules enter the **same approvals queue** (bounded wait, expiry recorded). Only after adjudication passes is the injected gate released and the call made.
- Discovery endpoint is explicit settings (`mcp.endpoint`, `mcp.token`); unconfigured means an honest 400, never a fabricated tool list. The console states the boundary in plain text: MCP is not a backdoor around approvals. Tool names/descriptions from the remote server are escaped before rendering.

## Alternatives considered

- Trust the MCP server's own permission model: the platform cannot audit a third party's enforcement, and workers must not be able to reach tools the operator denied locally.
- A separate MCP approval flow: two queues means two chances to miss a decision; reusing the existing approvals table keeps one audit surface.
- Auto-allow "read-only" tools by name: tool names are remote-controlled strings; classification by name is injectable.

## Trust-boundary impact

Every remote tool invocation is attributable (activity log), adjudicated (guard literal) and, when required, human-approved (shared queue). Discovery is read-only. No scope expansion: MCP configuration is operator settings, not worker-writable.

## Verification limits

Client contracts cover the discovery sequence, gate rejection with zero requests, nil-gate fail-closed, RPC/SSE/garbage handling and auth/timeout. Isolated PostgreSQL contracts cover unconfigured honesty, read-only discovery, deny-rule interception with zero upstream calls, approved passthrough and validation errors. Frontend contracts lock the boundary statement, settings whitelist behavior and XSS escaping. These contracts do not vouch for any third-party MCP server's behavior.