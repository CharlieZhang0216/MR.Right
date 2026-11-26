package server

import (
	"context"

	"github.com/charliezhang0216/mr.right/core/guard"
)

// builtinWriteHTTPRule is the only rule a task-level preauthorization may lift.
const builtinWriteHTTPRule = "[内置] 写类 HTTP 请求"

// preauthorizedWriteApproval reports whether an explicit task-level
// preauthorization turns this decision into allow.
//
// Why this exists: approval.memory only remembers a rule AFTER a human has
// decided it once, so an unattended run always burns its first write on a
// 180s approval wait and then expires. Measured over 3 days: tasks with zero
// human approvals produced 0-2 penetration intents and 0 non-info findings
// (run-C: all 39 matrix cells pending), while tasks approved once reached
// 10-23 findings because memory took over (89/90, 109/110, 149/150 auto).
//
// Scope of the grant is deliberately narrow:
//   - only the builtin write-type HTTP approval rule, never a custom rule;
//   - never a deny, and never an already-allowed decision;
//   - the network boundary is unchanged: egress still defaults to deny-all
//     and only permits hosts inside the task scope, so preauthorization
//     cannot widen the set of reachable targets.
func preauthorizedWriteApproval(preauth bool, action, rule string) bool {
	return preauth && action == "approve" && rule == builtinWriteHTTPRule
}

// taskPreauthWrites reads the explicit per-task grant. A missing task or a
// query failure fails closed (no grant).
func (s *Server) taskPreauthWrites(ctx context.Context, taskID string) bool {
	if taskID == "" {
		return false
	}
	var preauth bool
	if err := s.pool.QueryRow(ctx,
		`SELECT preauth_writes FROM tasks WHERE id=$1`, taskID).Scan(&preauth); err != nil {
		return false
	}
	return preauth
}

// applyPreauthorizedWrite mutates d only when the task granted it, and returns
// whether it did so the caller can log a distinct, auditable decision.
func applyPreauthorizedWrite(d *guard.Decision, preauth bool) bool {
	if d == nil || !preauthorizedWriteApproval(preauth, d.Action, d.Rule) {
		return false
	}
	d.Action = "allow"
	return true
}
