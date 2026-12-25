# ADR-018: Operator handoff (ask_operator)

## Context

Workers hit inputs they cannot obtain themselves: credentials, one-time codes, MFA steps, scope decisions. Approvals answer "allow/deny this action"; they cannot carry free-text answers. Without a question channel the worker either stalls silently or fabricates an answer, and a fabricated answer poisons every downstream observation.

## Decision

A free-text question channel with honest terminal states:

- Runner action `ask_operator` posts the question (`POST /api/internal/ask`), which returns `pending` immediately; the runner long-polls `POST /api/internal/ask/wait` in capped 30-second rounds instead of holding one connection.
- The operator answers, or explicitly skips, from the console (global queue and per-task tab). Answers are relayed verbatim to the worker.
- Total wait window is 30 minutes from the question; after that the question becomes `expired`. `skipped` and `expired` are downgrades, not answers: the worker marks the surface inconclusive/not covered and never fabricates a reply.
- Questions, answers, skips and expiries are written to the activity/audit chain; human input is part of the authorization record.
- The console renders four distinct states (`pending`/`answered`/`skipped`/`expired`); terminal states show the verbatim answer or downgrade note and never offer an answer box. Half-typed drafts survive re-render.

## Alternatives considered

- Reuse approvals with a text field: conflates action authorization with information supply and loses the distinct timeout semantics.
- Let the LLM guess credentials: unacceptable — fabricated inputs invalidate evidence and can lock accounts.

## Trust-boundary impact

Answers are operator-supplied secrets; they travel the authenticated internal relay and are stored like other task-sensitive material. The question text is worker-controlled and is escaped at every console sink (contract-tested).

## Verification limits

Offline runner contracts, server API contracts and frontend contracts cover the state machine and XSS handling. A live end-to-end run against the synthetic range is recorded separately in the changelog; contract passes are not production acceptance.
