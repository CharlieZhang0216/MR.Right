# ADR-017: Intent-level traffic attribution

## Context

Coverage matrices and report evidence are computed per intent. Before this decision, traffic rows carried only a task identity. The server guessed the owning intent from a time window ("most recently started"), which under parallel workers attributed all traffic to one intent and left the other with zero observations (observed on a synthetic two-worker task). A distorted matrix feeds the done-gate and extension rounds, so the guess was not a cosmetic problem.

## Decision

Attribution is explicit and authenticated, with an honest fallback:

1. The runner injects an intent-scoped proxy identity `taskID.intentID:token` into every bash child process (HTTP proxy, SOCKS5, and a per-intent proxychains config). The intent suffix never widens authorization: scope ACL still resolves by `taskID` only.
2. Egress parses the suffix from the authenticated proxy credential and reports `intent_id` with each traffic observation. Unauthenticated requests keep the existing 407/deny path.
3. The server accepts an explicit `intent_id` only if that intent exists and belongs to the same task. Forged or cross-task IDs are rejected for attribution; the traffic row itself is still stored.
4. Without an explicit identity, a task with exactly one active intent attributes precisely; a task with multiple active intents leaves `intent_id` empty. Empty attribution falls back to task-level endpoint matching in reports — it is not silently guessed.

## Alternatives considered

- Keep the time-window heuristic and widen the window: still wrong under parallelism, and hides the ambiguity.
- Attribute by source port or container: runners share one disposable container per task in the current topology, so transport identity cannot separate intents.

## Trust-boundary impact

The proxy credential remains the only attribution authority; a runner cannot attribute traffic to another task's intent. Attribution is an audit aid, not proof that a request executed the intended test step — execution-bound binding remains listed under known limitations.

## Verification limits

Offline contracts cover identity parsing and env injection; isolated PostgreSQL contracts cover explicit acceptance, forged-ID rejection, single-intent fallback and multi-intent honest emptiness. These are code contracts, not end-to-end detection acceptance.
