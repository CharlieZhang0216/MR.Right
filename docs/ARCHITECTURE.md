# Architecture and trust boundaries

## Component map

Mr.Right combines application modeling, module-by-dimension planning, intent dispatch, disposable execution, evidence checks and report review. Those mechanisms assist authorized testing; they do not establish production safety, complete coverage or a guaranteed detection rate.

```text
Browser console -> server API / planner -> Docker API -> untrusted runner
                         |                                 |
                         +-> PostgreSQL                    +-> egress proxy
                         +-> LLM API                       |       |
                                                          |       +-> scoped target
                                                          +----------> server relay
```

The runner reaches the server through an egress relay. Server access to Docker and to the LLM service is not governed by the runner's sandbox boundary.

| Existing directory | Responsibility |
|---|---|
| `cmd/server/`, `server/` | API, authentication, planning, sandbox orchestration, evidence processing and reports |
| `cmd/runner/` | Untrusted execution agent inside a disposable container |
| `cmd/egress/` | Scope-aware proxy, control-plane relay and traffic observations |
| `core/` | Shared LLM, guard and scope logic |
| `db/` | Schema source; `server/schema.sql` is the embedded matching copy |
| `web/` | Console and translation resources |
| `sandbox/` | Runner image and tools |
| `range/`, `evals/` | Synthetic target and evaluation fixtures |
| `deploy/` | Compose stack, server image and backup/restore helpers |

These directories stay in place. Documentation organization does not restructure the runtime.

## Trusted and untrusted zones

The LLM, its outputs, target content and runner are untrusted inputs. A runner may hold task credentials, observations and internal API authentication material. Compromise can expose those items or enable misuse of allowed internal interfaces; keeping the provider API key out of the runner is not a claim that compromise leaks nothing.

The server is trusted and high privilege. It stores sensitive configuration and can create containers through the Docker socket; Docker daemon control is effectively host-administrative authority. Container isolation applies to runner containers, not to a compromised server or Docker daemon. PostgreSQL, egress and their operators also belong to the trusted deployment boundary.

In the default topology the runner, range and control networks are internal bridge networks; egress and server also attach to an outward-facing bridge. Runners have the egress proxy as their configured route to targets and the control-plane relay. Task scope checks and DNS-pinned resolution constrain proxy requests. These controls depend on correct container/network configuration and a trusted Docker host; they are not host-compromise protection.

`dev.sh up` rejects existing network-property conflicts instead of mutating networks or moving containers. Compose binds the console to host loopback on port 8790 and does not publish a host PostgreSQL port by default. Remote deployment needs separately managed TLS and access control.

## Credentials and evidence provenance

| Item | Contract and interpretation |
|---|---|
| `InternalToken` | Internal control-plane credential; possession by a runner does not make its assertions independent evidence |
| `EgressToken` | Separate traffic-ingestion credential, different from `InternalToken`, provisioned only to server and egress, not runners |
| `traffic.source=egress` | Traffic admitted through the dedicated egress-authenticated ingestion path; usable as independent-from-runner observation within the trusted server/egress boundary |
| `traffic.source=legacy` | Historical shared-credential provenance; retained as historical data, not independent corroboration or trusted coverage evidence |
| `auth_context` | HMAC digest of observed authentication-header context; comparison distinguishes observed header changes, not actual users, validated sessions or business roles |

The server's traffic-ingestion boundary derives trusted provenance from the separate credential, not a caller-supplied `source` string. Runner assertions cannot become independent observations merely by claiming to be egress. This separation is not an immutable or tamper-proof ledger: the server, egress, database or privileged operator can affect records.

An `auth_context` HMAC is not authentication. The digest does not show that a token is valid, that a user has logged in successfully or that a requested role was exercised. Missing or invalid context remains unknown; an arbitrary claim of a reachable role needs actual usable credentials and appropriate controls, not just a role label.

## Finding and coverage semantics

| Signal | Meaning and limitation |
|---|---|
| Runner `verified` | Runner-side self-check against its observations; not an independent target verdict |
| `corroborated` | Egress-based support for the relevant claim where comparable observations exist; unknown is not a pass |
| `contradicted` | An observed conflict under the implemented comparison rules; no contradiction does not imply confirmation |
| Dimension `tested` | Relevant actual attempts and required comparisons for that dimension, not a secure business outcome |

Evidence checks bind observations to relevant request properties and claims rather than trusting arbitrary finding text. Their granularity depends on visible paths, methods, request/response fields and context; a matching traffic request is not by itself proof that an exploit succeeded. TLS tunnels without decrypted HTTP content cannot establish body-level evidence.

Coverage is dimension-specific. For example, authorization testing needs meaningful authentication-context contrast and a relevant control; tampering needs an actual parsed mutation; action testing needs the declared method to be attempted with the required comparison. A module name, objective keyword, failed or modeling-only intent, or single unrelated request does not establish dimension coverage. Distinguishing observed credentials still does not prove actual role identity.

P0 regressions exercise selected parsing, attribution, coverage, provenance, deduplication, bootstrap and UI contracts. They are not end-to-end production security acceptance, business-safety acceptance or detection-rate acceptance. Authorized synthetic LLM Evals remain separate and subject to nondeterminism, scoring limits, missing observations and human review; CI does not run them.

## Execution coordination and audit surfaces

| Mechanism | Contract and limitation |
|---|---|
| Intent traffic attribution ([ADR-017](adr/0017-intent-traffic-attribution.md)) | Runner bash children carry an authenticated `taskID.intentID` proxy identity; egress reports the intent with each observation and the server accepts it only for intents of the same task. Without explicit identity: one active intent attributes precisely, multiple active intents leave attribution empty rather than guessing. Attribution is an audit aid, not proof of execution binding |
| Operator handoff ([ADR-018](adr/0018-operator-handoff.md)) | `ask_operator` questions wait up to 30 minutes; `skipped`/`expired` are honest downgrades (surface marked not covered, never a fabricated answer). Questions and answers enter the audit chain; the console shows all four states and keeps drafts across refreshes |
| Noise governor ([ADR-019](adr/0019-noise-governor.md)) | Per-task egress throttling with explicit `relaxed` (default, pass-through) / `moderate` / `strict` profiles. Over-limit requests queue with a capped wait and are forwarded with an honest annotation, never dropped. Only 429/503 trigger platform backoff; other 4xx remain test results. `throttle_wait_ms` is platform waiting, not target defense and not `denied` |
| Facts and dispositions console | Per-task tabs expose the fact chain (including invalidated facts), waiting intents with their missing requirements, worker-written not-applicable dispositions with evidence traffic, and platform-derived closures in a separate provenance section. A trace-search tab queries the same process corpus workers use (`search_traces`), showing full match counts versus the displayed window |
| Semantic closure and gap refresh ([ADR-020](adr/0020-fact-semantics-closure.md)) | A surface whose real probes all failed, with no contradicting success traffic, derives closure of mapped attack-surface dimensions; any contradicting 2xx revokes it. Explicit plan/model gaps are filtered at consumption time only when a single established fact line closes them; original declarations stay auditable and invalidation resurrects the gap. Closed ≠ safe |
| Browser evidence ([ADR-021](adr/0021-browser-evidence-channel.md)) | The `browser` worker action renders JavaScript-heavy pages with headless Chromium through the same guard/approval gate as bash and the same recording egress proxy (`--proxy-server`). Screenshots are persisted as server-validated artifacts (PNG magic, size cap, task-scoped reads); upload failure is recorded honestly, never fabricated |
| MCP tool gate ([ADR-022](adr/0022-mcp-tool-gate.md)) | External MCP tool calls become `mcp:<tool> <args>` command literals adjudicated by the same guard rules and the same approvals queue; a nil gate fails closed and a deny means zero upstream requests. Discovery is read-only; unconfigured endpoints return honest errors, not fabricated tool lists |

## Operator steering, budgets and reporting

| Mechanism | Contract and limitation |
|---|---|
| Chat steering (hints) | Operators send natural-language guidance to a running task; planner and workers consume it once per round with an explicit no-scope-expansion declaration. Hints are suggestions, never authorization: scope prechecks, guard and approvals are unchanged. Issuance is audited |
| Pause / drain / resume | Only `running` tasks can pause (CAS); in-flight intents drain to writeback, no new intents dispatch, and resume continues from the watermark without doubling budgets |
| Token budget hard cap | Per-task cumulative input/output caps read from the same `llm_usage` accounting as cost attribution; 0 = unlimited (default, zero regression). Planner exhaustion ends rounds keeping existing findings; worker calls get 429 and the runner degrades honestly |
| LLM recording | Full conversation traces per task with secrets redacted before storage and explicit truncation marks; recording failure logs but never blocks the LLM path. `cached_tokens` are metered separately so cache hits do not distort cost attribution |
| Skills library | Reusable SKILL.md methodologies (front matter name/triggers/phases) matched by objective keywords, injected bounded (≤3, truncated) with a no-scope-expansion declaration; builtin skills can be disabled but not deleted. Matching is keyword-based and target-agnostic |
| Professional report fields | Worker-written CWE/CVSS are format/range-validated, garbage falls back to platform derivation; platform CVSS is a conservative category-based estimate explicitly labeled as an estimate, never a measured score. Executive summaries are plain-language narratives; negative results carry no classification scores |

## Migration and coordinated rollout

The first traffic-source migration marks pre-existing traffic as `legacy` and withdraws old traffic-derived `corroborated`/`contradicted` judgments and their contradiction notes. This does not alter finding narrative/evidence text or runner `verified`, and does not delete historical traffic. A later idempotent migration run must not withdraw new egress-derived judgments again. Consumers must allow unknown corroboration rather than interpreting a reset as a new safety verdict.

Before rollout, preserve a database backup and sensitive deployment configuration, and verify restoration into a fresh `mrr_restore_test_*` database. Server and egress must be deployed as a compatible pair with a distinct `EgressToken`. Old egress images using only the shared internal credential are not a supported source of independent evidence for the updated server. Coordinate running-task handling and secret rotation; changing a file does not automatically update credentials already supplied to containers. Record the migration impact and actual verification without exposing task data.

## Remaining work and known limitations

| Area | Remaining work or limitation |
|---|---|
| Task credentials and approval enforcement | Strengthen task-bound credential issuance and validation, and server-side linkage of precheck/approval to actual execution; current records do not establish that every action was authorized |
| Traffic delivery | Improve reliable reporting, retries, acknowledgement, ordering and loss accounting; a missing record may be transport loss rather than absence of activity |
| Opaque TLS | CONNECT/SOCKS tunnels can hide HTTP requests and responses; do not credit body-level coverage or exploit proof from opaque transport alone |
| Intent attribution | Explicit authenticated attribution is in place ([ADR-017](adr/0017-intent-traffic-attribution.md)); execution-bound binding remains open — task/intent identifiers and a completed intent alone may not prove the request belongs to the intended execution |
| Plaintext CONNECT with bodies | Address parsing and request/response binding for body-bearing plaintext HTTP carried through CONNECT; current visibility/binding must not be treated as complete |
| Independent acceptance | Production hardening and detection distributions require separate authorized validation; P0 passes and a synthetic score do not replace it |

Use [Security](../SECURITY.md) for confidential reports and deployment precautions, and [Release checklist](RELEASE_CHECKLIST.md) for owner decisions and rollout records.
