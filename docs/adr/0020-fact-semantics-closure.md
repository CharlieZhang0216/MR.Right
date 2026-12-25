# ADR-020: Semantic surface closure and fact-refreshed gaps

## Context

Two coverage defects observed on live synthetic tasks:

1. A worker closes `surface:/api/payment` with real 404 evidence, but the `payment-state` attack-surface dimension keeps an open gap forever — the done-gate and extension rounds chase a surface the target does not expose.
2. The modeler's early explicit gap ("No authenticated admin session obtained") stays in the terminal partial-coverage text even after the fact chain establishes an admin session — stale declarations pollute the final verdict and block completion.

Both fixes must be reusable mechanisms, not per-target patches, and must not become a backdoor around the coverage gate.

## Decision

Deterministic, fail-closed semantics on the server (zero LLM):

- **Semantic derivation** (`surfaceSemanticMap`): a fixed word-form table maps surface path tokens to attack-surface dimensions (payment/pay/checkout/billing/recharge/withdraw/refund → `payment-state`; auth/login/signin → `authentication`+`session-security`; session → `session-security`; upload/attachment/avatar → `upload-content`; debug/env/backup → `info-disclosure`; admin → `privilege-escalation`). A dimension is derived-closed only when (a) every real traffic request on that surface (including subpaths) failed — zero traffic never qualifies — and (b) no dimension-keyword-matching request succeeded anywhere in the task. Any contradicting 2xx revokes the derivation and restores the gap.
- Derived closures carry a `derived from <surface>: …` provenance prefix, are listed separately from worker-written dispositions in the API (`derived` array), the console (separate section with a "closed ≠ safe" note) and reports (`⊘` rows with an explicit note).
- **Fact-refreshed gaps** (`gapResolvedByFacts`): an explicit plan/model gap is filtered at consumption time only when a single established fact line contains negation-compatible role wording and session semantics together (e.g. an established `session.admin` fact closes "no authenticated admin session"). Cross-line endorsement is forbidden. Original declarations (`p.Gaps`, `m.Gaps`) are preserved for audit; situation text separates open vs resolved gaps; invalidating the fact resurrects the gap automatically.

## Alternatives considered

- Let the LLM judge whether a gap is resolved: nondeterministic and injectable by target content.
- Delete stale gaps from the stored plan: destroys the audit trail and cannot resurrect on invalidation.
- Close dimensions on any 404: a single failed probe is not absence of the feature; the all-failed + no-contradiction double gate is required.

## Trust-boundary impact

Derivation reads only real egress traffic, never worker assertions. Closing a dimension is an applicability judgment, not a safety verdict; reports and console state this explicitly. Machine adjudication never touches human finding `status`.

## Verification limits

Offline contracts cover the word-form map, fail-closed traffic gates and per-line gap resolution; isolated PostgreSQL contracts cover derivation, revocation on contradicting traffic, consumption-side filtering with original preservation, and resurrection after invalidation. These contracts do not establish detection rates on arbitrary targets.
