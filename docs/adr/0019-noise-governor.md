# ADR-019: Noise governor (data-plane throttling)

## Context

Unthrottled probing can trip target rate limits or WAFs and destroy the test session. Throttling must be a platform constraint, not a silent rewrite of target behavior, and must not change default behavior for existing targets.

## Decision

Three explicit profiles enforced in the egress data plane, after scope ACL and before dial:

- `relaxed` (default): pass-through, zero regression. Unknown or empty profile names fail safe to relaxed; invalid names are rejected with 400 at the control plane when explicitly set.
- `moderate`: 60 rpm, concurrency 10; `strict`: 20 rpm, concurrency 3. Both use a 429/503 backoff ladder of 5s/30s/120s.
- Over-limit requests queue on a FIFO semaphore with a minimum send interval; queue wait is capped (60s) and a request that cannot be admitted in time is forwarded with an honest annotation — never silently dropped.
- Only 429/503 trigger platform backoff. Other 4xx (403/404) are target defense signals and part of the test result; the platform does not back off on the target's behalf.
- Wait time is recorded as `throttle_wait_ms` on the traffic row and shown in the console as platform throttling, explicitly not target defense and not `denied`.

## Alternatives considered

- Client-side sleeps in the runner: bypassable by any tool the worker runs, and invisible to audit.
- Global rate limit across tasks: couples unrelated authorized targets; limits are per task.

## Trust-boundary impact

The governor never alters unauthenticated-request semantics and never fabricates responses. It is parameterized (profile/rate/concurrency/backoff), with no target-specific special cases.

## Verification limits

Offline egress contracts cover profile parsing, FIFO ordering, backoff ladder and annotation; isolated PostgreSQL contracts cover profile validation and throttle-wait persistence; frontend contracts cover the honest labeling. Throughput behavior under real target load is not established by these contracts.
