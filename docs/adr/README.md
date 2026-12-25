# Architecture decision index

The maintained [architecture](../ARCHITECTURE.md) describes the current trust boundaries, components, deployment topology, and limitations. [Getting started](../GETTING_STARTED.md) covers operations; the [release checklist](../RELEASE_CHECKLIST.md) separates code regression gates from production and detection acceptance.

Earlier implementation journals and environment-specific validation narratives have been retained in a local, Git-ignored archive, rather than published as current architectural guarantees. Their removal from the present source tree does not remove Git history. Publication rights and historical samples still require owner review before the repository becomes public.

New architecture decisions should describe the context, decision, alternatives, trust-boundary impact, and verification limits. They must use synthetic examples and must not include credentials, customer reports, or live-instance screenshots.

## Published decisions

| ADR | Decision |
|---|---|
| [ADR-017](0017-intent-traffic-attribution.md) | Intent-level traffic attribution via authenticated proxy identity, with honest empty fallback under parallelism |
| [ADR-018](0018-operator-handoff.md) | Operator handoff (`ask_operator`) with four-state lifecycle and honest timeout/skip downgrades |
| [ADR-019](0019-noise-governor.md) | Data-plane noise governor: explicit per-task profiles, FIFO queueing, 429/503-only backoff, honest throttle annotations |
| [ADR-020](0020-fact-semantics-closure.md) | Fail-closed semantic surface closure and fact-refreshed plan gaps, with provenance and automatic revival |
| [ADR-021](0021-browser-evidence-channel.md) | Headless browser evidence channel sharing the bash guard gate and recording egress, with server-validated screenshot artifacts |
| [ADR-022](0022-mcp-tool-gate.md) | MCP tool calls adjudicated by the same guard rules and approval queue; nil gate fails closed |

Earlier in-code ADR references (ADR-010 … ADR-016) point to implementation journals retained in the local archive described above; the maintained architecture document is the current source of truth for those mechanisms.
