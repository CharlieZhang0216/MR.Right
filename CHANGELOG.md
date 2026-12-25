# Changelog

This file records reviewed changes, not inferred release dates or acceptance results. No historical release narrative has been reconstructed.

## Unreleased

### Execution coordination (intent attribution, operator handoff, noise governor)

Traffic now carries intent-level attribution from an authenticated proxy identity (`taskID.intentID`) injected into runner bash children; the server accepts an explicit intent only when it belongs to the same task, attributes precisely under a single active intent, and leaves attribution honestly empty under parallelism instead of guessing (ADR-017). `ask_operator` gives workers a free-text question channel with a 30-minute window; skip/expiry are honest downgrades (surface not covered, never a fabricated answer), and questions/answers enter the audit chain (ADR-018). A per-task noise governor enforces explicit `relaxed` (default, zero regression) / `moderate` / `strict` egress profiles with FIFO queueing, capped waits, 429/503-only backoff and honest `throttle_wait_ms` annotations (ADR-019).

### Coverage semantics (semantic closure, fact-refreshed gaps)

A surface whose real probes all failed, with no contradicting success traffic anywhere in the task, derives closure of mapped attack-surface dimensions via a fixed word-form table; any contradicting 2xx revokes the derivation and restores the gap. Derived closures keep `derived from …` provenance and are listed separately from worker-written dispositions in the API, console and reports, with an explicit "closed ≠ safe" note. Explicit plan/model gaps are filtered at consumption time only when a single established fact line closes them; original declarations remain auditable and fact invalidation resurrects the gap (ADR-020). These are deterministic server-side mechanisms with no LLM judgment and no target-specific cases.

### Console audit surfaces

New per-task tabs: facts & dispositions (fact chain including invalidated facts, waiting intents with missing requirements, evidence-backed dispositions, separate derived-closure section) and trace search (same corpus as workers' `search_traces`, full match count versus displayed window, drafts preserved across refreshes). All worker-controlled text is escaped; frontend contracts and the i18n coverage gate cover the new surfaces.

### Documentation

The English and Simplified Chinese READMEs now describe an experimental platform for authorized testing and link maintained operating, architecture and release guides. Contributor and security reporting guidance distinguish no-secret code regressions from optional isolated PostgreSQL tests and paid synthetic LLM Evals. Issue and pull request templates request redacted, reproducible information without soliciting sensitive public evidence.

### Non-destructive operational tooling

`dev.sh down` stops Compose services and inspected built-in runners rather than stopping arbitrary name-prefix matches. Credential initialization captures validated values without reopening their paths; only `up` creates missing distinct `0600` secrets. Existing network-property conflicts fail closed without automatic mutation. Compose defaults to loopback console access and no host PostgreSQL port. Backup publication refuses overwrite and preserves older archives; restore requires an explicit archive and a fresh `mrr_restore_test_*` database, without a production default or existing-database overwrite. Runnable mock suites exercise these contracts.

Custom evaluation generation validates identifiers and ports, quotes YAML strings, refuses existing files and symlinks, and creates private local manifests. UI captures use ignored local artifact directories. Neither workflow authorizes publication of captured accounts or task material.

### Build and dependency checks

The Go minimum and server, runner and synthetic-range build bases are updated to 1.26.11. Module download and range initialization fail rather than swallowing errors. CI adds fixed-version `govulncheck`, race and isolated PostgreSQL checks, frontend regressions, operational mocks, document hygiene and current-snapshot secret scanning. A patched version declaration alone does not establish a vulnerability-free binary; record actual toolchain and scan results for each build. Full-history secret scanning remains a separate manual release gate.

### Evidence compatibility notice

The first traffic-source migration withdraws old traffic-derived `corroborated` and `contradicted` judgments while preserving finding text and runner `verified`. Legacy traffic remains historical data, not independent corroboration. Back up before migration and deploy compatible server and egress images together with their separate traffic credential. See [Architecture](docs/ARCHITECTURE.md).

### Verification and publication status

P0 code regression success is not production security or detection-rate acceptance. This documentation update does not claim that LLM Evals, an attack test, a restore drill or a deployment has been run. CI does not run LLM Evals. Publication of historical samples, business reports and screenshots remains subject to owner authorization; hiding material in the current tree does not clear Git history. The existing Apache-2.0 license is unchanged.
