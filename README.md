<div align="center">

<img src="docs/brand/logo-mark.svg" width="96" alt="Mr.Right logo"/>

# Mr.Right

**Experimental platform for authorized security testing**

[简体中文](README.zh-CN.md) · [Documentation](docs/README.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

</div>

## Purpose

Mr.Right is an LLM-assisted platform for planning tests, dispatching work to disposable runners, checking observations, and reviewing findings. Use it only on systems you own or have written authorization to test, within an agreed scope and budget.

This is experimental software, not a production security assurance service. A finding, report, or coverage label needs human review; absence of findings does not establish that a target is safe.

## Capabilities and boundaries

| Area | Current capability |
|---|---|
| Planning | Application modeling and module-by-dimension test planning; fact-driven intent chains with evidence-backed applicability closures; reusable SKILL.md methodology library; operator chat steering (suggestions, never scope expansion) |
| Execution | Containerized runners, task-scoped egress checks, command prechecks and approval records; operator handoff for credentials/MFA/scope questions; optional per-task noise profiles; pause/drain/resume; per-task token budget hard caps; optional external MCP tools under the same guard and approval gate |
| Evidence | Runner self-checks and separate egress-derived corroboration with intent-level traffic attribution, subject to visibility and attribution limits; headless-browser rendering of JavaScript surfaces with persisted screenshot artifacts through the same gates |
| LLM integration | OpenAI-compatible and Anthropic native protocols per profile with mixed-chain failover; full conversation recording with secret redaction; separate cached-token metering for honest cost attribution |
| Review | Bilingual console (facts/dispositions audit, process-trace search, LLM records, skills library included) and HTML, Markdown, and JSON reports with plain-language executive summaries, validated CWE/CVSS fields (platform scores labeled as estimates) and evidence appendices |

Runners are untrusted. The server and its Docker socket are trusted, high-privilege components. Existing controls do not guarantee that every command obeys approval, every event is delivered, or a compromised runner cannot disclose task data. See the maintained [architecture and limitations](docs/ARCHITECTURE.md).

## Quick start

Use a local checkout with Docker Compose v2, Bash, Python 3, and curl. Local development and regression tests additionally use Go 1.26.11 or newer and Node.js 22. Startup itself does not require an LLM key; executing LLM-driven tests requires configuration and incurs provider fees.

Run from the repository root:

```bash
./dev.sh up
# Optional: also start the synthetic mr-range target, without creating a test task.
./dev.sh up --demo
```

The console defaults to http://localhost:8790, bound to loopback. PostgreSQL has no default host port. `./dev.sh down` stops services without an explicit remove operation; normal runtime cleanup of disposable runners may still apply.

Use [Getting started](docs/GETTING_STARTED.md) for admin setup, secret handling, backup/restore contracts, and optional evaluation. Starting the demo is not authorization to test other targets and does not automatically execute attacks.

## Validation status

P0 code regressions check specific implementation contracts. Passing them is **not production security acceptance or detection-rate acceptance**. LLM Evals are separate, authorized, paid runs against the explicitly selected synthetic `mr-range` target; CI does not run them. Missing Evals must not be presented as detection acceptance.

## Documentation and contribution

The [documentation index](docs/README.md) links the maintained operating guide, architecture, release checklist, and policies. Runtime directories remain in place. See [CONTRIBUTING.md](CONTRIBUTING.md) for no-secret PR checks and isolated database tests, and [SECURITY.md](SECURITY.md) for confidential reporting guidance.

## License

The existing [Apache License 2.0](LICENSE) remains unchanged. Community acceptable-use guidance and trademarks do not add restrictions to the code license. Apache-2.0 §6 does not generally grant rights to the Mr.Right name or logo.
