<div align="center">

<img src="docs/brand/logo-mark.svg" width="96" alt="Mr.Right logo"/>

# Mr.Right

**Autonomous Pentest Verification Platform**

An LLM-driven multi-agent system that autonomously plans, executes, and
verifies penetration tests against **authorized targets** — with every action
gated, logged, and evidence-backed.

[![CI](https://github.com/CharlieZhang0216/Mr.Right/actions/workflows/ci.yml/badge.svg)](https://github.com/CharlieZhang0216/Mr.Right/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![Docker](https://img.shields.io/badge/Docker-required-2496ED?logo=docker&logoColor=white)](https://docker.com)

[简体中文](README.zh-CN.md) ·
[Quick Start](#quick-start) ·
[Architecture](#architecture) ·
[Evaluations](#evaluations) ·
[Security Model](#security-model) ·
[Responsible Use](docs/RESPONSIBLE-USE.md)

</div>

---

> ⚠️ **Read this first.** Mr.Right performs *real* attacks — probing,
> exploiting, and verifying vulnerabilities autonomously. It must only be used
> against systems you own or hold **written authorization** to test. Scope is
> enforced at the network layer; out-of-scope traffic is blocked and logged.
> See the [Responsible Use Policy](docs/RESPONSIBLE-USE.md) and
> [SECURITY.md](SECURITY.md).

## What it does

Give Mr.Right an authorized target and an objective. It then runs a closed loop:

```
plan → dispatch intent → execute in sandbox → verify with evidence
  → write back to the knowledge graph → re-plan until coverage closes
```

Unlike vulnerability scanners that pattern-match signatures, Mr.Right's agents
**reason about the application**: they authenticate, enumerate the real attack
surface, chain multi-step business-logic attacks, and only report a finding
when they hold reproducible proof.

### Key capabilities

| | |
|---|---|
| 🧠 **Autonomous planning** | LLM planner dispatches intents driven by attack-surface *coverage* (authn, authz, injection, disclosure, session, file, business logic) — not a fixed checklist |
| 🔬 **Evidence-first findings** | Dual-layer verification: executor self-check (claims must match real command output) + control-plane corroboration (tamper-proof egress log). Hallucinated findings are flagged, never dressed up |
| 🛡️ **Hard security boundary** | Control plane / execution plane split; one-shot Docker sandboxes; egress forced through an ACL proxy on an isolated network; high-risk commands paused for human approval |
| 🕵️ **Full audit trail** | Every tool call, observation, egress request, and approval decision is journaled — replayable and exportable |
| 📄 **Client-ready reports** | One-click export to HTML (print-to-PDF), Markdown, or JSON: executive summary, risk rating, per-finding evidence + remediation, asset inventory, methodology, audit trail. Bilingual (zh/en) |
| 📊 **Regression-ready Evals** | Ground-truth YAML per range + one-command harness (`eval.py --gate`) turns detection rate into an engineering metric with CI-style pass/fail gates |

## Demonstrated results

Evaluated against purpose-built vulnerable ranges (ground truth in
[`evals/`](evals/)):

| Range | Vulnerability focus | Detected | Gate |
|---|---|:---:|:---:|
| `mr-range` (built-in) | Classic: command injection, path traversal, XSS, info disclosure | **6/6** | ✅ |
| `demo-store` | Business logic: IDOR, mass assignment, session fixation, reset-token forgery | **7/8** | ✅ |
| 9 more business ranges* | Race conditions, SSRF, prototype pollution, JWT attacks, upload bypass… | **60/86 fleet-wide (70%)** | ✅ |

\* The `beauty-*` ranges are external demo applications not bundled with this
repository; see [Range Matrix](#range-matrix-optional).

**Zero hallucinated high-risk findings** across 120+ fleet findings — every
high/critical finding is corroborated by the tamper-proof egress log.

## Architecture

```
┌──────────────────────────────────────────────────────────────┐
│  Web Console (zero-build SPA · zh/en · dark/light)           │
│    REST + SSE live activity + JWT                            │
└──────────────────────────┬───────────────────────────────────┘
                           │ :8790
┌──────────────────────────▼───────────────────────────────────┐
│  CONTROL PLANE  (Go single binary · trusted zone)            │
│  ┌──────────┐ ┌────────────┐ ┌────────────┐ ┌────────────┐   │
│  │ planner  │ │ guard      │ │ knowledge  │ │ LLM proxy  │   │
│  │ coverage-│ │ approval   │ │ graph      │ │ (key never │   │
│  │ driven   │ │ gate       │ │ (dual)     │ │  leaves)   │   │
│  └──────────┘ └────────────┘ └────────────┘ └────────────┘   │
│  internal API (X-Internal-Token): claim / precheck /         │
│     approval / writeback / finish / traffic / llm            │
└──────────┬──────────────────────────────────┬────────────────┘
           │ Docker API: one-shot sandboxes   │
┌──────────▼───────────────────┐   ┌──────────▼────────────────┐
│ EXECUTION PLANE (untrusted)  │   │ PostgreSQL (RLS-ready)    │
│  runner container            │   │  tasks/intents/findings/  │
│  · claims intent → LLM loop  │   │  assets/traffic/approvals │
│  · bash via guard precheck   │   └───────────────────────────┘
│  · no DB access, no LLM key  │
│  · egress = only way out ↓   │
└──────────┬───────────────────┘
           │ HTTP(S)_PROXY (physically the only route)
┌──────────▼───────────────────────────┐
│ egress proxy                         │
│  · host ACL (scope allowlist +       │
│    vendor blacklist .gov/.mil/…)     │
│  · full traffic journaling           │
│  · fail-closed                       │
└──────────┬───────────────────────────┘
           │ authorized scope only
┌──────────▼────────────────────┐
│  Target ranges (internal net, │
│  no host port mapping)        │
└───────────────────────────────┘
```

Design invariants (see [ADRs](docs/adr/README.md)):

1. **The control plane never executes attack commands.** LLM-driven bash runs
   exclusively inside one-shot sandboxes (ADR-001).
2. **Egress is enforced by network topology, not by asking nicely.** Sandboxes
   and ranges live on separate Docker networks; the egress proxy is the only
   bridge. `curl --noproxy` fails physically (ADR-004).
3. **The execution plane holds no crown jewels.** No DB access, no LLM keys —
   a compromised sandbox leaks nothing (ADR-001).
4. **Findings must survive two independent checks** before being trusted:
   executor self-check against real output (ADR-008) and control-plane
   corroboration against the traffic journal (ADR-009).
5. **Policy is data.** Intercept rules live in the DB and are configurable,
   except vendor-baseline deny rules (`.gov`, `.mil`, destructive commands)
   which cannot be disabled by any tenant.

## Quick Start

### Prerequisites

- Docker (OrbStack / Docker Desktop / Engine) with compose v2
- Go 1.26+
- An OpenAI-compatible LLM API key (any provider)

### Run

```bash
git clone https://github.com/CharlieZhang0216/Mr.Right.git
cd Mr.Right
./dev.sh up
```

This builds the sandbox + range images, starts PostgreSQL / range / egress
proxy in containers, and runs the control plane on the host.

| Service | Where |
|---|---|
| Console | http://localhost:8790 |
| PostgreSQL | 127.0.0.1:5434 (dev default creds; override `MRRIGHT_PG_PASSWORD`) |
| egress proxy | container `mr-egress`, internal network only |

### First run

1. Open the console → **Initialize admin** (set your own password)
2. **Settings** → configure the LLM (base URL / model / API key — stored only
   in the control plane; runners call the LLM through an internal proxy and
   never see the key)
3. **Tasks → New task**:
   - Scope: `mr-range` (the built-in demo target)
   - Objective: e.g. *"Find high-severity vulnerabilities in this web app and
     provide reproducible evidence."*
4. Watch the **live activity stream**: the planner dispatches intents, sandbox
   workers execute tools, findings flow back into the knowledge graph
5. High-risk commands land in **Approvals** — allow or deny them (once per
   rule per task; configurable in Settings)
6. When the task finishes, **Export report** (HTML → print to PDF, Markdown,
   or JSON)

### Built-in demo range

`range/vulnapp` is a small Go web app with 6 planted vulnerabilities
(`answer.yaml` is the ground truth): OS command injection, weak credentials +
DB leak, exposed backup file, path traversal, internal info disclosure,
reflected XSS. It exists purely for local evaluation.

### Range Matrix (optional)

The compose file ships an optional `ranges` profile with 10 realistic
business-logic targets (`beauty-*`: retail, CRM, POS, OMS, WMS, mall, supply
chain, marketing, traceability, training — 86 planted vulnerabilities in
total). These are separate demo applications and are **not bundled**; build
your own images named `mrright-beauty-<name>:latest` (a 10-line
`node:22-alpine` Dockerfile each), then:

```bash
./dev.sh up ranges
```

Ground truth for them lives in [`evals/*.yaml`](evals/) (see below).

## Evaluations

Detection rate is a regression-tested engineering metric:

```bash
export MRRIGHT_PASS=<your-admin-password>
python3 scripts/eval.py all --gate    # run every range, fail on regression
python3 scripts/eval.py mr-range      # single range
python3 scripts/eval.py --score-only <task-id> mr-range   # re-score a run
```

`evals/<range>.yaml` defines the planted vulnerabilities, match signatures,
and a pass gate. `--gate` exits non-zero when a run falls below the gate or
produces traffic-uncorroborated high-risk findings.

Current gates: `mr-range ≥ 5/6` (measured 6/6), `demo-store ≥ 6/8`
(measured 7/8). Fleet report: [`docs/FLEET-EVAL-REPORT.md`](docs/FLEET-EVAL-REPORT.md).

## Console & Reports

The console is a zero-build single-page app (design tokens, inline SVG icon
system, dark/light themes, one-click **zh/EN switch**, responsive layout,
`scripts/test_ui.py` browser-tested 39/39).

Task detail view: Overview · Live activity (SSE) · Findings (drawer with
evidence + confidence badges + confirm/false-positive workflow) · Assets ·
Traffic journal · Approvals · Intents.

Reports are generated server-side
(`GET /api/tasks/{id}/report?format=html|md|json&lang=zh|en`) following the
structure of professional pentest deliverables — cover metadata, executive
summary with risk rating, findings table, per-finding detail with evidence
and remediation guidance, asset inventory, methodology, traffic & approval
audit trail, disclaimer. The HTML version is A4 print-ready.

## Project layout

```
cmd/server/     control plane entry (API + console + planner + sandbox orchestration)
cmd/runner/     execution-plane agent (runs inside sandboxes)
cmd/egress/     mandatory egress proxy (ACL + journaling)
core/llm/       OpenAI-compatible provider (retry, JSON extraction)
core/guard/     intercept rule engine (command & host planes)
server/         control plane: auth, routes, SSE, planner, sandbox, internal API, reports
db/schema.sql   idempotent schema (restart = migrate) + RLS policies + seed rules
web/            console SPA (index.html + i18n.js + favicon)
sandbox/        sandbox image (runner + egress + tools, non-root)
range/vulnapp/  built-in demo range + answer.yaml
evals/          ground truth + evaluation harness
deploy/compose/ local infrastructure orchestration
docs/           ADRs, eval reports, brand assets, policies
```

## Security model

Threat model in one line: **the LLM is an untrusted employee with root in a
disposable room, no phone, and a guarded door.**

- Sandboxes: one-shot (`--rm`), non-root, resource-limited (CPU/RAM/PIDs)
- Network: runner-net ↔ range-net are disjoint; the egress proxy is the only
  path (internal network, no NAT to the outside world)
- ACL: scope allowlist + non-disableable vendor blacklist; fail-closed
- Approval gate: destructive / write / brute-force class commands pause for
  human decision; approval memory is per-task, per-rule, auditable, and can
  be switched off (`approval.memory=off`)
- Evidence: findings carry the actual command output; high/critical claims
  are cross-checked against it (executor) and against the egress journal
  (control plane)
- Secrets: LLM keys never leave the control plane; internal API token is
  generated per deployment and lives outside the repo

See [`docs/RESPONSIBLE-USE.md`](docs/RESPONSIBLE-USE.md) for the user-side
obligations and red lines.

## Documentation

- [Architecture Decision Records](docs/adr/README.md) — ADR-001…011
- [Fleet evaluation report](docs/FLEET-EVAL-REPORT.md) — 11 ranges, 86 vulns, capability matrix
- [Phase reports](docs/) — PHASE0-E2E / PHASE1 / PHASE2 / PHASE3
- [Responsible Use Policy](docs/RESPONSIBLE-USE.md) · [Terms of Use](docs/EULA.md) · [SECURITY.md](SECURITY.md)
- [Brand guidelines](docs/brand/BRAND.html)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Development environment: `./dev.sh up`;
run `go vet ./...`, `python3 scripts/check_i18n.py`, and the eval gate before
opening a PR.

## License

Apache License 2.0 — see [LICENSE](LICENSE).

**Trademark note:** the license does not grant rights to the "Mr.Right" name
or logo; see Apache-2.0 §6.

---

<div align="center">

**Autonomy is the feature. Control is the product.**

Built for security teams who want machine-scale testing
without giving up auditability.

</div>
