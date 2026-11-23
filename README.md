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
Phase A: model the application (read-only business reconnaissance)
Phase B: compile a test plan (module × dimension matrix, derived round budget)
Phase C: plan → dispatch intent → execute in sandbox → verify with evidence
  → write back to the knowledge graph → re-plan until coverage closes
```

Unlike vulnerability scanners that pattern-match signatures, Mr.Right's agents
**reason about the application**: they authenticate, enumerate the real attack
surface, chain multi-step business-logic attacks, and only report a finding
when they hold reproducible proof.

### Key capabilities

| | |
|---|---|
| 🧠 **App-model-driven planning** | A read-only modeling phase maps the target's business (entities, roles, flows/state machines, modules) first; the test plan and round budget are *compiled from that model* (module × dimension matrix), then the planner dispatches intents against untested cells — not a fixed checklist, not abstract keyword coverage (ADR-016) |
| 🔬 **Evidence-first findings** | Dual-layer verification: executor self-check (claims must match real command output) + control-plane corroboration (tamper-proof egress log). Hallucinated findings are flagged, never dressed up |
| 🛡️ **Hard security boundary** | Control plane / execution plane split; one-shot Docker sandboxes; egress forced through an ACL proxy on an isolated network; high-risk commands paused for human approval |
| 🕵️ **Full audit trail** | Every tool call, observation, egress request, and approval decision is journaled — replayable and exportable |
| 📄 **Client-ready reports** | One-click export to HTML (print-to-PDF), Markdown, or JSON: executive summary, risk rating, per-finding evidence + remediation, asset inventory, methodology, audit trail. Bilingual (zh/en) |
| 📊 **Regression-ready Evals** | Ground-truth YAML per range + one-command harness (`eval.py --gate`) turns detection rate into an engineering metric with CI-style pass/fail gates |

## Architecture

```
┌──────────────────────────────────────────────────────────────┐
│  Web Console (zero-build SPA · zh/en · dark/light)           │
│    REST + SSE live activity + JWT                            │
└──────────────────────────┬───────────────────────────────────┘
                           │ :8790
┌──────────────────────────▼───────────────────────────────────┐
│  CONTROL PLANE  (Go binary in container · trusted zone)      │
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
           │ HTTP(S)_PROXY / SOCKS5 / control-plane relay
           │ (internal net, no NAT — physically the only route)
┌──────────▼───────────────────────────┐
│ egress proxy                         │
│  · fail-closed per-task scope        │
│    allowlist (domain/IP/CIDR,        │
│    DNS-pinned) + vendor blacklist    │
│    (.gov/.mil/… non-disableable)     │
│  · HTTP + CONNECT + SOCKS5/4a +      │
│    relay(:8792) · full journaling    │
└──────────┬───────────────────────────┘
           │ authorized scope only
┌──────────▼────────────────────┐
│  Targets: your authorized     │
│  systems (internal net or     │
│  public IP/domain, written-   │
│  authz gated) · optional demo │
└───────────────────────────────┘
```

Design invariants (see [ADRs](docs/adr/README.md)):

1. **The control plane never executes attack commands.** LLM-driven bash runs
   exclusively inside one-shot sandboxes (ADR-001).
2. **Egress is enforced by network topology, not by asking nicely.** Sandboxes
   live on internal Docker networks with no NAT; the egress proxy is the only
   way out. `curl --noproxy` fails physically (ADR-004/012).
3. **Egress is fail-closed.** By default everything is denied; only hosts
   matching the running task's scope allowlist (domain/IP/CIDR, DNS-pinned)
   are let through, and every out-of-scope attempt is logged (ADR-012).
4. **The execution plane holds no crown jewels.** No DB access, no LLM keys —
   a compromised sandbox leaks nothing (ADR-001).
5. **Findings must survive two independent checks** before being trusted:
   executor self-check against real output (ADR-008) and control-plane
   corroboration against the traffic journal (ADR-009).
6. **External targets require written authorization.** Tasks targeting public
   IPs/domains enforce an explicit acknowledgement, stored and audited (ADR-012).
7. **Policy is data.** Intercept rules live in the DB and are configurable,
   except vendor-baseline deny rules (`.gov`, `.mil`, destructive commands)
   which cannot be disabled by any tenant.

## Quick Start

### Prerequisites

- Docker (OrbStack / Docker Desktop / Engine) with compose v2
- An OpenAI-compatible LLM API key (any provider)
- Go 1.26+ only if you develop / run unit tests (the stack itself builds in
  containers — no host toolchain needed)

### Run

```bash
git clone https://github.com/CharlieZhang0216/Mr.Right.git
cd Mr.Right
./dev.sh up
```

This builds the images and starts the **core stack in containers** — control
plane, PostgreSQL, egress proxy, and a daily DB backup sidecar. Every service
runs with `restart: unless-stopped` and health checks; the control plane
recovers orphaned tasks/approvals on restart and resumes scans from the round
watermark (ADR-015b/c/d).

The demo range is **optional** (the engine has zero dependency on it — any
authorized target works). Start it only when you want the demo or the
detection-rate regression gate:

```bash
./dev.sh up --demo     # core stack + mr-range demo target
```

| Service | Where |
|---|---|
| Console | http://localhost:8790 (loopback-only by default) |
| Control plane | container `mrright-server` (health-checked, auto-restart) |
| PostgreSQL | 127.0.0.1:5434 (dev default creds; override `MRRIGHT_PG_PASSWORD`) |
| egress proxy | container `mr-egress`, internal network only |
| DB backups | container `mrright-backup` → `./backups/` (daily `pg_dump`, 14 kept) |

Logs: `docker logs mrright-server` (or `./dev.sh logs`), `docker logs mr-egress`.

The control plane holds your LLM key and JWT signing key, so it binds to
`127.0.0.1` by default. For remote access set `MRRIGHT_LISTEN_ADDR` and put
TLS + authentication in front of it — see [SECURITY.md](SECURITY.md).

**Restore drill:** `docker exec mrright-backup sh /restore.sh <backup-file>
<target-db>` restores into a separate database and prints row counts for
verification — never restore over the live DB without a drill first.

### First run

1. Open the console → **Initialize admin** (set your own password)
2. **Settings** → configure the LLM (base URL / model / API key — stored only
   in the control plane; runners call the LLM through an internal proxy and
   never see the key)
3. **Tasks → New task**:
   - Scope: your authorized target (or `mr-range` if you started with `--demo`)
   - Objective: e.g. *"Find high-severity vulnerabilities in this web app and
     provide reproducible evidence."*
4. Watch the **live activity stream**: the planner dispatches intents, sandbox
   workers execute tools, findings flow back into the knowledge graph
5. High-risk commands land in **Approvals** — allow or deny them (once per
   rule per task; configurable in Settings)
6. When the task finishes, **Export report** (HTML → print to PDF, Markdown,
   or JSON)

### Optional demo range

`range/vulnapp` is a small Go web app with 6 planted vulnerabilities
(`answer.yaml` is the ground truth): OS command injection, weak credentials +
DB leak, exposed backup file, path traversal, internal info disclosure,
reflected XSS. It exists purely for local evaluation and the regression gate;
it is not part of the default deployment (`./dev.sh up --demo` to enable).

### Testing real-world targets (authorized)

Mr.Right is not limited to the demo range — any system you are authorized to
test works. Create a task with the target in scope (public IP, domain,
`host:port`, or CIDR):

1. **Scope is enforced physically.** Sandboxes run on an internal Docker
   network with no NAT; the egress proxy is the only route out. The proxy is
   **fail-closed**: every request must match the running task's scope
   allowlist, everything else is denied and logged. `--noproxy` cannot bypass
   it — direct connections fail at the network layer.
2. **Written authorization is mandatory.** Tasks with external targets
   require an explicit acknowledgement in the console (enforced again by the
   server); the assertion timestamp and your authorization reference are
   stored with the task and appear in the audit trail.
3. **Port scanning works too.** nmap runs through the same enforced path via
   proxychains → egress SOCKS5 (TCP connect scans `-sT`; raw-socket scans are
   impossible in sandboxes by design). Every tunnel connection is
   scope-checked and journaled.
4. **Hard exclusions always apply.** Vendor-baseline deny rules
   (`.gov`, `.mil`, `.edu`, destructive commands) cannot be disabled.

Scope entries: domain (subdomains included), IP, `IP:port`, CIDR. Domain
resolution is pinned at the proxy (DNS-rebinding safe).

## Evaluations

Detection quality is a regression-testable engineering metric, not a demo
claim. The harness ships with the repo:

```bash
./dev.sh up --demo                    # the eval gate needs the demo range
export MRRIGHT_PASS=<your-admin-password>
python3 scripts/eval.py all --gate    # run every range, fail on regression
python3 scripts/eval.py mr-range      # single range
python3 scripts/eval.py --score-only <task-id> mr-range   # re-score a run
```

`evals/<range>.yaml` defines the planted vulnerabilities, match signatures,
and a pass gate. `--gate` exits non-zero when a run falls below the gate or
produces traffic-uncorroborated high-risk findings. Define your own ground
truth files for any target you control and wire the gate into CI.

## Console & Reports

The console is a zero-build single-page app (design tokens, inline SVG icon
system, dark/light themes, one-click **zh/EN switch**, responsive layout,
browser-tested via `scripts/test_ui.py`).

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
docs/           ADRs, brand assets, policies
```

## Security model

Threat model in one line: **the LLM is an untrusted employee with root in a
disposable room, no phone, and a guarded door.**

- Sandboxes: one-shot (`--rm`), non-root, resource-limited (CPU/RAM/PIDs)
- Network: sandboxes live on internal Docker networks (no NAT); the egress
  proxy is physically the only way out — bypass attempts fail at link layer
- ACL: **fail-closed** per-task scope allowlist (domain/IP/CIDR, DNS-pinned)
  + non-disableable vendor blacklist; out-of-scope requests denied & logged
- Authorization gate: tasks targeting external systems require an explicit
  written-authorization acknowledgement (console + server enforced, audited)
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

- [Architecture Explained](docs/ARCHITECTURE-EXPLAINED.html) — illustrated walkthrough of the core logic (dual-agent loop, coverage-driven planning, guard gates, fail-closed egress, anti-hallucination verification). Chinese.
- [Architecture Decision Records](docs/adr/README.md) — ADR-001…016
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
