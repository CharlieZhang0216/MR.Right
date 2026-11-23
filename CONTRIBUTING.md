# Contributing to Mr.Right

Thanks for your interest! Mr.Right is an offensive-security platform with a
hard rule: **autonomy must never outrun control**. Contributions are welcome,
but anything touching the security invariants gets extra scrutiny.

## Ground Rules

1. **Never weaken a security invariant** (see [ADRs](docs/adr/README.md)):
   - control plane must never execute attack commands directly
   - sandbox egress must remain physically forced through the egress proxy
   - runners must never gain DB access or LLM keys
   - vendor-baseline deny rules (.gov/.mil/destructive commands) are not
     disableable via any API
2. **Findings must stay evidence-based.** Do not "improve" detection by
   loosening the dual-layer verification (executor self-check +
   traffic corroboration).
3. All UI strings go through `t()` with an entry in `web/i18n.js` —
   `scripts/check_i18n.py` is a CI gate.
4. Schema changes must be idempotent and appended to `db/schema.sql`, then
   `cp db/schema.sql server/schema.sql` (CI enforces the dual-copy match).

## Development Setup

```bash
./dev.sh up            # core stack (control plane + pg + egress + backup)
./dev.sh up --demo     # + optional mr-range demo target (needed for eval gate)
./dev.sh down
./dev.sh build         # rebuild only
```

Requirements: Docker + compose v2 and an OpenAI-compatible LLM key to run the
stack (everything builds and runs in containers); Go 1.26+ additionally for
unit tests and local development.

Useful environment variables:

| Var | Purpose |
|---|---|
| `MRRIGHT_PG_PASSWORD` | Postgres password (dev default `mrright-dev`) |
| `MRRIGHT_LISTEN_ADDR` | console bind address (default `127.0.0.1:8790`) |
| `MRRIGHT_BACKUP_INTERVAL` / `MRRIGHT_BACKUP_KEEP` | DB backup cadence (seconds, default 86400) / retention (default 14) |
| `GOPROXY` | Go module proxy |
| `MRR_BUILD_PROXY` | HTTP proxy passed to `docker build` (if your Docker setup injects a host proxy that containers can't reach) |
| `MRRIGHT_PASS` | admin password for `scripts/eval.py` / `scripts/test_ui.py` |

After changing Go code, rebuild the affected image and recreate the container
(`docker compose -f deploy/compose/docker-compose.yml up -d --force-recreate
server` / `egress`) — a plain `restart` keeps the old image layers.

## Before Opening a PR

```bash
go build ./... && go vet ./... && go test ./...   # compile + vet + unit tests
diff -q db/schema.sql server/schema.sql           # dual-track schema must match
python3 scripts/check_i18n.py                     # i18n coverage gate
export MRRIGHT_PASS=<admin password>
python3 scripts/test_ui.py              # console browser tests (needs playwright)
python3 scripts/eval.py mr-range --gate # detection regression gate
```

The first three lines mirror the CI static gate (`go build` / `go vet` /
`go test`, schema consistency, i18n coverage) and must pass locally. If you
edit `db/schema.sql`, copy it to `server/schema.sql` (the `go:embed` copy) —
CI fails on drift.

Unit tests live next to the code they cover and lock the security-critical
logic: `core/scope` (scope matching / external detection), `core/guard`
(intercept rule engine), `cmd/runner` (evidence self-check gates),
`cmd/egress` (fail-closed authorize / SOCKS ACL), `server` (finding dedup
fingerprint). Run with `-race` when touching concurrency.

If your change touches the detection chain (planner prompts, runner tooling,
guard rules, egress), the eval gate is **mandatory** — a score drop without
explanation is a regression.

## Commit Style

Conventional commits: `feat(scope): …`, `fix(scope): …`, `docs: …`.
Scope examples: `planner`, `runner`, `egress`, `report`, `ui`, `evals`.

## What We're Looking For

High-value areas (see the debt table in [ADRs](docs/adr/README.md)):

- Stronger sandboxing (gVisor / Firecracker runtime provider)
- iptables transparent redirect instead of `HTTP_PROXY` env enforcement
- MITM TLS interception in egress for HTTPS traffic journaling
- More range types for the Evals matrix (ground-truth YAML + containerized targets)
- Multi-run statistical evals (LLM nondeterminism → detection distributions)

## Code of Conduct

Be direct, be kind, assume good faith. This project operates in the security
domain — discussions of attack techniques are normal and welcome **in the
context of authorized testing and defense**. Harassment, doxxing, or helping
anyone attack real systems without authorization will get you banned.

## License

By contributing, you agree your contributions will be licensed under
Apache-2.0 (the project license).
