# Contributing to Mr.Right

Contributions should improve authorized testing without overstating control, evidence or coverage. Read the current [architecture and trust boundaries](docs/ARCHITECTURE.md) and [getting-started guide](docs/GETTING_STARTED.md) first. The architecture describes implemented contracts and remaining work; historical [ADRs](docs/adr/README.md) provide context, not a guarantee that every intended safeguard is complete.

Public issues and PRs must use redacted, synthetic reproductions. Do not submit genuine target addresses, account details, customer data, task logs, traffic captures, screenshots, database connection strings, keys or tokens. Replace sensitive examples with invented fixtures rather than attaching real artifacts. Suspected vulnerabilities belong in the confidential process in [SECURITY.md](SECURITY.md), not public issues or PRs.

## Development setup

Normal container startup requires a trusted machine with Docker, Compose v2, Bash, Python 3 and curl. Host development and CI-equivalent checks use **Go 1.26.11**, as declared in [go.mod](go.mod), and **Node.js 22**. Images build inside containers; host Go and Node are not prerequisites for starting the stack. Python tooling checks below do not need administrator credentials, a running console or an LLM key.

Run these commands from the repository root, selecting only the operation you intend:

```bash
./dev.sh up           # build and start server, PostgreSQL, egress and backup
./dev.sh up --demo    # also build and start the synthetic mr-range target
./dev.sh build        # build images only; do not initialize credentials
./dev.sh logs         # follow server logs; keep sensitive output private
./dev.sh down         # stop services and verified runners, not volume cleanup
```

Service startup does not require an LLM API key and does not execute a testing task. The console defaults to http://localhost:8790; PostgreSQL has no default host port mapping. Administrator initialization, LLM configuration and any authorized task execution are separate steps. LLM-driven tasks require operator-supplied configuration and a spending limit, not credentials committed to the repository.

Only `up` initializes missing `data/.internal_token` and `data/.egress_token` files, using exclusive creation with mode `0600`. Existing files are not overwritten or retroactively permission-hardened. `MRRIGHT_INTERNAL_TOKEN` and `MRRIGHT_EGRESS_TOKEN` environment overrides take precedence; both values must be different and contain at least 32 non-whitespace ASCII characters. `MRRIGHT_PG_PASSWORD` has a development-only default; changing it does not rotate an existing database volume's password. Protect all runtime configuration and backups, and never put deployed values in a PR command example.

`dev.sh up` refuses conflicting existing network properties or failed network inspection; it does not repair networks automatically. `down` stops services, including an existing demo, without explicitly removing containers, networks or volumes; Docker may auto-remove disposable runners when stopped. Do not delete networks or volumes to work around a startup error. See the getting-started guide for operator-managed network migration, remote TLS/access control and backup/restore precautions.

## No-secret PR checks and actual CI

The authoritative workflow is [.github/workflows/ci.yml](.github/workflows/ci.yml). Ordinary PR checks require no real credentials, UI login, live target or LLM Evals. Use Go 1.26.11, Node.js 22 and Python 3 for the following local checks. Unsetting the opt-in PostgreSQL variable for the offline test command prevents accidentally selecting a previously configured database:

```bash
go build ./... && go vet ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...
env -u MRR_AUTH_TEST_PG_DSN go test -race -count=1 ./...
node web/index_xss_test.cjs
cmp db/schema.sql server/schema.sql
bash -n dev.sh && sh -n deploy/backup/backup.sh && sh -n deploy/backup/restore.sh
python3 -B scripts/check_repository.py && python3 -B scripts/check_i18n.py
python3 -B scripts/test_dev_script.py && python3 -B scripts/test_backup_tools.py && python3 -B scripts/test_gen_evals.py
```

CI runs build/vet, reachable-dependency checks with `govulncheck@v1.10.0`, offline race tests, Node.js 22 XSS regressions, byte-identical schema checks, shell syntax, repository/i18n hygiene and all three tooling mock suites. The mocks cover dev-script, backup/restore and evaluation-generator contracts without using real Docker, databases, backups or targets. Go dependencies and vulnerability advisories may require network access; “offline tests” means no live deployment or LLM execution, not an air-gapped tool installation.

CI separately provisions PostgreSQL 16 and runs four isolated regressions with race detection, requiring four top-level passes and no skipped tests. It also installs Gitleaks 8.30.1 with checksum verification and scans the tracked `HEAD` snapshot using [.gitleaks.toml](.gitleaks.toml). It does not run browser login tests or LLM Evals. Full-history scanning runs only on manual `workflow_dispatch` with `scan_full_history` enabled; checkout of full history alone does not mean that history was scanned.

For a local equivalent of the committed-snapshot scan, first install and verify Gitleaks 8.30.1 for your platform:

```bash
gitleaks version
snapshot=$(mktemp -d)
git archive HEAD | tar -x -C "$snapshot"
gitleaks dir "$snapshot" --config .gitleaks.toml --redact=100 --no-banner
```

This read-only Git export excludes uncommitted edits and untracked files. Review proposed changes separately; a snapshot pass neither checks all historical objects nor authorizes publication. A separately arranged manual history check uses:

```bash
gitleaks git . --config .gitleaks.toml --log-opts="--all" --redact=100 --no-banner
```

That command scans available local history without rewriting it. Known historical samples require owner review and any separately authorized remediation; do not weaken scan rules to hide an exposure. Record the revision, exact commands, actual outcomes and skipped/not-run checks in your PR. A local result is not a remote CI result or release clearance.

## Optional local PostgreSQL regressions

Local database testing is opt-in, not a request for a deployed DSN. `MRR_AUTH_TEST_PG_DSN` must point to an **independent, disposable PostgreSQL database on loopback**, named `mrr_auth_test_*`. The test helper rejects non-loopback primary and fallback hosts. The role must be able to create and drop schemas in that database. Each test uses its own randomly named schema and drops it with `CASCADE`; the name/host checks are guardrails, not proof that the supplied database contains no valuable data. Never use the application database, its credentials or its persistent volumes, even under a renamed test database.

On a trusted local Docker host, the following creates a separate PostgreSQL 16 instance with an invented test-only password. Confirm that the container name and host port are unused and do not attach application volumes or networks. This publishes only a loopback port on the new test instance, not on the deployed `mrright-pg` container:

```bash
docker run --detach --name mrright-contrib-pg \
  --publish 127.0.0.1:55432:5432 \
  --env POSTGRES_USER=postgres \
  --env POSTGRES_PASSWORD=ci-only \
  --env POSTGRES_DB=mrr_auth_test_local \
  postgres:16-alpine
docker exec mrright-contrib-pg pg_isready -h 127.0.0.1 -U postgres -d mrr_auth_test_local
```

Wait until `pg_isready` reports accepting connections before running the tests. Use only that disposable instance and ensure no ambient PostgreSQL service configuration redirects the connection. Run the same test selection as CI and check both the test command's exit status and the absence of skips:

```bash
pg_results=$(mktemp)
MRR_AUTH_TEST_PG_DSN='postgres://postgres:ci-only@127.0.0.1:55432/mrr_auth_test_local?sslmode=disable' \
  go test -race -count=1 -json ./server -run PostgresOptional > "$pg_results" &&
python3 - "$pg_results" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    events = [json.loads(line) for line in stream]
passed = {e["Test"] for e in events if e.get("Action") == "pass"
          and e.get("Test") and "/" not in e["Test"]}
skipped = [e for e in events if e.get("Action") == "skip" and e.get("Test")]
assert len(passed) == 4 and not skipped, (len(passed), len(skipped))
print("Four PostgreSQL integration tests passed; no skips.")
PY
```

The four tests cover administrator bootstrap, finding observations, model-role normalization and traffic trust/migration. With no explicit test DSN they skip: an offline `go test` pass must not be reported as database integration success. Keep raw results private and share only a redacted synthetic summary. Stop the standalone instance when finished; do not use application-volume deletion as test cleanup.

## Change contracts and upgrades

Keep UI strings in `t()` with matching translations in `web/i18n.js`. Make schema additions idempotent in `db/schema.sql` and update the embedded copy when changing the schema:

```bash
cp db/schema.sql server/schema.sql
cmp db/schema.sql server/schema.sql
```

Add focused regressions beside changed code. Preserve the separation between runner assertions and egress-authenticated observations: runner `verified` is a self-check; `corroborated`, `contradicted` and dimension `tested` have the narrower meanings documented in the architecture. Unknown corroboration is not a pass, an `auth_context` HMAC is not a validated login or role, and opaque TLS does not supply body-level evidence.

Deploy compatible **server and egress as a pair**, with distinct internal and egress credentials. Egress is built into the `mrright-runner` image. Rebuild changed images and recreate the affected containers; a plain restart keeps the old image. Credential changes also require coordinated recreation/restart with the new configuration and handling of already-running tasks; editing a secret file does not update existing container environments. `./dev.sh up` rebuilds and runs Compose, but is not by itself evidence of successful rollout.

Before schema startup, preserve a database backup and sensitive deployment configuration, and verify restoration to a fresh `mrr_restore_test_*` database. The first traffic-source migration retains historical traffic as `legacy` and withdraws old traffic-derived `corroborated`/`contradicted` judgments and contradiction notes. It does **not** rewrite finding narrative/evidence text, change runner `verified`, or delete historical traffic. Repeat migration must preserve new egress-derived judgments. Old egress using only the shared internal credential is not a compatible source of independent evidence. Record migration behavior, unknown states and actual verification; see the [release checklist](docs/RELEASE_CHECKLIST.md).

## Optional runtime checks and limits

Browser checks with `scripts/test_ui.py` need Playwright and local administrator login; they are separate from the no-login Node XSS test and are not required for every PR. LLM Evals are also optional, separately authorized runtime exercises, not public-PR CI. Follow the [synthetic evaluation procedure](docs/GETTING_STARTED.md#optional-synthetic-llm-evaluation) on a dedicated instance with no unrelated tasks or pending approvals, local administrator credentials, LLM configuration and a fee budget. The harness auto-approves pending approvals outside the selected task, so do not run it on a shared instance. Explicitly select `mr-range`; do not use automatic discovery or external fixtures.

For detection-chain changes, explain focused test coverage and whether a separately authorized synthetic evaluation would add useful evidence. If PG, browser checks, Evals or history scanning were not run, say so and explain why; do not infer their success from other checks. P0 regressions and synthetic scores are not complete production security, business-safety or detection-rate acceptance. Remaining task-credential/approval enforcement, traffic-delivery, opaque-TLS, intent-attribution and body-bearing plaintext CONNECT limits remain documented in the architecture.

## Review, conduct and licensing

Keep PRs focused, explain why the change is needed and use conventional commit messages such as `fix(egress): ...` or `docs: ...`. Discuss techniques only in the context of authorized testing and defense. Be respectful; harassment, doxxing and assistance with unauthorized attacks are not welcome.

Contributions remain under the project's existing Apache-2.0 [LICENSE](LICENSE). This guide does not change license or EULA terms, authorize repository publication, rewrite Git history or approve a deployment. Publication and sensitive operational decisions remain with the repository owner.
