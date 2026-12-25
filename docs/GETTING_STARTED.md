# Getting started

## Before startup

Use a trusted local machine with Docker and Compose v2, Bash, Python 3, and curl. Images build in containers; Go 1.26.11 or newer and Node.js 22 are needed for host development and regression checks, not normal container startup. Optional evaluation also needs PyYAML available to its Python interpreter. The server controls Docker and holds sensitive configuration, so a local deployment is not a low-privilege sandbox for the operator.

Startup does not itself execute a testing task. Before any task, obtain written target authorization, define permitted actions and scope, arrange test credentials, and agree an LLM spending limit. The operator must supply administrator credentials and an LLM API configuration for LLM-driven execution. Do not use real customer data for an introductory demonstration.

## Start and inspect

From the repository root:

```bash
./dev.sh up
```

To include the intentionally vulnerable, synthetic target:

```bash
./dev.sh up --demo
```

`--demo` adds `mr-range` to the core stack; it does not create or start an attack task. Open http://localhost:8790, initialize an administrator with your own password, and configure the LLM connection in Settings. Task creation and execution are separate, deliberate steps. Review approvals manually and do not assume the approval interface proves complete execution enforcement.

| Component | Default access |
|---|---|
| Console | Host loopback `127.0.0.1:8790` |
| Server | Container `mrright-server`; privileged Docker access |
| PostgreSQL | Container `mrright-pg`; no host port mapping |
| Egress | Container `mr-egress`; internal proxy and control-plane relay |
| Optional synthetic target | `mr-range`; internal Docker network |
| Backup service | `mrright-backup`; dumps persisted under repository `backups/` |

Use container access for a read-only database health query rather than adding a host PostgreSQL port:

```bash
docker exec mrright-pg psql -U mrright -d mrright -c 'SELECT current_database();'
```

## While a task runs

| Console surface | What to do with it |
|---|---|
| Approvals tab | Decide allow/deny for actions that hit approval rules; a pending approval suspends the worker |
| Questions tab (operator handoff) | Answer free-text questions (credentials, one-time codes, scope decisions). Answers are relayed verbatim. Skipping or letting a question expire (30 minutes) marks the surface not covered — the platform never fabricates an answer |
| Facts & dispositions tab | Review the fact chain (established and invalidated), intents waiting on missing facts, evidence-backed not-applicable dispositions, and platform-derived closures listed separately with provenance. A derived closure means "applicability closed on evidence", not "safe" |
| Trace search tab | Search the task's process observations (the same corpus workers query): parameters leaked in errors, request shapes that worked, why a path 404s. The match count is the full corpus count; the window shows only the latest entries |
| Traffic tab | `throttle_wait_ms` marks platform queueing under a noise profile, not target defense; `denied` marks scope-ACL blocks |

The per-task noise profile (`relaxed` default, `moderate`, `strict`) is chosen at task creation in the budget settings; leaving it unset never throttles. See [ADR-019](adr/0019-noise-governor.md) for the exact rates and backoff ladder.

## Script and credential contracts

| Command | Behavior |
|---|---|
| `./dev.sh up` | Checks network properties, initializes missing credentials, builds and starts the core stack, then verifies service network aliases before reporting startup |
| `./dev.sh up --demo` | Same, with the optional synthetic range |
| `./dev.sh build` | Builds images without initializing credentials |
| `./dev.sh logs` | Follows server logs without initializing credentials |
| `./dev.sh down` | Stops Compose services, including an existing demo, and runners whose inspected identity matches the built-in contract; no explicit removal of containers, networks or volumes |

Correct network properties do not prove the runner path works. `up` also checks that `server`, `egress` and `postgres` are running, attached to the networks declared in Compose, and carry the aliases those declarations imply; a missing alias makes the egress relay fail to resolve the control plane, so every intent fails immediately while the console still looks healthy. The check is read-only and fails closed on inspection errors. Recreate the stack with `./dev.sh up` rather than a hand-written `docker run`, which silently drops Compose network aliases.

`down` is stop-only, not a cleanup command. A name beginning `mrr-` is insufficient: the image, entrypoint, exact runner network, task UUID, UUID-derived name and server relay must all match. Nonmatching custom runners are left running and need separate operator handling; inspection failure is an error, not a successful shutdown. This local stop selection does not redesign the server's disposable-runner cleanup. Docker's existing auto-remove behavior for disposable runners may still remove them when stopped. The command does not permanently delete user backups or data. Logs can contain sensitive observations; redact before sharing.

Only `up` initializes deployment secrets. Missing `data/.internal_token` and `data/.egress_token` files are created exclusively with mode `0600`, without overwriting existing files or printing values. The internal and egress secrets must be different, nonempty, and at least 32 non-whitespace ASCII characters. Explicit `MRRIGHT_INTERNAL_TOKEN` and `MRRIGHT_EGRESS_TOKEN` environment overrides take precedence, including invalid empty values, which are rejected. Review permissions on pre-existing files separately; exclusive creation does not harden old files retroactively.

The dedicated `EgressToken` is supplied to server and egress, not runners. Protect the whole `data/` directory, administrator sessions, task credentials, and backups. Use a non-default `MRRIGHT_PG_PASSWORD` for new non-demo installations; changing its environment value does not rotate a password in an existing PostgreSQL volume. Do not display secrets in logs, issues or screenshots.

Startup fails closed if existing named networks have conflicting driver or `internal` properties, or the check cannot be completed. It does not repair or remove those networks automatically. Stop and inspect the conflicting deployment, back up its data, and have an authorized operator plan any migration; do not delete networks or volumes as a quick fix.

Keep the console on loopback. Changing `MRRIGHT_LISTEN_ADDR` for remote access requires operator-managed TLS and access control; it does not automatically supply either. Do not expose the Docker socket or database to untrusted clients.

## Optional synthetic LLM evaluation

LLM Evals execute real probes against the synthetic target, incur LLM fees, and use the administrator API. Review `evals/mr-range.yaml` to confirm it still points only to the local synthetic `mr-range` target. Use a dedicated evaluation instance with no unrelated tasks or pending approvals: the harness currently auto-approves pending approvals and its loop is not isolated to the selected evaluation task.

Supply your own local admin credentials through the environment, not committed files. For an isolated instance, enter the password without placing it in shell history, then explicitly select the target:

```bash
export MRRIGHT_API=http://localhost:8790
export MRRIGHT_USER=admin
printf 'Local evaluation admin password: '
read -r -s MRRIGHT_PASS
printf '\n'
export MRRIGHT_PASS
python3 scripts/eval.py mr-range --gate
unset MRRIGHT_PASS
```

Do not invoke the harness without a target or select automatic discovery: other ground-truth files may refer to external systems. `--gate` checks the synthetic fixture's scoring rules, not arbitrary business safety. An exit code alone is not proof of successful evaluation; retain a redacted record of actual task completion, selected fixture, findings, score and any missing observations. Generated evaluation output is local test material, not automatically approved for publication.

CI does not run LLM Evals. P0 build, unit, race, XSS and mock regressions are code-contract checks, not production security or detection-rate acceptance. If an evaluation was not run, record it as not run; do not infer a pass from other tests.

`scripts/gen_evals.py` can extract accounts from an authorized local target README. Generated custom manifests are credential-bearing local material: identifiers and ports are validated, output is exclusively created with mode `0600`, existing files and symlinks are refused, and custom manifests are ignored by Git and Docker. Review scope and heuristic answer matching before running them. This does not authorize publishing target credentials. The optional `scripts/test_ui.py` requires your local admin password and writes screenshots to unique ignored `artifacts/ui/run-*` directories, not public documentation; those captures may still be sensitive.

## Backup and safe restore

The backup service produces PostgreSQL dumps and checks whether the archive table of contents is readable. That check is not a restore drill. Backup publication refuses an existing destination; older archives and failed staging files are preserved. Retention configuration is advisory only: review storage usage and move older archives to protected storage or system Trash through an authorized operator, rather than permanently purging them. Protect backups as sensitive data and record the selected archive and integrity result without sharing its contents.

Restore requires both an explicitly selected backup filename and a new database name beginning `mrr_restore_test_`. There is no default production destination, and an existing database must be rejected rather than overwritten. The following illustrates the command shape only; replace the archive placeholder and choose an unused test database:

```bash
docker exec mrright-backup sh /restore.sh '<selected-backup-file>' mrr_restore_test_local_drill
```

Run this only after the updated restore contract and mock tests have been verified. Review restored schema and counts through `docker exec mrright-pg psql`, using only the newly created test database. Repeating a drill requires a different unused database name. The restore helper is not a production promotion or rollback tool and must not be redirected at the deployed database.

## Upgrade boundary

Back up before starting a server with a new schema and verify the restore into a fresh test database. Preserve sensitive deployment configuration separately. Deploy compatible server and egress images together with their distinct secrets; a restart alone does not load a newly built image. The first traffic-source migration withdraws old traffic-derived `corroborated` and `contradicted` verdicts without changing finding text or runner `verified`. See [Architecture](ARCHITECTURE.md) and the [release checklist](RELEASE_CHECKLIST.md) before an upgrade.
