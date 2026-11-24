# Release checklist

This is a release review record to complete, not a declaration that release gates have passed. Keep the repository private unless its owner explicitly decides otherwise. A documentation change neither authorizes publication nor rewrites Git history.

## Data and publication decisions

Historical session samples, business reports and screenshots require confirmation of authority to publish. The owner must determine which material is authorized, which credentials or samples must be invalidated, and which demonstrations must be re-recorded using synthetic data. Redaction in the current tree alone is insufficient if earlier commits, tags, branches, release assets, caches or forks still expose the material.

Moving material outside the tracked tree into private storage preserves user data but does not clear Git history or establish permission to publish. Do not permanently delete user material or rewrite history as an implicit cleanup step. Formal public release requires an explicit owner decision on historical exposure, revocation, lawful retention and any separately authorized remediation. Do not publish genuine target addresses, account details, task evidence or sensitive screenshots in a release review.

| Review area | Required record before public release |
|---|---|
| Session samples, business reports, screenshots | Owner's publication authorization, synthetic replacements or documented withholding decision |
| Historical exposure | Review of earlier Git objects and distributed artifacts; current-tree hiding is not history cleanup |
| Credentials and live references | Revocation/rotation confirmation where necessary, without recording secret values |
| Repository visibility | Explicit owner approval; no automatic visibility change |
| Retained user material | Protected private location and access controls; no unauthorized permanent deletion |

## License and community terms

The project already uses Apache-2.0. Preserve the existing `LICENSE`; this is not a new license-selection exercise. Confirm that added contributions are compatible and that existing third-party notices remain appropriate. Community acceptable-use guidance and trademark notices must not add code-license restrictions. Apache-2.0 §6 explains trademark rights; it does not justify replacing the code license with usage restrictions. Do not silently revise existing EULA or brand material as part of documentation maintenance.

## Verification record

| Gate | Required evidence |
|---|---|
| Go contracts | Go 1.26.11 or newer; exact `go build`, `go vet` and `go test -race` commands, revision and results, without deployment DSNs |
| Dependency advisories | Fixed-version `govulncheck` result, actual compiler version, scan platform and reachability interpretation; declaration of a version alone is not binary verification |
| Secret exposure | Current tracked snapshot result and separate full-history release scan; a clean snapshot is not historical clearance |
| Web and translations | Node.js 22 XSS regressions and i18n check results |
| Schema | Byte-identical `db/schema.sql` and `server/schema.sql`; first and repeat migration behavior |
| Script mocks | Actual runnable dev/backup/restore mock entry points and results; stop-only behavior, exclusive secret creation, network conflict refusal, no permanent pruning, fresh-database-only restore |
| PostgreSQL integration | Four optional tests run separately against an isolated loopback `mrr_auth_test_*` database, or explicitly recorded as not run |
| Documentation | English/Chinese README parity, links, examples and contract checks; no archived-material references or genuine target/account/task data |
| LLM Evals | Separately authorized synthetic `mr-range` run, actual completion and redacted scoring record, or explicitly not run; never inferred from CI |
| CI description | Only actual workflow checks described as CI; no claim that CI executes LLM Evals |

Ordinary PRs require no secrets. Do not inject deployed database credentials or LLM keys into PR jobs. Missing optional PostgreSQL or LLM runs must remain visible in the review record. P0 code regressions are not production security, business-safety or detection-rate acceptance. A release label or passing synthetic gate cannot upgrade that claim.

## Local deployment and upgrade

| Review area | Required check |
|---|---|
| Runtime layout | `cmd/`, `core/`, `server/`, `web/`, `db/`, `sandbox/`, `range/`, `deploy/` remain in place |
| Host exposure | Console defaults to loopback port 8790; PostgreSQL has no default host port; queries use container access |
| Startup | Docker Compose v2, Bash, Python 3 and curl documented; incompatible existing networks fail closed without automatic mutation |
| Secrets | `up` alone initializes missing distinct secrets with exclusive `0600` creation; existing files are not overwritten; build/logs/down do not initialize them |
| Stop | `down` performs stop only and verifies built-in runner identity rather than trusting a name prefix; nonmatching custom runners need separate handling; disposable-runner runtime cleanup is distinguished |
| Backup | A verified archive retained before schema startup; no automatic permanent backup deletion |
| Restore drill | Explicit archive and unused `mrr_restore_test_*` target; no production default and no existing-database overwrite |
| Coordinated rollout | Compatible server and egress images with separate `EgressToken`; preserve configuration and plan running-task handling |
| Migration effect | First migration withdraws legacy traffic-derived corroboration/contradiction without changing finding text or runner `verified`; repeat migration preserves new judgments |
| Rollback | Owner-approved plan and preserved backup/configuration; restore helper is not a production rollback procedure |

Starting `./dev.sh up --demo` starts a synthetic target, not an attack task. No attack test is part of a documentation-only review. Any later evaluation needs a separate deliberate run on a dedicated instance, administrator credentials, target authorization and a fee budget.

## Release communication

Record remaining task-credential and approval-execution enforcement work, traffic-report delivery limits, opaque TLS, intent time-window attribution and body-bearing plaintext CONNECT handling. Link the maintained architecture instead of claiming a complete audit trail or tamper-proof evidence. Report what was actually verified and what was not; obtain the owner's final approval before any publication or sensitive operational action.
