## Purpose and scope

Describe why this change is needed, the affected components and any related non-security issue. Review [Contributing](../CONTRIBUTING.md) and [Architecture](../docs/ARCHITECTURE.md); keep the change focused and distinguish implemented behavior from intended controls.

This PR and its attachments may be public. Use redacted synthetic reproductions only. Do not include genuine target addresses, account details, customer data, task logs, traffic captures, screenshots, deployed DSNs, keys or tokens. Do not attach real artifacts. Suspected vulnerabilities belong in the confidential process in [SECURITY.md](../SECURITY.md), not this PR.

## Synthetic reproduction and behavior

Describe the invented fixture, expected and actual behavior, and how the change addresses it. For evidence or coverage changes, explain relevant comparisons and unknown states without claiming a validated role, exploit success, tamper-proof records or complete coverage from a runner assertion alone.

## Verification actually performed

Replace `not run` below only with an actual outcome. Record the tested revision, tool versions, exact safe commands, pass/fail/skip counts where relevant, and a redacted synthetic summary rather than raw logs. Explain not-run or inapplicable checks; a skipped test is not a pass. Ordinary PRs require no real credentials, UI login or LLM Evals.

```text
Tested revision and local tool versions: not recorded
Go build / vet: not run
govulncheck@v1.10.0: not run
Go race tests (-count=1, no opt-in PG DSN): not run
Node.js 22 XSS regressions: not run
Schema byte comparison: not run
Shell syntax: not run
Repository / i18n hygiene: not run
Dev-script mock suite: not run
Backup/restore mock suite: not run
Evaluation-generator mock suite: not run
Gitleaks 8.30.1 committed-snapshot scan: not run
Optional local PostgreSQL integration (four passes, zero skips required): not run
Optional browser login checks: not run
Optional authorized synthetic mr-range LLM Evals: not run
Separate manual full-history secret scan: not run
Remote CI: not observed
Deployment / migration / restore drill: not performed
```

Use the commands and isolated PostgreSQL prerequisites in Contributing. Local PG testing must use an independent disposable loopback `mrr_auth_test_*` database, never an application DSN or volume. CI provisions its own test database; an offline Go pass does not establish that the four database tests ran. Do not supply deployed credentials to PR jobs.

Evals, if separately authorized, need a dedicated synthetic instance, local administrator credentials, LLM configuration and a fee budget. The harness auto-approves pending approvals outside the selected task, so unrelated tasks or pending approvals must not be present. Explicitly select `mr-range`; do not infer evaluation success from CI. Full-history scanning is a separate manual gate, not the default snapshot scan. Local checks do not establish remote CI success, history clearance or production/detection-rate acceptance.

## Schema, compatibility and remaining limits

If relevant, explain idempotent schema changes and synchronization of `db/schema.sql` with `server/schema.sql`. Record first and repeated migration behavior using synthetic fixtures. The first traffic-source migration retains historical traffic as `legacy` and withdraws its traffic-derived corroboration/contradiction judgments and contradiction notes, without rewriting finding narrative/evidence text or runner `verified`. Repeat migration must preserve new egress-derived judgments; unknown is not a pass.

Explain compatible paired server/egress rollout, distinct `InternalToken`/`EgressToken`, coordinated rotation and running-task handling where affected. Egress is packaged in the runner image. Changed images need rebuilding and container recreation; restarts alone retain old images, and secret-file edits do not update container environments. Preserve backup/configuration and verify restore into a fresh `mrr_restore_test_*` database before any separately approved upgrade. If none of this was executed, keep it recorded as not performed.

Describe remaining limitations and review needs, or state that this section is not applicable and why. This PR does not approve a deployment, repository publication, license/EULA change or Git-history rewrite. P0 regressions and synthetic evaluation scores are not complete production security, business-safety or detection-rate acceptance.
