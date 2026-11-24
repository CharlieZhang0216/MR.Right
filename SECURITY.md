# Security policy

Mr.Right assists authorized security testing. Its server, execution agents, proxy, credentials and stored evidence can themselves be security-sensitive. The current [architecture and trust boundaries](docs/ARCHITECTURE.md) describe implemented controls and known limitations; this policy is not a promise of complete isolation, production readiness or detection coverage.

## Confidential vulnerability reporting

Do not open a public issue or PR for a suspected vulnerability, or post vulnerability evidence in public comments. The issue forms are for non-security bugs and feature requests only.

If this repository actually offers a **Report a vulnerability** button in its GitHub Security tab, use it to submit a confidential report. Availability is not assumed by this document. If the button is absent or unusable, first arrange a private submission channel with the repository owner and obtain the owner's confirmation that the channel is appropriate before sending details. No alternative address or contact method is asserted here. Until a private channel is confirmed, withhold vulnerability details rather than using a public issue as a fallback.

Through the confirmed private channel, describe the affected revision and component, expected trust boundary, possible impact and a minimal, redacted synthetic reproduction. Use invented fixtures and local disposable systems you are authorized to test. Do not send genuine target addresses, real account details, customer data, raw task logs, traffic captures, screenshots, deployed DSNs, database dumps, keys or tokens. Start with a synthetic explanation; if further sensitive material is necessary, agree its handling with the owner before any transfer.

Do not test systems you do not own or lack explicit permission to assess. Avoid destructive testing and unnecessary data access. The demo range is intentionally vulnerable; its expected behavior alone is not a vulnerability in the platform, but a demonstrated crossing of a platform trust boundary should be reported privately. Reports concerning runner escape, egress/scope bypass, internal API misuse, console/API authorization, stored XSS, credential exposure, evidence provenance or dependency impact are relevant for review without implying that every proposed safeguard is already enforced.

This policy does not establish response deadlines, a remediation SLA, a bounty, attribution promises or a disclosure date. Agree triage, mitigation and any disclosure privately with the owner. There is no confirmed supported-version or backport schedule here; do not assume that `main`, a recent commit or a passing CI run guarantees security fixes or a safe deployment.

## Trust and privilege

Treat the runner, LLM output and target content as untrusted. A runner can hold task credentials, observations and internal control-plane authentication material; compromise can expose them or allow misuse of interfaces available to it. Keeping the LLM provider key out of the runner does not mean runner compromise leaks nothing.

The server is trusted and high privilege: it holds sensitive configuration and accesses the Docker socket to create containers. Docker daemon control is effectively host-administrative authority. Runner-container restrictions do not protect against a compromised server, Docker daemon or privileged host operator. PostgreSQL, egress and their operators are also in the trusted deployment boundary. Do not describe the whole stack as a low-privilege sandbox or rely on an unconditional isolation guarantee.

The default runner, range and control networks are internal bridges; server and egress also attach to an outward-facing bridge. Proxy scope checks and DNS-pinned resolution depend on correct topology and a trusted host. `dev.sh up` refuses existing network-property conflicts or failed inspection rather than automatically changing networks. Preserve data and arrange an operator-reviewed migration instead of deleting networks or volumes to bypass that refusal.

Keep the console on its default host loopback binding, `127.0.0.1:8790`. Remote access needs separately managed TLS and access control; changing `MRRIGHT_LISTEN_ADDR` supplies neither. Do not expose the Docker socket or database to untrusted clients. Default Compose does not publish a PostgreSQL host port. Use a dedicated console origin where appropriate: browser-held administrator sessions remain sensitive, especially in the presence of XSS.

## Credentials, data and coordinated changes

`InternalToken` is the internal control-plane credential; runners may possess it. `EgressToken` is a different, dedicated traffic-ingestion credential supplied only to server and egress, not runners. Traffic provenance comes from the server's separate egress-authenticated ingestion boundary, not a caller-supplied `source` string. A privileged server, egress, database or operator can still affect records; this is not an immutable or tamper-proof evidence ledger.

Only `dev.sh up` initializes missing `data/.internal_token` and `data/.egress_token` files with exclusive creation and mode `0600`. Existing files are not overwritten or retroactively hardened. Explicit `MRRIGHT_INTERNAL_TOKEN` and `MRRIGHT_EGRESS_TOKEN` environment values override files; empty or invalid overrides are rejected. The secrets must differ and each must contain at least 32 non-whitespace ASCII characters. Neither credential belongs in issues, PRs or published examples.

On suspected credential compromise, plan coordinated rotation of the affected internal and egress credentials, keeping them distinct, and review administrator sessions, task credentials, LLM access and database credentials as appropriate. Update every affected consumer, including handling already-running tasks and runners. Editing a file does not change credentials already supplied to container environments; recreate containers with the new configuration and restart affected processes as needed. A restart alone does not load a newly built image. Rebuild changed images and deploy compatible server/egress together; egress is packaged in the runner image. Do not assume a single runner or service restart completes a rotation.

Protect the whole `data/` directory, JWT signing material, administrator credentials/sessions, LLM configuration, task credentials, database contents, traffic/evidence, logs, backups and private evaluation output. Backups may contain the same sensitive data as the database. Review permissions and operator access without displaying contents in reports. The development database password is not suitable for a real installation, and changing `MRRIGHT_PG_PASSWORD` does not rotate a password in an existing PostgreSQL volume.

Before schema upgrades, preserve a database backup and sensitive deployment configuration and verify restoration into a fresh `mrr_restore_test_*` database. Reading an archive's table of contents is not a restore drill. The restore helper requires an explicitly selected archive and a new test database; it is not a production promotion or rollback tool. Preserve user backups and data; do not treat deletion as an implicit hardening step. See [Getting started](docs/GETTING_STARTED.md#backup-and-safe-restore) and the [release checklist](docs/RELEASE_CHECKLIST.md) for operator review.

## Evidence, migration and remaining limits

The first traffic-source migration marks historical traffic `legacy` and withdraws its old traffic-derived `corroborated`/`contradicted` judgments and contradiction notes. It does not delete historical traffic, rewrite finding narrative/evidence text or change runner `verified`. A repeat migration must not reset new egress-derived judgments. Updated server and compatible egress must be rolled out as a pair with the separate `EgressToken`; old shared-credential egress is not a supported source of independent observations for the updated server.

Unknown corroboration remains unknown, not a safety verdict. Runner `verified` is a self-check; an observed request or absence of contradiction alone does not prove an exploit, authenticated role or secure business outcome. `auth_context` is an observed header-context HMAC, not proof of a validated session or identity. Opaque TLS cannot supply HTTP body-level evidence.

Task-bound credentials and approval-to-execution enforcement, reliable traffic delivery/loss accounting, opaque TLS, intent time-window attribution and body-bearing plaintext CONNECT visibility/binding have remaining work and limitations described in [Architecture](docs/ARCHITECTURE.md#remaining-work-and-known-limitations). Missing observations can reflect lost traffic; UI approvals or completed intents do not establish complete authorization or attribution. P0 tests and synthetic LLM evaluation scores are not full production security, business-safety or detection-rate acceptance.

Ordinary PR CI uses no deployed credentials and executes no LLM Evals or attack tasks. Its current-snapshot secret scan is not full-history release clearance; history scanning is a separate manual gate. Public release, historical exposure handling and any sensitive deployment action require owner decisions beyond documentation maintenance.
