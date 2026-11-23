# Security Policy

Mr.Right is an offensive-security platform, so its own security posture matters
double: a flaw here (sandbox escape, egress bypass, privilege escalation,
tenant cross-over) directly becomes an attack primitive.

## Reporting a Vulnerability

**Please do NOT open a public GitHub issue for security problems.**

Use one of these private channels:

1. **GitHub Private Vulnerability Reporting** (preferred):
   Repository → *Security* tab → *Report a vulnerability*.
2. Email the maintainers via the contact listed in the repository profile.

Please include:

- Steps to reproduce (commands, task config, scope used)
- Affected component: control plane (`server/`), sandbox runner (`cmd/runner/`),
  egress proxy (`cmd/egress/`), console (`web/`), or packaging (`sandbox/`, `deploy/`)
- Impact assessment (what an attacker gains: escape? data? bypass of approval/egress?)
- Anything else that helps us triage (logs from `docker logs mrright-server`, `docker logs mr-egress`)

## Response Timeline

| Stage | Target |
|---|---|
| Acknowledgement | within 48h |
| Initial triage & severity | within 5 business days |
| Fix or mitigation | severity-dependent; critical targeted ≤ 14 days |
| Coordinated disclosure | we credit reporters who follow this policy |

## Scope of This Policy

In scope (examples — not exhaustive):

- Sandbox escape or breakout from the one-shot runner container
- Bypassing the egress proxy / fail-closed scope allowlist / vendor blacklist
  (e.g. reaching out-of-scope or blacklisted hosts from a runner sandbox,
  DNS-rebinding around scope authorization, or raw-socket routes that skip
  the proxy)
- Bypassing the external-target authorization gate (creating tasks against
  public IPs/domains without acknowledgement)
- Forging internal API calls (`X-Internal-Token`) or escalating from runner to
  control plane (including via the egress control-plane relay on :8792)
- Authentication/authorization flaws in the console or REST API (JWT issues,
  IDOR across tasks)
- Turning a finding/approval/traffic record into stored XSS in the console
- LLM key or internal token exfiltration paths

Out of scope:

- Attacks against the intentionally vulnerable demo range (`range/vulnapp`) —
  it is *supposed* to be exploitable
- Social engineering of maintainers
- Findings in third-party dependencies without a demonstrated impact on this project
- Destructive testing against our infrastructure (there is none — this is a
  self-hosted project)

## Supported Versions

Only the latest `main` branch receives security fixes. Users are expected to
track `main` or pin to a recent commit.

## Hardening Guidance for Deployers

- Treat the machine running the control plane as a **production security
  boundary**: it holds LLM keys and the JWT signing key (`data/`).
- Never expose :8790 to untrusted networks without TLS termination and
  additional authentication in front of it.
- Keep the Docker daemon accessible only to trusted users — the control plane
  container mounts docker.sock to schedule sandboxes, so docker.sock access ≈
  root. This is the same trust boundary as running the control plane on the
  host; the sandbox isolation guarantees apply to runner containers, not to
  the control plane itself.
- Rotate `data/.internal_token` if you suspect compromise; runners and egress
  pick it up on restart.
- Run behind a reverse proxy that enforces HTTPS; the console stores the JWT in
  `localStorage`, so XSS elsewhere on the origin would expose it — keep the
  console on a dedicated origin in shared environments.
