# ADR-021: Headless browser evidence channel through the same guard and egress gates

## Context

curl-only probing cannot see JavaScript-rendered attack surface: SPA routes, client-side forms and dynamically injected links are invisible to static fetches, so coverage gaps on modern frontends were structural, not incidental. Adding a browser must not create a second, ungoverned execution path: every existing bash command passes the guard/approval gate and every byte of egress passes the recording proxy. Screenshots taken inside an ephemeral sandbox (`--rm`) are lost unless persisted through the control plane.

## Decision

- A new worker action `browser` runs the built-in `browser-probe` tool (Chromium headless CLI: `--dump-dom`, `--screenshot`, `--virtual-time-budget`, `--proxy-server`). It is dispatched through the **same `execGuarded` gate as bash** — deny rules block, approve rules wait for human approval; there is no browser-specific bypass.
- URL validation is a scheme allowlist (`http`/`https` only, non-empty host); `file:`, `javascript:`, `data:` and friends are rejected before any command is built. The URL is POSIX-shell-quoted; contracts assert quoting by real bash word-splitting, not substring matching.
- Chromium egress goes through the recording egress proxy, so browser traffic carries the same scope ACL and attribution as curl. Chromium neither answers HTTP 407 challenges nor supports SOCKS5 user/pass, while egress requires authenticated identity (ADR-015). The probe therefore starts a **loopback-only, no-auth SOCKS5 bridge** that forwards CONNECT frames to the egress SOCKS5 endpoint with RFC1929 credentials taken from the sandbox environment; credentials appear only in the upstream handshake, never on disk or in logs. The bridge connects only to the configured egress address — it is not an open proxy and adds no egress path. Without SOCKS credentials (local testing) it falls back to a plain `--proxy-server` from an uncredentialed `HTTP_PROXY`; it never renders with no proxy when one is configured.
- DOM extraction (links absolutized and same-host filtered, forms, JS-string API routes, title, script-stripped text preview) is deterministic Python with no LLM judgment and no target-specific cases.
- Screenshots are persisted via an internal artifact endpoint: base64 length clamp, 2 MB cap, PNG magic-byte check, filename sanitization, UUID storage under the task's artifact directory, and a `screenshot` writeback asset. Read-back is task-scoped (`id AND task_id`, cross-task 404). Upload failure is recorded honestly as "screenshot not persisted" — never a fabricated evidence entry.
- Missing Chromium degrades honestly (exit 3 + JSON error suggesting curl); authenticated pages that need a real session are flagged for curl-based follow-up rather than silently skipped.

## Alternatives considered

- Playwright (python/node): Debian has no `python3-playwright` package and `node-playwright` is stale; Chromium CLI covers DOM + screenshot with zero extra runtime.
- Let the browser bypass the guard because it is "read-only rendering": rendering executes target JavaScript and issues arbitrary requests; it is execution, not inspection, and must share the gate.
- Keep screenshots only in the sandbox filesystem: `--rm` destroys them; a path without bytes is not evidence.

## Trust-boundary impact

No new egress path (proxy enforced), no new approval path (shared gate), no new evidence trust level (artifacts are server-validated bytes, not worker claims). Machine adjudication never touches human finding `status`.

## Verification limits

Offline contracts cover URL allowlisting, shell quoting under real bash parsing, screenshot JSON parsing and worker prompt documentation; Python contracts cover DOM extraction, proxy argument derivation, the SOCKS bridge handshake/relay/CONNECT-only behavior against a fake authenticated upstream, and CLI failure codes; isolated PostgreSQL contracts cover artifact persistence, validation rejects, size caps and cross-task read isolation. Live runs on the deployed stack confirmed: a real worker `browser` action rendered a JS-injected DOM through the authenticated egress SOCKS5 path, extracted links/forms/API routes, and persisted screenshots readable through the task-scoped artifact endpoint and listed in the report's screenshot appendix. These contracts do not establish rendering fidelity on arbitrary targets.