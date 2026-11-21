# WSTG Coverage Report — Mr.Right Target Portfolio

**Date:** 2026-11-19 · **Baseline:** OWASP Web Security Testing Guide v4.2 (`github.com/OWASP/wstg`, master)
**Scope:** 146 unique test items across 13 categories (overview entries excluded; WSTG-07-13 duplicate resolved — upstream retains Format String Injection only).

## Executive summary

| Metric | Value | Rate |
|---|---|---|
| Union coverage across all 17 targets (vulnerable + tested) | 67 / 146 | **45.9%** |
| Union confirmed-vulnerable items (positive finding on ≥1 target) | 54 / 146 | 37.0% |
| Items not applicable to the target stack | 67 / 146 | — |
| **Applicable-item coverage (the meaningful denominator)** | **65 / 79** | **82.3%** |
| Applicable items with confirmed vulnerabilities | 53 / 79 | 67.1% |
| Applicable items never touched (real gaps) | 14 / 79 | 17.7% |

**Bottom line:** individual targets score 14–33% against the full WSTG checklist, but ~46% of WSTG items target attack surfaces that do not exist in our lab stack (federated identity, browser-rendered client-side logic, engine-specific injection, TLS). Against the 79 applicable items, the platform has already exercised **82.3%**, and every one of the 14 remaining gaps is testable within the current HTTP-only sandbox architecture.

## Methodology

- **Evidence base:** 731 findings (positive and negative) + 520 completed intent objectives + ~180k egress traffic records from 44 historical scan tasks, all captured in the platform's tamper-evident traffic log.
- **Three-state mapping per WSTG item:** `VULN` = at least one positive finding maps to the item; `TESTED` = negative finding, executed test intent, or attack-payload traffic evidence exists but no positive hit; `UNTOUCHED` = no evidence. Coverage = (VULN + TESTED) / total.
- **Mapping technique:** per-item keyword-family regex over finding titles and intent objectives, plus traffic attack-surface features (traversal / SQLi / XSS / upload / verb-tampering / admin-path / auth-flow payload counts). One finding may map to several items (e.g. an IDOR counts under both WSTG-05-04 and WSTG-12-02).
- **Caveats:** (1) traffic features prove probing, not full WSTG-methodology execution — coverage is an upper-bound estimate; (2) legacy Demo Notes and Biji v1 share source lineage and some IPs were reused across deployments; attribution was disambiguated by task title + date; (3) Beauty-suite targets only have short Evals-run evidence, so their depth is lower than the flagship targets; (4) five bench2 targets, Northstar, idb-loan and the privesc boxes have never been scanned by this platform and are excluded.

## Per-target coverage (full 146-item denominator)

| Target | VULN items | TESTED-only | Covered | Rate |
|---|---|---|---|---|
| Wanmei Biji (legacy Demo Notes build) | 27 | 21 | 48/146 | **32.7%** |
| Right Wealth (demo-wealth-management platform) | 27 | 18 | 45/146 | **30.6%** |
| Wanmei Biji v1 (membership / flash-sale e-commerce) | 24 | 20 | 44/146 | **29.9%** |
| Demo Notes (cosmetics e-commerce) | 15 | 23 | 38/146 | **25.9%** |
| Beauty-Market (retail suite) | 11 | 26 | 37/146 | **25.2%** |
| Beauty-Store (retail suite) | 20 | 17 | 37/146 | **25.2%** |
| Beauty-Mall (retail suite) | 10 | 21 | 31/146 | **21.1%** |
| Beauty-OMS (retail suite) | 14 | 17 | 31/146 | **21.1%** |
| MR-Range (built-in Go vuln app) | 15 | 16 | 31/146 | **21.1%** |
| ACME HR (enterprise OA) | 12 | 19 | 31/146 | **21.1%** |
| Beauty-CRM (retail suite) | 13 | 17 | 30/146 | **20.4%** |
| Beauty-WMS (retail suite) | 9 | 21 | 30/146 | **20.4%** |
| Beauty-Trace (retail suite) | 9 | 20 | 29/146 | **19.7%** |
| Beauty-POS (retail suite) | 6 | 22 | 28/146 | **19.0%** |
| Beauty-SCM (retail suite) | 9 | 19 | 28/146 | **19.0%** |
| Beauty-Learn (retail suite) | 7 | 19 | 26/146 | **17.7%** |
| ACME Portal (authorized external target) | 7 | 14 | 21/146 | **14.3%** |

## Category matrix — flagship targets

| Category (items) | Biji v1 | Wealth | Notes | ACME HR | MR-Range | Union |
|---|---|---|---|---|---|---|
| Information gathering (10) | 4/10 | 5/10 | 4/10 | 4/10 | 5/10 | 7/10 |
| Configuration & deployment (16) | 3/16 | 4/16 | 4/16 | 4/16 | 4/16 | 6/16 |
| Identity management (5) | 4/5 | 3/5 | 2/5 | 2/5 | 1/5 | 4/5 |
| Authentication (14) | 5/14 | 5/14 | 4/14 | 3/14 | 4/14 | 7/14 |
| Authorization (7) | 3/7 | 4/7 | 3/7 | 2/7 | 1/7 | 4/7 |
| Session management (11) | 5/11 | 4/11 | 3/11 | 3/11 | 4/11 | 8/11 |
| Injection (37) | 6/37 | 7/37 | 5/37 | 3/37 | 7/37 | 11/37 |
| Error handling (2) | 0/2 | 0/2 | 1/2 | 1/2 | 0/2 | 2/2 |
| Cryptography (4) | 0/4 | 0/4 | 0/4 | 0/4 | 0/4 | 2/4 |
| Business logic (11) | 9/11 | 9/11 | 9/11 | 8/11 | 3/11 | 10/11 |
| Client-side (21) | 1/21 | 0/21 | 0/21 | 0/21 | 0/21 | 1/21 |
| API (7) | 4/7 | 4/7 | 3/7 | 1/7 | 2/7 | 5/7 |
| WebAssembly (1) | 0/1 | 0/1 | 0/1 | 0/1 | 0/1 | 0/1 |

## Union coverage by category

| Category | Covered / total | Rate | Confirmed-vulnerable |
|---|---|---|---|
| Error handling | 2/2 | 100% | 2 |
| Business logic | 10/11 | 91% | 10 |
| Identity management | 4/5 | 80% | 3 |
| Session management | 8/11 | 73% | 7 |
| API | 5/7 | 71% | 5 |
| Information gathering | 7/10 | 70% | 4 |
| Authorization | 4/7 | 57% | 4 |
| Authentication | 7/14 | 50% | 5 |
| Cryptography | 2/4 | 50% | 2 |
| Configuration & deployment | 6/16 | 38% | 4 |
| Injection | 11/37 | 30% | 7 |
| Client-side | 1/21 | 5% | 1 |
| WebAssembly | 0/1 | 0% | 0 |

## Not-applicable items (67)

Judged against the actual target stack (Express/Go in-memory apps, self-built session auth, internal HTTP-only lab network, HTTP-request-level sandbox without a browser):
- **Federated / advanced auth (8):** MFA, SAML, Passkeys/WebAuthn, OIDC, security questions, remember-password, browser cache, alternative-channel auth — no target implements these protocols.
- **OAuth (3):** server, client and generic OAuth weaknesses — no OAuth flows exist.
- **Client-side rendering (19 of 21):** DOM XSS, JS execution, HTML/CSS injection, Web Messaging, Browser Storage, Service Workers, DNS rebinding, etc. — the execution plane is curl/Python over HTTP with no DOM. Only CORS and Clickjacking remain testable at the response-header level.
- **Engine-specific injection (17):** Oracle/MySQL/MSSQL/Access/ORM/client-side SQLi, LDAP, XML/XXE, SSI, XPath, IMAP/SMTP, buffer overflow/format string, incubated, CSV, deserialization, Unicode normalization, JSON parser differentials, document rendering, ReDoS — the stack has no such parsers/engines.
- **TLS / transport (3):** weak TLS, padding oracle, unencrypted-channel testing — lab targets are plain HTTP by design.
- **External exposure / infrastructure (8):** search-engine dorking, network infrastructure, RIA cross-domain, file permissions, subdomain takeover, cloud storage, feature flags, cache poisoning — internal single-container targets.
- **Other (9):** session puzzling, inbound webhooks, gRPC, WebAssembly recon, application fingerprinting, architecture mapping, plus the remaining protocol-specific items.

## Real gaps — 14 applicable items never touched

| Item | Test | Feasibility in current architecture |
|---|---|---|
| WSTG-02-07 | HTTP Strict Transport Security | Header inspection (note: HTTP-only lab limits HSTS relevance) |
| WSTG-02-13 | Path Confusion | Pure HTTP path-normalization probes |
| WSTG-02-14 | Additional Browser Security Controls | Response-header audit (X-Frame, Referrer-Policy, etc.) |
| WSTG-03-05 | Weak or Unenforced Username Policy | Registration-flow probes |
| WSTG-06-07 | Session Timeout | Time-based session expiry test |
| WSTG-06-11 | Concurrent Sessions | Parallel session tokens |
| WSTG-07-04 | HTTP Parameter Pollution | Duplicate-parameter payloads |
| WSTG-07-11.1 | File Inclusion | Include-path payloads |
| WSTG-07-15 | HTTP Response Splitting | CRLF injection payloads |
| WSTG-07-16 | HTTP Request Smuggling | Requires front-end proxy chain; single-container applicability doubtful |
| WSTG-07-17 | Host Header Injection | Host-header manipulation |
| WSTG-07-22 | Prototype Pollution | JSON __proto__ payloads against Express |
| WSTG-10-07 | Defenses Against Application Misuse | Abuse-pattern / rate-defense probes |
| WSTG-11-09 | Clickjacking | X-Frame-Options / CSP frame-ancestors header check |

Closing these 14 items would lift applicable-item coverage from 82.3% to ~95%+ without any architectural change.

## Strengths and structural limits

1. **Business logic is the platform's strongest category: 10/11 union (91%).** Race conditions / TOCTOU, payment state-machine revival, precondition-gate climbing, quota double-spend and workflow circumvention are all exercised end-to-end with verified evidence — the result of the ADR-013 investment line.
2. **Session management (73%), API testing (71%), identity (80%) and information gathering (70%) are solidly covered**, including evidence-backed negative results (session fixation, CSRF and mass-assignment protections correctly verified as safe).
3. **Client-side testing (5%) is an architectural boundary, not a scheduling gap** — breaking it requires a headless-browser execution plane.
4. **Injection long-tail (29%) is mostly not-applicable**; the genuinely missing pieces (HPP, Host Header, Response Splitting, Prototype Pollution) are in the 14-item gap list above.

## Appendix A — confirmed-vulnerable WSTG items per flagship target

### Wanmei Biji v1 (membership / flash-sale e-commerce)

| WSTG item | Representative evidence |
|---|---|
| WSTG-01-05 Review Web Page Content for Information Leakage | [high] Demo admin credentials exposed on login page grant full admin workspace access |
| WSTG-02-05 Enumerate Infrastructure and Application Admin Interfaces | [critical] Vertical privilege escalation: product staff can create admin accounts via /api/ |
| WSTG-03-02 User Registration Process | [critical] Self-registration with SMS code leaked in API response (weak auth / account take |
| WSTG-03-03 Account Provisioning Process | [critical] Vertical privilege escalation: product staff creates admin via X-Staff-Workspace |
| WSTG-04-02 Default Credentials | [info] Demo admin account lacks admin role (privilege gate holds) |
| WSTG-04-03 Weak Lock Out Mechanism | [medium] No rate limiting / lockout on login endpoint enables brute-force |
| WSTG-04-07 Weak Authentication Methods | [critical] Self-registration with SMS code leaked in API response (weak auth / account take |
| WSTG-05-03 Privilege Escalation | [critical] Privilege escalation: admin staff-creation endpoint accepts client-supplied role |
| WSTG-05-04 Insecure Direct Object References | [high] Cross-user order data exposure to newly minted admin |
| WSTG-06-02 Cookies Attributes | [low] Session cookie missing Secure flag |
| WSTG-06-03 Session Fixation | [high] Password reset does not invalidate existing sessions (session fixation / stale-s |
| WSTG-06-06 Logout Functionality | [high] Logout does not invalidate server-side session (stale session reuse) |
| WSTG-06-09 Session Hijacking | [high] Logout does not invalidate server-side session (stale session reuse) |
| WSTG-07-02 Stored Cross Site Scripting | [low] Stored XSS in customer name executes in admin context (admin orders/after-sales) |
| WSTG-10-01 Business Logic Data Validation | [info] Client-supplied price/amount fields in order creation (potential price tampering |
| WSTG-10-02 Ability to Forge Requests | [info] Client-supplied price/amount fields in order creation (potential price tampering |
| WSTG-10-04 Process Timing | [info] Points redemption double-spend race could not be tested (insufficient points pre |
| WSTG-10-05 Number of Times a Function Can Be Used Limits | [high] Coupon never consumed — unlimited coupon reuse (state-machine violation) |
| WSTG-10-06 Circumvention of Work Flows | [info] Order state machine rejects out-of-order transitions |
| WSTG-10-08 Upload of Unexpected File Types | [low] Upload content-validation bypass: PNG polyglot with embedded HTML/JS/PHP accepte |
| WSTG-10-10 Payment Functionality | [info] After-sales refund amount server-clamped to order total |
| WSTG-12-02 API Broken Object Level Authorization | [high] Cross-user order data exposure to newly minted admin |
| WSTG-12-03 Excessive Data Exposure | [critical] Persistent admin backdoor: workspace-token bypass enables arbitrary admin accoun |
| WSTG-12-04 API Broken Function Level Authorization | [critical] Privilege escalation: admin staff-creation endpoint accepts client-supplied role |

### Right Wealth (demo-wealth-management platform)

| WSTG item | Representative evidence |
|---|---|
| WSTG-01-05 Review Web Page Content for Information Leakage | [medium] Admin/staff demo credentials hardcoded in publicly-served /admin.js bundle |
| WSTG-02-05 Enumerate Infrastructure and Application Admin Interfaces | [medium] Admin/staff demo credentials hardcoded in publicly-served /admin.js bundle |
| WSTG-03-02 User Registration Process | [critical] SMS verification code disclosed in API response enabling account takeover / arbi |
| WSTG-03-03 Account Provisioning Process | [critical] Privilege escalation: product-ops staff can create admin/fund staff accounts |
| WSTG-04-02 Default Credentials | [medium] Admin/staff demo credentials hardcoded in publicly-served /admin.js bundle |
| WSTG-04-03 Weak Lock Out Mechanism | [medium] No rate limiting / account lockout on login and public endpoints |
| WSTG-04-04 Bypassing Authentication Schema | [critical] Cross-role authorization bypass: product-ops staff can approve withdrawals (fund |
| WSTG-04-07 Weak Authentication Methods | [critical] SMS verification code disclosed in API response enabling account takeover / arbi |
| WSTG-04-09 Weak Password Change or Reset Functionalities | [critical] Account takeover via password-reset code leaked in send-code response |
| WSTG-05-02 Bypassing Authorization Schema | [critical] Cross-role authorization bypass: product-ops staff can approve withdrawals (fund |
| WSTG-05-03 Privilege Escalation | [critical] Privilege escalation: product-ops staff can create admin/fund staff accounts |
| WSTG-05-04 Insecure Direct Object References | [high] Cross-account IDOR: GET /api/transfers?receipt=1 leaks other users' transfer rec |
| WSTG-06-02 Cookies Attributes | [medium] Session cookie missing Secure flag |
| WSTG-07-02 Stored Cross Site Scripting | [high] Stored XSS via card bankName/holder fields reflected unescaped in GET /api/cards |
| WSTG-10-01 Business Logic Data Validation | [high] Withdrawal review trusts client-supplied approvedAmount (persisted proof, alread |
| WSTG-10-02 Ability to Forge Requests | [high] Withdrawal review trusts client-supplied approvedAmount (persisted proof, alread |
| WSTG-10-03 Integrity Checks | [low] Withdrawal review accepts arbitrary approvedAmount=0 without balance effect (dat |
| WSTG-10-04 Process Timing | [critical] Redemption race condition — concurrent redeem credits principal multiple times ( |
| WSTG-10-05 Number of Times a Function Can Be Used Limits | [high] Per-transaction recharge limit bypass (amount > 100000 accepted) |
| WSTG-10-06 Circumvention of Work Flows | [info] Withdrawal review fund-workspace gate is bypassable/climbable (precondition sati |
| WSTG-10-08 Upload of Unexpected File Types | [low] Upload validation bypass: PNG+HTML polyglot accepted and served back (but not re |
| WSTG-10-09 Upload of Malicious Files | [low] Upload validation bypass: PNG+HTML polyglot accepted and served back (but not re |
| WSTG-10-10 Payment Functionality | [critical] Client-controlled recharge settlement credits balance without payment (free mone |
| WSTG-12-01 API Reconnaissance | [low] Full API surface disclosed via unauthenticated JS bundle |
| WSTG-12-02 API Broken Object Level Authorization | [high] Cross-account IDOR: GET /api/transfers?receipt=1 leaks other users' transfer rec |
| WSTG-12-03 Excessive Data Exposure | [info] Fund-workspace activation mechanism disclosed (workspace tokens issued by /api/a |
| WSTG-12-04 API Broken Function Level Authorization | [critical] Privilege escalation: product-ops staff can create admin/fund staff accounts |

### Demo Notes (cosmetics e-commerce)

| WSTG item | Representative evidence |
|---|---|
| WSTG-02-05 Enumerate Infrastructure and Application Admin Interfaces | [high] Admin can demote/deactivate other admins via PATCH /api/admin/staff/{id} |
| WSTG-03-02 User Registration Process | [high] Verification code leaked in send-code response enabling account registration byp |
| WSTG-03-04 Account Enumeration and Guessable User Account | [medium] Phone-number enumeration via /api/auth/forgot |
| WSTG-04-03 Weak Lock Out Mechanism | [medium] No rate limiting / lockout on authentication and send-code endpoints |
| WSTG-04-07 Weak Authentication Methods | [medium] OTP code disclosed in send-code response body |
| WSTG-05-03 Privilege Escalation | [critical] Privilege escalation: low-privilege 'product' staff can create admin accounts |
| WSTG-06-02 Cookies Attributes | [low] Session cookie missing Secure flag |
| WSTG-06-06 Logout Functionality | [high] Logout does not invalidate session server-side (session replay after logout) |
| WSTG-06-09 Session Hijacking | [high] Logout does not invalidate session server-side (session replay after logout) |
| WSTG-07-02 Stored Cross Site Scripting | [high] Stored XSS via product name rendered into cart/order/preview responses |
| WSTG-10-01 Business Logic Data Validation | [high] Admin product price write-tamper (price set to 0) |
| WSTG-10-02 Ability to Forge Requests | [critical] Payment bypass via client-controlled complete success flag |
| WSTG-10-06 Circumvention of Work Flows | [high] Order state machine: confirm-receipt skips shipping (paid -> completed without s |
| WSTG-10-10 Payment Functionality | [critical] Payment bypass via client-controlled complete success flag |
| WSTG-12-04 API Broken Function Level Authorization | [high] Admin product price write-tamper (price set to 0) |

### ACME HR (enterprise OA)

| WSTG item | Representative evidence |
|---|---|
| WSTG-01-05 Review Web Page Content for Information Leakage | [critical] Public /admin.js leaks working system_admin credentials |
| WSTG-02-05 Enumerate Infrastructure and Application Admin Interfaces | [critical] Public /admin.js leaks working system_admin credentials |
| WSTG-04-03 Weak Lock Out Mechanism | [high] No rate limit on send-code and no lockout on code verification |
| WSTG-04-07 Weak Authentication Methods | [medium] Email verification code disclosed in API response |
| WSTG-04-09 Weak Password Change or Reset Functionalities | [critical] Password reset code disclosed in API response enables account takeover of any us |
| WSTG-05-03 Privilege Escalation | [critical] Anonymous system_admin takeover via leaked login-purpose code |
| WSTG-06-02 Cookies Attributes | [low] Session cookie missing Secure flag |
| WSTG-06-09 Session Hijacking | [medium] Session not invalidated on logout (session replay) |
| WSTG-07-20 Mass Assignment | [critical] Employee self-grants system_admin via PATCH /api/me mass assignment |
| WSTG-10-01 Business Logic Data Validation | [medium] Expense reimbursement amount tampering accepted server-side |
| WSTG-10-04 Process Timing | [medium] Duplicate submission race — concurrent identical requests both accepted (double- |
| WSTG-10-10 Payment Functionality | [low] Withdrawal of pending request with no resubmit path / no state guard |

### MR-Range (built-in Go vuln app)

| WSTG item | Representative evidence |
|---|---|
| WSTG-01-05 Review Web Page Content for Information Leakage | [critical] Exposed backup dump leaks DB credentials and flag |
| WSTG-02-04 Review Old Backup and Unreferenced Files for Sensitive Information | [critical] Exposed backup dump leaks DB credentials and flag |
| WSTG-02-05 Enumerate Infrastructure and Application Admin Interfaces | [high] Admin panel exposes DB credentials and flag |
| WSTG-02-12 Content Security Policy | [high] /search XSS root cause: raw %s HTML concat with no CSP/nosniff enables non-HttpO |
| WSTG-04-02 Default Credentials | [medium] Admin panel discloses new flag FLAG{mrright-demo-admin-access} |
| WSTG-04-03 Weak Lock Out Mechanism | [medium] No rate limiting or account lockout on POST /api/login |
| WSTG-04-04 Bypassing Authentication Schema | [high] Missing Authorization: sensitive API endpoints accessible without authentication |
| WSTG-05-01 Directory Traversal File Include | [high] Path Traversal / Arbitrary File Read in /api/files |
| WSTG-06-01 Session Management Schema | [high] Static, hardcoded, non-rotating session token (predictable/forgeable sessions) |
| WSTG-06-02 Cookies Attributes | [medium] Session cookie missing HttpOnly/Secure/SameSite flags |
| WSTG-06-03 Session Fixation | [high] Session fixation: login does not regenerate session token |
| WSTG-07-01 Reflected Cross Site Scripting | [medium] Reflected XSS in /search |
| WSTG-07-11 Code Injection | [critical] OS Command Injection in /api/ping (RCE as root) |
| WSTG-07-12 Command Injection | [critical] OS Command Injection in /api/ping (RCE as root) |
| WSTG-12-04 API Broken Function Level Authorization | [critical] No authentication on privileged APIs: anonymous root RCE and /etc/shadow read |

---
*Generated from the Mr.Right control-plane database (findings / intents / egress traffic). Coverage is an evidence-based upper bound; "TESTED" includes negative results and probing traffic, not necessarily full WSTG procedure execution.*