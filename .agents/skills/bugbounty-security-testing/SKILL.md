---
name: bugbounty-security-testing
description: >-
  Structured security-testing methodology and vulnerability taxonomy (Chapters 1–19 of the
  Complete Bug Bounty Security Testing Handbook). Use when planning or executing BugArena
  site/project audits, reconnaissance, web/API/cloud/network/client-side/AI-MCP security checks,
  or validating and documenting security findings safely.
---

# Bug Bounty Security Testing (Chapters 1–19)

## Safety & Accuracy Guardrails
1. **Authorization First:** Test only systems you own, intentionally vulnerable labs, or assets explicitly in scope. Respect rate limits, exclusions, and data-handling rules.
2. **Prohibited Actions:** Never access real users' private data, disrupt production services, perform destructive actions, exfiltrate data, persist access, or use real stolen credentials. Use synthetic records and test accounts.
3. **Alert ≠ Vulnerability:** A scanner alert, unusual response, exposed banner, missing header, or changed status code is not automatically a vulnerability. Independently validate **security impact, exploitability, scope, and root cause**.
4. **Sanitized Evidence:** Record affected in-scope URL/component, test identity/role, sanitized request/response, timestamp, preconditions, observed vs. expected result, and repeatability. **Strip all cookies, tokens, PII, and secrets before sharing.**

## Authorized BugArena Session Workflow (`full_access` & `deep_scan`)

BugArena enforces authorization through `AccessPolicy` (`session_prepare` -> `session_confirm`) before any outbound fetch or active probe (`policy.assert_action_allowed(...)`).

1. **Prepare Session:** Call `session_prepare` to detect available browsers and obtain the authorization questionnaire.
2. **Confirm Authorization Gate:** Call `session_confirm` with explicit scope and authorization answers:
   - **`site_url`:** Target `http://` or `https://` origin.
   - **`authorization`:** Must be `"own"` (you own the target/lab) or `"written_permission"` (explicit written authorization/in-scope program). Without `"own"` or `"written_permission"`, `AccessPolicy` forces `access_level="passive"` and `deep_scan=False`.
   - **`access_level`:** Set `"full_access"` only when `authorization` is `"own"` or `"written_permission"`; otherwise use `"passive"`.
   - **`deep_scan`:** Set `deep_scan=True` (top-level or under `scope.deep_scan=True` / `scope.mode="deep_scan"`). `deep_scan` is enabled only when `effective_access == "full_access"`.
   - **Scope Bounds:** Configure `max_rps` (capped at `2.0` in passive mode), `respect_robots_txt`, `allow_subdomains`, `max_pages` (`1..200`), and `user_only_stop` to match program rules.
3. **Execute & Verify:** Run `site_audit_start` / `site_audit_round` or `project_audit_start` within the confirmed session token, then validate candidate findings (`finding_verify`) and generate sanitized reports (`report_build` / `audit_report`).

## Per-Test Evaluation Structure
For every check, verify:
- **Definition & Capability:** What the check detects (without assuming impact).
- **Safe Check:** Bounded validation using owned test accounts, synthetic data, or a lab.
- **Expected Secure Behavior:** Server/client enforces policy, rejects unauthorized/malformed operations, and leaks no out-of-scope data.
- **Typical Remediation:** Enforce control at trusted server-side boundary, allowlist/schema-validate inputs, apply least privilege, use safe framework APIs, log without secrets, add regression tests.

## Chapter Index (Chapters 1–19)

### Part I: Discovery, Identity & Access ([references/chapters-01-to-10.md](./references/chapters-01-to-10.md))
1. **Reconnaissance & Attack-Surface Discovery (1.1–1.15):** Subdomain/DNS enum, passive/active recon, port scanning, tech fingerprinting, crawling, directory/endpoint/parameter discovery, JS analysis, source maps, git/backup exposure, cloud assets.
2. **Authentication Testing (2.1–2.18):** Username enum, weak passwords, brute-force/lockout, credential-stuffing defenses, password reset & token leakage, MFA bypass/fatigue, OTP reuse/expiration/rate-limiting, remember-me, OAuth misconfig, account recovery, email verification, registration abuse, auth downgrade.
3. **Authorization & Access-Control Testing (3.1–3.14):** IDOR, BOLA, BFLA, BOPLA, horizontal/vertical privilege escalation, forced browsing, missing authz, role manipulation, tenant isolation, file access control, admin endpoints, ownership validation, mass assignment.
4. **Session Management Testing (4.1–4.13):** Session fixation, hijacking exposure, expiration, logout invalidation, concurrent sessions, cookie security (`Secure`/`HttpOnly`/`SameSite`), token predictability, JWT expiration/signature/algorithm confusion, refresh token rotation, CSRF token validation, session revocation.
5. **Injection Vulnerability Testing (5.1–5.18):** SQLi (classic, blind, time-based, union, error-based), NoSQLi, LDAP, XPath, OS command, SSTI, Expression Language, CRLF, HTTP header, XXE, code injection, CSV injection, email header injection, SSI.
6. **Cross-Site Scripting (XSS) Testing (6.1–6.11):** Reflected, stored, DOM-based, blind, self-XSS, mutation XSS, HTML/JS/attribute injection, context-based XSS, CSP bypass.
7. **CSRF & Browser Security (7.1–7.12):** CSRF, login/logout CSRF, SameSite cookie misconfig, clickjacking, CORS misconfig, origin validation bypass, `postMessage`, open redirect, DOM clobbering, web cache deception & poisoning.
8. **Server-Side Request Forgery (SSRF) (8.1–8.9):** Basic, blind, internal network, cloud metadata, DNS-based, redirect-based, filter bypass, protocol-based, host validation bypass.
9. **API Security Testing (9.1–9.17):** BOLA, BFLA, BOPLA, broken API auth, mass assignment, excessive data exposure, rate-limit & resource-consumption testing, API inventory & versioning, GraphQL (introspection, authz, batching), WebSocket (authz, origin validation), unsafe third-party API consumption, schema validation.
10. **File Upload & Download Security (10.1–10.12):** Unrestricted upload, MIME/extension/double-extension validation, path traversal, Zip Slip, stored file XSS, file overwrite, unauthorized download, public file exposure, malware scanning, size restriction.

### Part II: Logic, Data, Infrastructure & Emerging Tech ([references/chapters-11-to-19.md](./references/chapters-11-to-19.md))
11. **Business Logic Testing (11.1–11.15):** Price/quantity manipulation, coupon abuse, payment bypass/replay, workflow bypass, negative values, limit manipulation, balance manipulation, referral/free-trial/reservation/refund abuse, inventory race, privilege workflow abuse.
12. **Cryptography & Sensitive Data (12.1–12.12):** Weak encryption/hashing, password storage, hardcoded secrets, API/private key exposure, TLS config, certificate validation, sensitive data in URLs/logs, insecure randomness, key management.
13. **Security Misconfiguration (13.1–13.15):** Debug mode, default credentials, directory listing, security headers, verbose errors, stack traces, HTTP methods, admin interfaces, CORS, backup exposure, unnecessary services, insecure defaults, dependency/container/CI-CD misconfig.
14. **Information Disclosure (14.1–14.12):** PII/email/internal IP/technology/source-code/env-var/git-history/error-based/DB-error/cloud-config/search-indexed-PII/backup exposure.
15. **Race Condition Testing (15.1–15.10):** TOCTOU, double spending/redemption, duplicate purchase, password-reset/account-creation/inventory/payment-callback/file-write/state-transition races.
16. **Client-Side Security (16.1–16.13):** DOM XSS, prototype pollution, localStorage/sessionStorage/IndexedDB exposure, sensitive data in JS, client-side authz, insecure `postMessage`, source maps, DOM clobbering, clickjacking, browser cache exposure, CSP.
17. **Cloud Security (17.1–17.12):** S3/Azure Blob exposure, Firebase rules, Supabase RLS, IAM misconfig, public DBs, secret manager, serverless functions, container registry, K8s RBAC, cloud metadata protection, storage encryption.
18. **Network Security (18.1–18.10):** Open ports, service enum, TLS/SSH config, DNS misconfig, subdomain takeover, firewall misconfig, exposed DB ports, unnecessary services, network segmentation.
19. **Advanced & Emerging Vulnerability Testing (19.1–19.22):** HTTP request smuggling, response splitting, web cache poisoning/deception, host header injection, password reset poisoning, insecure deserialization, prototype pollution, GraphQL, WebSocket hijacking, WebAssembly, cache key confusion, OAuth account linking, JWT key confusion, Web LLM prompt injection, indirect prompt injection, **MCP tool authorization/input validation/confused deputy/data exfiltration**, dependency confusion, software supply chain security.
