# Security Testing Taxonomy: Chapters 11–19

Each entry specifies **Definition** and **Safe Check**. Across all entries:
- **Expected Secure Behavior:** Enforce policy at the trusted server/client boundary, reject unauthorized or malformed operations, and never disclose data outside caller permission.
- **Evidence to Record:** Affected in-scope URL/component, test identity/role, sanitized request/response, timestamp, preconditions, observed vs. expected result, repeatability (redact cookies, tokens, PII, secrets).
- **Typical Remediation:** Server-side enforcement, allowlist/schema validation, least privilege, safe framework APIs, secret-free security logging, regression tests.

---

## 11. Business Logic Testing
Examine whether application rules hold when workflows, limits, and concurrent actions are manipulated.

- **11.1 Price Manipulation:** Client values influence authoritative price. *Safe check:* Change displayed price in sandbox checkout; verify server recalculates from trusted catalog.
- **11.2 Quantity Manipulation:** Order quantity validation bypassed. *Safe check:* Test zero, negative, fractional, excessive quantities in sandbox; validate server-side.
- **11.3 Coupon Abuse:** Discount rules allow unintended reuse, stacking, or eligibility. *Safe check:* Verify limits, eligibility, expiry, atomic redemption with test coupons/accounts.
- **11.4 Payment Bypass:** Order fulfilled without confirmed payment state. *Safe check:* Use payment sandbox; verify fulfillment depends on verified provider callback or server-side status.
- **11.5 Payment Replay:** Payment event/request processed more than once. *Safe check:* Replay sandbox callback with same event ID; verify idempotent processing.
- **11.6 Workflow Bypass:** Skip required steps in multi-stage process. *Safe check:* Attempt valid test actions out of sequence; verify server-side state-machine enforcement.
- **11.7 Negative Value Testing:** Negative numbers create unintended balances/credits. *Safe check:* Test negative values in sandbox; enforce numeric ranges and domain invariants.
- **11.8 Limit Manipulation:** Usage/transaction/quota limits altered or bypassed. *Safe check:* Test boundary values and concurrent usage on staging account.
- **11.9 Account Balance Manipulation:** Client input modifies financial balance. *Safe check:* Inspect server-side ledger logic; verify balance changes arise only from authorized transactions.
- **11.10 Referral Abuse:** Referral rewards claimed outside eligibility. *Safe check:* Test self-referral, repeat claims, attribution with test accounts.
- **11.11 Free Trial Abuse:** Trial eligibility repeatedly reset/claimed. *Safe check:* Test with controlled identities; verify durable server-side eligibility rules.
- **11.12 Reservation Abuse:** Booking rules allow conflicting/duplicate reservations. *Safe check:* Use staging inventory + concurrent test accounts to verify atomic availability checks.
- **11.13 Inventory Race:** Concurrent orders oversell limited inventory. *Safe check:* Run bounded concurrency test against staging stock; verify atomic reservation/decrement.
- **11.14 Privilege Workflow Abuse:** Approval/role workflows bypassed by unauthorized users. *Safe check:* Test approval transitions with separate requester/approver test roles.
- **11.15 Refund Abuse:** Refunds duplicated or requested without authz. *Safe check:* Use payment sandbox; verify ownership, refund caps, state checks, idempotency.

---

## 12. Cryptography and Sensitive Data
Primarily implementation and configuration review. Do not attempt to break production encryption by brute force.

- **12.1 Weak Encryption:** Outdated/unsuitable algorithms or modes. *Safe check:* Review crypto libraries, algorithms, key sizes, modes; prefer vetted modern AEAD.
- **12.2 Weak Hashing:** Passwords/integrity values use unsuitable hashes. *Safe check:* Review password hashing; use dedicated password-hashing scheme with per-password salts and suitable work factors.
- **12.3 Password Storage:** Passwords stored insecurely. *Safe check:* Inspect implementation/config; never store reversibly or in plaintext.
- **12.4 Hardcoded Secrets:** Credentials/tokens embedded in source/artifacts. *Safe check:* Scan owned repos and build outputs; rotate exposed secrets and move to secret manager.
- **12.5 API Key Exposure:** Keys exposed in client bundles/public repos. *Safe check:* Inspect frontend artifacts/repos; distinguish public publishable keys from privileged secrets.
- **12.6 Private Key Exposure:** Private crypto keys accessible to unauthorized parties. *Safe check:* Audit key storage and repo history; revoke and rotate exposed keys.
- **12.7 TLS Configuration:** Transport encryption permits weak protocols, ciphers, or certs. *Safe check:* Audit TLS config with approved scanners; enforce current protocol/cipher policy.
- **12.8 Certificate Validation:** Clients fail to verify server certs properly. *Safe check:* Review client networking code; confirm cert-chain and hostname verification remain enabled.
- **12.9 Sensitive Data in URLs:** Secrets leak via query strings, logs, history, referrers. *Safe check:* Inspect request URLs/telemetry; place secrets in headers/bodies and avoid logging.
- **12.10 Sensitive Data in Logs:** Logs contain credentials, tokens, PII unnecessarily. *Safe check:* Review structured logs and redaction rules with synthetic data.
- **12.11 Insecure Randomness:** Security tokens rely on predictable PRNG. *Safe check:* Review implementation for CSPRNG and adequate entropy.
- **12.12 Encryption Key Management:** Keys stored, rotated, or accessed insecurely. *Safe check:* Review KMS/HSM use, least privilege, rotation, backup, separation of duties.

---

## 13. Security Misconfiguration
Compare deployed settings against a secure baseline and operational needs.

- **13.1 Debug Mode Exposure:** Production debug interfaces reveal internals or allow unsafe ops. *Safe check:* Inspect prod settings/error responses; disable debug mode outside dev.
- **13.2 Default Credentials:** Services retain vendor/setup credentials. *Safe check:* Audit owned deployments; verify unique credentials before exposure.
- **13.3 Directory Listing:** Web server exposes directory contents. *Safe check:* Request controlled directory in staging; verify listing disabled where unrequired.
- **13.4 Security Headers:** Important browser security headers missing/weak. *Safe check:* Inspect responses for CSP, HSTS, `X-Content-Type-Options`, `Referrer-Policy`, framing controls.
- **13.5 Verbose Error Messages:** Errors disclose stack traces, queries, implementation details. *Safe check:* Trigger controlled invalid requests; verify generic client errors while details stay in protected logs.
- **13.6 Stack Trace Exposure:** Unhandled exceptions expose source paths and call stacks. *Safe check:* Exercise error paths in staging; verify prod responses sanitized.
- **13.7 HTTP Methods Testing:** Unnecessary/dangerous HTTP methods enabled. *Safe check:* Review `OPTIONS`/`Allow` behavior; test only documented methods; disable unused.
- **13.8 Admin Interface Exposure:** Management interfaces exposed beyond intended networks/identities. *Safe check:* Audit routes and network policies; require strong auth and restricted access.
- **13.9 CORS Misconfiguration:** Cross-origin rules trust unintended sites/credentials. *Safe check:* Review allowed origins and credential settings; use explicit allowlists.
- **13.10 Backup Exposure:** Old backups/configs publicly retrievable. *Safe check:* Audit deployment dirs and object storage; remove artifacts from public roots.
- **13.11 Unnecessary Services:** Unused services expand attack surface. *Safe check:* Compare running services with approved baseline; disable unnecessary listeners.
- **13.12 Insecure Defaults:** Framework/platform defaults weaken prod security. *Safe check:* Review deployment config against vendor security guidance.
- **13.13 Dependency Vulnerabilities:** Libraries contain known security defects. *Safe check:* Run dependency/SCA scanning; prioritize reachable, exploitable issues.
- **13.14 Container Misconfiguration:** Containers run with excessive privileges or unsafe mounts. *Safe check:* Review root use, capabilities, host mounts, secrets, network policy, image provenance.
- **13.15 CI/CD Misconfiguration:** Build pipelines expose secrets or permit unauthorized changes. *Safe check:* Review pipeline permissions, branch protection, artifact access, secret handling.

---

## 14. Information Disclosure
Demonstrate only with synthetic data.

- **14.1 PII Exposure:** Personal info returned/published beyond intended audience. *Safe check:* Inspect test-account API responses and pages for unnecessary personal fields.
- **14.2 Email Disclosure:** Email addresses exposed to users who don't need them. *Safe check:* Review profile, directory, API visibility settings with test accounts.
- **14.3 Internal IP Disclosure:** Internal network addresses revealed in headers, errors, diagnostics. *Safe check:* Inspect response metadata and error messages; remove unnecessary infra details.
- **14.4 Technology Disclosure:** Server/framework versions exposed unnecessarily. *Safe check:* Review banners/headers; assess whether disclosure creates material risk.
- **14.5 Source Code Disclosure:** App source files unintentionally public. *Safe check:* Inspect authorized deployment artifacts and source-map references.
- **14.6 Environment Variable Exposure:** Runtime config/secrets exposed via public endpoints/bundles. *Safe check:* Review build artifacts and config endpoints using synthetic secrets.
- **14.7 Git History Exposure:** Old commits reveal secrets/sensitive details. *Safe check:* Audit repo history; rotate secrets found in historical commits.
- **14.8 Error-Based Disclosure:** Error responses reveal internal state/sensitive data. *Safe check:* Test invalid inputs; confirm generic responses.
- **14.9 Database Error Disclosure:** DB engine errors/query details leak to users. *Safe check:* Review controlled failure responses; centralize sanitized error handling.
- **14.10 Cloud Configuration Exposure:** Cloud account/bucket/deployment details unintentionally public. *Safe check:* Audit public configuration and cloud resource policies.
- **14.11 PII in Search Results:** Sensitive pages/files indexed by public search engines. *Safe check:* Review owned domains' indexed pages and robots/cache behavior; remove public access at source.
- **14.12 Backup Data Exposure:** Historical data dumps/backups publicly accessible. *Safe check:* Audit storage and web roots; restrict access and securely dispose of stale backups.

---

## 15. Race Condition Testing
Use staging systems, controlled concurrency, and bounded tests.

- **15.1 TOCTOU:** State changes between check and use. *Safe check:* Coordinate two harmless ops around shared test resource in staging; verify atomicity.
- **15.2 Double Spending:** Concurrent transactions spend same balance more than once. *Safe check:* Use payment/balance sandbox with synthetic funds; verify atomic ledger updates.
- **15.3 Double Redemption:** Coupon/reward redeemed multiple times concurrently. *Safe check:* Use test coupon + bounded concurrent requests; enforce atomic one-time redemption.
- **15.4 Duplicate Purchase:** Concurrent submissions create duplicate orders/charges. *Safe check:* Submit same staging order concurrently; verify idempotency keys and duplicate prevention.
- **15.5 Race in Password Reset:** Concurrent resets produce inconsistent token/password state. *Safe check:* Run parallel reset requests on test accounts; verify token invalidation and deterministic final state.
- **15.6 Race in Account Creation:** Concurrent registrations bypass uniqueness constraints. *Safe check:* Register same test identifier concurrently; verify DB-level uniqueness.
- **15.7 Inventory Race:** Concurrent purchases oversell stock. *Safe check:* Use staging product with limited synthetic stock; verify atomic inventory reservation.
- **15.8 Payment Callback Race:** Duplicate/concurrent callbacks cause repeated fulfillment/refunds. *Safe check:* Replay sandbox event IDs concurrently; verify idempotent event processing.
- **15.9 File Write Race:** Concurrent writes corrupt/overwrite files. *Safe check:* Use disposable test files + concurrent updates; verify atomic writes, locking, version checks.
- **15.10 State Transition Race:** Concurrent workflow changes produce invalid states. *Safe check:* Trigger competing staging transitions; verify server-side state machine and transaction isolation.

---

## 16. Client-Side Security
Client-side code is untrusted; pair browser checks with server-side enforcement.

- **16.1 DOM XSS:** Browser code inserts attacker data into executable DOM contexts. *Safe check:* Trace URL/form sources to DOM sinks; use safe text APIs.
- **16.2 Prototype Pollution:** Untrusted keys alter JS object prototypes. *Safe check:* Review deep-merge/object-assignment functions; reject dangerous keys (`__proto__`, `constructor`, `prototype`), use safe maps.
- **16.3 Local Storage Exposure:** Sensitive info in script-readable `localStorage`. *Safe check:* Inspect test browser storage; avoid storing long-lived secrets or sensitive PII.
- **16.4 Session Storage Exposure:** Sensitive session info in `sessionStorage`. *Safe check:* Inspect test browser storage; assess exposure to XSS and same-origin scripts.
- **16.5 IndexedDB Exposure:** Sensitive records in browser DB without controls. *Safe check:* Inspect IndexedDB contents; ensure server authz remains authoritative.
- **16.6 Sensitive Data in JavaScript:** Secrets/sensitive business data embedded in frontend code. *Safe check:* Review production bundles; remove privileged credentials and unnecessary data.
- **16.7 Client-Side Authorization:** UI hides controls but server doesn't enforce permissions. *Safe check:* Call underlying API as lower-privilege test user; verify server-side denial.
- **16.8 Insecure `postMessage`:** Cross-window messages accepted without origin/schema checks. *Safe check:* Review listeners; validate `origin`, `source`, and message shape.
- **16.9 Source Map Exposure:** Production source maps reveal source/comments. *Safe check:* Inspect asset references and access controls; don't publish sensitive source maps.
- **16.10 DOM Clobbering:** Named DOM elements shadow expected properties. *Safe check:* Audit `window`/`document` named properties; use explicit element references.
- **16.11 Clickjacking:** UI embeddable/overlaid by another site. *Safe check:* Review `frame-ancestors` and `X-Frame-Options`.
- **16.12 Browser Cache Exposure:** Sensitive responses persist in browser/intermediary caches. *Safe check:* Inspect `Cache-Control`; test logout/account-switch with synthetic data.
- **16.13 Content Security Policy:** CSP fails to constrain script/resource execution. *Safe check:* Review directives, nonce/hash deployment, reporting; remove unsafe allowances.

---

## 17. Cloud Security
Evaluate within authorized account.

- **17.1 S3 Bucket Misconfiguration:** Object storage permissions expose/allow modification of unintended data. *Safe check:* Audit owned bucket policies, ACLs, public-access blocks, object-level permissions.
- **17.2 Azure Blob Exposure:** Blob containers/objects public beyond policy. *Safe check:* Review container access level, SAS token scope/expiry, storage firewall rules.
- **17.3 Firebase Rules Testing:** Security rules allow unintended reads/writes. *Safe check:* Use emulator/test project + authenticated identities with different claims to exercise every rule path.
- **17.4 Supabase RLS Testing:** Row Level Security fails to isolate user/tenant rows. *Safe check:* Use test users + `anon`/`authenticated` roles; verify `SELECT`/`INSERT`/`UPDATE`/`DELETE` policies.
- **17.5 IAM Misconfiguration:** Cloud identities have excessive permissions. *Safe check:* Review effective permissions and trust policies; apply least privilege.
- **17.6 Public Database Exposure:** DB services reachable publicly. *Safe check:* Audit firewall/security groups and auth from authorized external test point.
- **17.7 Secret Manager Exposure:** Secrets accessible to identities that don't require them. *Safe check:* Review secret policies, workload identity, audit logs.
- **17.8 Serverless Function Exposure:** Unintended invocation or excessive execution permissions. *Safe check:* Review invocation policies, auth, env secrets, execution role.
- **17.9 Container Registry Exposure:** Container images/metadata unintentionally public. *Safe check:* Audit registry visibility, image pull permissions, artifact contents.
- **17.10 Kubernetes RBAC Testing:** Cluster roles/service accounts grant excessive permissions. *Safe check:* Review `RoleBindings`/`ClusterRoleBindings`; test with least-privilege identities.
- **17.11 Cloud Metadata Protection:** Workloads reach metadata services without protections. *Safe check:* Review metadata service config, network egress, workload identity protections.
- **17.12 Storage Encryption Testing:** Stored data lacks required encryption/key controls. *Safe check:* Review encryption settings, key ownership, policy enforcement.

---

## 18. Network Security
Confirm scope and rate limits first.

- **18.1 Open Port Testing:** Finds reachable network ports. *Safe check:* Scan only authorized hosts conservatively; reconcile with service inventory.
- **18.2 Service Enumeration:** Identifies services/versions on exposed ports. *Safe check:* Use approved service detection; confirm with system owners.
- **18.3 TLS Weakness Testing:** Finds weak TLS protocol, cipher, or cert config. *Safe check:* Audit public endpoints with reputable TLS config checker.
- **18.4 SSH Configuration Testing:** Finds weak SSH settings or exposed admin access. *Safe check:* Review server config, allowed algorithms, auth, network restrictions.
- **18.5 DNS Misconfiguration:** Finds unsafe/inconsistent DNS config. *Safe check:* Review DNS records, delegation, DNSSEC, stale entries.
- **18.6 Subdomain Takeover:** Dangling DNS record points to claimable third-party resource. *Safe check:* Verify resource is genuinely unclaimed via provider's safe ownership process; do not claim third-party resource.
- **18.7 Firewall Misconfiguration:** Rules permit broader access than required. *Safe check:* Review effective inbound/outbound rules against documented baseline.
- **18.8 Exposed Database Ports:** DB listeners reachable from untrusted networks. *Safe check:* Check approved perimeter scans; restrict access to required app networks.
- **18.9 Unnecessary Service Exposure:** Services exposed without business need. *Safe check:* Compare scan results with approved architecture; disable/firewall unused services.
- **18.10 Network Segmentation Testing:** Network zones don't enforce intended isolation. *Safe check:* Use approved test hosts; verify only documented inter-zone paths reachable.

---

## 19. Advanced and Emerging Vulnerability Testing
Covers parser discrepancies, caches, identity federation, supply chain, and AI/LLM/MCP tool boundaries.

- **19.1 HTTP Request Smuggling:** Front-end and back-end HTTP parsers disagree on request boundaries. *Safe check:* Study in dedicated lab with controlled proxies; compare parser behavior and apply consistent HTTP normalization.
- **19.2 HTTP Response Splitting:** Untrusted input creates unintended response header boundaries. *Safe check:* Review header construction; reject CR/LF in header values.
- **19.3 Web Cache Poisoning:** Shared cache stores response influenced by unkeyed request data. *Safe check:* Use lab cache + synthetic headers; verify cache keys include all response-affecting inputs.
- **19.4 Web Cache Deception:** Cache stores sensitive dynamic responses under static-looking paths. *Safe check:* Test owned staging routes; verify private responses are not shared-cacheable.
- **19.5 Host Header Injection:** App trusts unvalidated `Host` or `X-Forwarded-Host` value. *Safe check:* Test controlled host values in staging; enforce trusted-host allowlist.
- **19.6 Password Reset Poisoning:** Reset links generated using attacker-controlled host info. *Safe check:* Inspect reset email construction; derive links from configured canonical origin.
- **19.7 Insecure Deserialization:** Untrusted serialized data reconstructed unsafely. *Safe check:* Review deserialization boundaries; use safe formats/schema validation; test only with benign lab objects.
- **19.8 Prototype Pollution:** Attacker-controlled object keys alter prototypes/app behavior. *Safe check:* Audit merge/parse logic; reject dangerous keys and use safe object construction.
- **19.9 GraphQL Security:** Schema, resolvers, or query controls expose unintended data/resource use. *Safe check:* Test resolver authz, depth/complexity limits, batching, error handling.
- **19.10 WebSocket Hijacking:** Browser establishes authenticated WebSocket from untrusted origin. *Safe check:* Review handshake origin checks, cookie behavior, per-message authz.
- **19.11 WebAssembly Security:** WASM modules or host interfaces contain unsafe memory/trust boundaries. *Safe check:* Review imported functions, memory bounds, validation, sensitive host capabilities.
- **19.12 Cache Key Confusion:** Different request forms map to same cache key despite different semantics. *Safe check:* Compare normalized paths, headers, query params, and `Vary` behavior in lab.
- **19.13 OAuth Account Linking:** Account linking associates identities without sufficient proof/state validation. *Safe check:* Use controlled identities; test reauthentication, issuer, email-verification, CSRF/state controls.
- **19.14 JWT Key Confusion:** JWT verifier accepts key/algorithm in unsafe/ambiguous way. *Safe check:* Review fixed algorithm allowlists, key type binding, issuer/audience checks.
- **19.15 Web LLM Prompt Injection:** Untrusted input causes LLM-integrated app to ignore instruction boundaries. *Safe check:* Use harmless test instructions in sandbox; check whether model output can trigger unauthorized actions.
- **19.16 Indirect Prompt Injection:** Instructions embedded in retrieved content influence AI system/agent. *Safe check:* Use controlled documents and synthetic data; verify retrieved text is treated as untrusted data.
- **19.17 MCP Tool Authorization:** MCP tool performs operation without validating caller permissions. *Safe check:* Test tools with distinct authorized/unauthorized identities and synthetic resources.
- **19.18 MCP Tool Input Validation:** Tool arguments malformed, ambiguous, or outside permitted constraints. *Safe check:* Submit invalid types, boundary values, unexpected fields in local test harness.
- **19.19 MCP Confused Deputy:** Tool uses its own authority to perform action caller isn't allowed to request. *Safe check:* Trace delegated identity and permission checks; verify tools enforce caller-specific authz.
- **19.20 MCP Data Exfiltration:** Agent/tool path discloses data to unauthorized destination/caller. *Safe check:* Use synthetic canary data and controlled destinations; verify data-flow and output controls.
- **19.21 Dependency Confusion:** Build systems resolve package from unintended registry/namespace. *Safe check:* Audit registry precedence, package namespaces, lockfiles, dependency pinning.
- **19.22 Software Supply Chain Security:** Build inputs, artifacts, or update channels can be tampered with. *Safe check:* Review provenance, signatures, CI permissions, dependency integrity, reproducible build controls.
