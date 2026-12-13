# Security Testing Taxonomy: Chapters 1–10

Each entry specifies **Definition** and **Safe Check**. Across all entries:
- **Expected Secure Behavior:** Enforce policy at the trusted server/client boundary, reject unauthorized or malformed operations, and never disclose data outside caller permission.
- **Evidence to Record:** Affected in-scope URL/component, test identity/role, sanitized request/response, timestamp, preconditions, observed vs. expected result, repeatability (redact cookies, tokens, PII, secrets).
- **Typical Remediation:** Server-side enforcement, allowlist/schema validation, least privilege, safe framework APIs, secret-free security logging, regression tests.

---

## 1. Reconnaissance and Attack-Surface Discovery
Separate passive discovery from active interaction; verify asset ownership before probing.

- **1.1 Subdomain Enumeration:** Discovers hostnames beneath an approved domain. *Safe check:* Compare DNS-derived names with asset inventory; verify resolution and scope.
- **1.2 DNS Enumeration:** Identifies DNS records and relationships. *Safe check:* Inspect A, AAAA, CNAME, MX, NS, TXT, CAA records for authorized domains; note stale records.
- **1.3 Passive Reconnaissance:** Collects public info without probing. *Safe check:* Review certificate-transparency logs, search indexes, archived pages, public docs.
- **1.4 Active Reconnaissance:** Interacts with in-scope systems to map exposed surface. *Safe check:* Visit approved hosts, request normal pages, record routes/headers/linked resources without stressing services.
- **1.5 Port Scanning:** Identifies reachable network ports. *Safe check:* Run conservative scan on lab or explicitly authorized IP range; compare with approved service inventory.
- **1.6 Technology Fingerprinting:** Identifies server, framework, platform tech. *Safe check:* Inspect response headers, HTML, static assets, error pages; treat version guesses as hypotheses until corroborated.
- **1.7 Web Crawling:** Discovers reachable pages and links. *Safe check:* Crawl test app with rate-limited crawler; compare discovered routes with sitemap/navigation.
- **1.8 Directory Enumeration:** Checks for exposed/guessable paths. *Safe check:* Check small approved path list for admin, docs, backup, upload locations in lab/authorized host.
- **1.9 Endpoint Discovery:** Identifies app and API routes. *Safe check:* Inspect browser network traffic, frontend code, API docs, app links to build endpoint inventory.
- **1.10 Parameter Discovery:** Identifies request parameters and input fields. *Safe check:* Record query, path, form, JSON, header parameters from normal workflows.
- **1.11 JavaScript Analysis:** Finds client-side routes, API calls, embedded info. *Safe check:* Download public JS bundles from in-scope app; search for route definitions, feature flags, exposed config.
- **1.12 Source Map Exposure:** Checks whether production `.map` files reveal original source. *Safe check:* Inspect `.map` references, check public retrievability, assess exposed source/secrets.
- **1.13 Git Exposure:** Checks whether repository metadata/files are publicly served. *Safe check:* Check org's own web root for accidental repo metadata; do not retrieve unrelated private data.
- **1.14 Backup File Discovery:** Finds publicly exposed backup artifacts. *Safe check:* Review authorized web directories/deployment artifacts for stale archives, DB dumps, config backups.
- **1.15 Cloud Asset Discovery:** Identifies cloud-hosted resources for approved org. *Safe check:* Reconcile known cloud domains, storage endpoints, public services against authorized cloud inventory.

---

## 2. Authentication Testing
Test all login, recovery, verification, MFA, API, and alternate auth paths.

- **2.1 Username Enumeration:** Responses reveal which account identifiers exist. *Safe check:* Compare registered vs. unregistered controlled identifiers across response text, status, timing, recovery.
- **2.2 Weak Password Policy:** Rules permit easily guessed credentials. *Safe check:* Review registration/password-change policy with test accounts (min length, blocklists).
- **2.3 Brute-Force Protection:** Controls against repeated guesses. *Safe check:* With test account + written permission, verify throttling, progressive delays, alerts, safe lockout using very small attempt count.
- **2.4 Account Lockout:** Repeated failures trigger protection without enabling DoS. *Safe check:* Confirm documented thresholds, recovery process, resistance to lockout abuse on test account.
- **2.5 Credential-Stuffing Protection:** Defenses against breached credentials. *Safe check:* Review rate limits, risk-based challenges, MFA, breached-password controls; never test real third-party lists.
- **2.6 Password Reset Security:** Identity verification and token lifecycle in recovery. *Safe check:* Request reset for test account; verify token entropy, expiry, single use, account binding, invalidation after change.
- **2.7 Password-Reset Token Leakage:** Reset secrets leak via URLs, logs, referrers. *Safe check:* Inspect browser history, referrer behavior, analytics, app logs, third-party requests in test reset flow.
- **2.8 MFA Bypass:** Alternate flows skip MFA. *Safe check:* Compare normal login, remembered-device, recovery, API, legacy login paths for consistent MFA enforcement.
- **2.9 MFA Fatigue:** Repeated push requests pressure users into approval. *Safe check:* Review request throttling, number matching, notification context, automatic suppression.
- **2.10 OTP Reuse:** One-time code accepted more than once. *Safe check:* Submit same valid OTP twice on test account; verify second attempt rejected.
- **2.11 OTP Expiration:** Time-limited codes stop working after validity window. *Safe check:* Generate test OTP, wait past documented validity, verify rejection.
- **2.12 OTP Rate Limiting:** Repeated OTP guesses constrained. *Safe check:* Verify per-account/per-session attempt limits and safe counter resets.
- **2.13 Remember-Me Security:** Persistent login token handling. *Safe check:* Inspect persistent cookies for entropy, expiry, `Secure`, `HttpOnly`, `SameSite`; test revocation on logout/password change.
- **2.14 OAuth Misconfiguration:** Authorization-code and IdP integration controls. *Safe check:* Review exact redirect URI matching, `state` validation, PKCE, issuer/audience checks, token handling with test clients.
- **2.15 Account-Recovery Abuse:** Recovery procedures manipulated for takeover. *Safe check:* Test controlled recovery; verify recovery factors cannot change without adequate proof.
- **2.16 Email-Verification Bypass:** Unverified accounts access gated features. *Safe check:* Attempt gated actions before/after verification on test account; verify server-side enforcement.
- **2.17 Registration Abuse:** Automated/repeated account creation controls. *Safe check:* Review CAPTCHA/risk controls, rate limits, email verification, abuse monitoring with test identities.
- **2.18 Authentication Downgrade:** Weaker alternate auth paths undermine stronger login. *Safe check:* Compare mobile, web, API, legacy, recovery paths for equivalent policy enforcement.

---

## 3. Authorization and Access-Control Testing
Verify whether specific authenticated identity may perform specific action on specific object.

- **3.1 IDOR:** Exposed object identifier lacks permission check. *Safe check:* Create two test users with separate records; request User B's record as User A; confirm denial.
- **3.2 BOLA:** API caller accesses/modifies unowned object. *Safe check:* Compare read/update/delete across two test API accounts' objects.
- **3.3 BFLA:** User invokes function reserved for another role. *Safe check:* Compare regular-user and admin API operations with controlled roles; verify server-side authz per function.
- **3.4 BOPLA:** Sensitive/restricted object fields read or changed improperly. *Safe check:* Inspect API responses and submit permitted test updates; verify confidential fields omitted and protected fields immutable.
- **3.5 Horizontal Privilege Escalation:** Access another user's resources at same privilege level. *Safe check:* Attempt cross-account reads/modifications between two equivalent test accounts.
- **3.6 Vertical Privilege Escalation:** Lower-privilege user performs higher-privilege actions. *Safe check:* Compare regular vs. test admin account; verify server-side role checks.
- **3.7 Forced Browsing:** Reach restricted resource via direct URL. *Safe check:* Request restricted test route as unauthenticated or lower-privilege user.
- **3.8 Missing Authorization:** Protected endpoint omits access-control decision. *Safe check:* Repeat test request without credentials and with lower-privilege identity; verify denial.
- **3.9 Role Manipulation:** Alter role/privilege attributes without authz. *Safe check:* Submit unexpected role fields in controlled profile update; verify trusted role state is server-managed.
- **3.10 Tenant Isolation:** Data/actions cross tenant boundaries. *Safe check:* Create two test tenants; attempt cross-tenant access using valid unrelated credentials.
- **3.11 File Access Control:** Private uploaded files accessible without permission. *Safe check:* Upload private test files under separate accounts; compare direct-link access.
- **3.12 Admin Endpoint Exposure:** Admin routes reachable by unauthorized users. *Safe check:* Request known admin routes using test roles; verify server-side denial.
- **3.13 Object Ownership Validation:** Server fails to verify caller ownership/delegation. *Safe check:* Attempt operations on another test user's object; verify ownership/ACL checks.
- **3.14 Mass Assignment:** Server binds untrusted request fields to internal model properties without allowlist. *Safe check:* Submit extra harmless fields (e.g., display preference); verify `role`, `owner`, `billing` cannot be set.

---

## 4. Session Management Testing
Evaluate token creation, transport, rotation, expiry, revocation, and logout.

- **4.1 Session Fixation:** Attacker sets victim's pre-auth session ID. *Safe check:* Compare session IDs before/after login; verify rotation on auth and privilege changes.
- **4.2 Session Hijacking Exposure:** Session tokens stolen/reused via weak transport/storage. *Safe check:* Inspect cookie transport, script accessibility, URL token exposure, revocation using test sessions.
- **4.3 Session Expiration:** Session remains valid past intended lifetime. *Safe check:* Test idle and absolute expiry on test account against documented policy.
- **4.4 Logout Invalidation:** Logout fails to invalidate server-side session/token. *Safe check:* Log out, replay old test session, verify protected operations rejected.
- **4.5 Concurrent Session Testing:** Handling of simultaneous sessions. *Safe check:* Sign in on two test clients; verify documented session policy.
- **4.6 Cookie Security:** Security attributes on sensitive cookies. *Safe check:* Inspect `Set-Cookie` for `Secure`, `HttpOnly`, `SameSite`, appropriate `Path`/`Domain`, sensible expiry.
- **4.7 Token Predictability:** Session/reset tokens lack unpredictability. *Safe check:* Review token-generation code and CSPRNG source; do not infer from small sample.
- **4.8 JWT Expiration:** Expired JWTs not rejected. *Safe check:* Submit controlled token past `exp` claim; verify API rejects it.
- **4.9 JWT Signature Validation:** Token signatures not verified properly. *Safe check:* Review server verification code and test invalidly signed tokens in lab.
- **4.10 JWT Algorithm Confusion:** Verifier accepts unsafe/attacker-selected algorithms or keys. *Safe check:* Review explicit algorithm allowlist, key type binding, library config.
- **4.11 Refresh Token Rotation:** Refresh tokens not rotated/invalidated. *Safe check:* Refresh test session; verify previous refresh token cannot be reused.
- **4.12 CSRF Token Validation:** Anti-CSRF tokens missing/unvalidated on state-changing actions. *Safe check:* Test missing, malformed, wrong-session, replayed tokens with test accounts.
- **4.13 Session Revocation:** Sessions not invalidated after security events. *Safe check:* Revoke test session from account settings/admin controls; verify it stops working.

---

## 5. Injection Vulnerability Testing
Validate server-side data flow; enforce parameterization and safe APIs.

- **5.1 SQL Injection (SQLi):** Untrusted input alters SQL structure/meaning. *Safe check:* In lab, use harmless input variations in DB-backed fields; inspect query construction for parameterization.
- **5.2 Blind SQL Injection:** Results inferred from behavior. *Safe check:* Compare controlled true/false conditions in deliberately vulnerable lab; validate with server-side evidence.
- **5.3 Time-Based SQL Injection:** Inferred via controlled response delays. *Safe check:* In lab only, compare repeatable timing against baseline ruling out network noise.
- **5.4 Union-Based SQL Injection:** Combines attacker query results with app result set. *Safe check:* Review SQL construction in local training lab; confirm parameterization.
- **5.5 Error-Based SQL Injection:** DB errors reveal query/data. *Safe check:* Send controlled invalid input in lab; inspect for DB error leaks; fix with parameterized queries + safe errors.
- **5.6 NoSQL Injection:** Untrusted input alters NoSQL query/operator structure. *Safe check:* Test type validation and query construction locally; verify clients cannot submit query operators.
- **5.7 LDAP Injection:** Input alters LDAP search filters. *Safe check:* Inspect filter construction in test directory; apply escaping and parameterized directory APIs.
- **5.8 XPath Injection:** Input alters XPath expression. *Safe check:* Use lab XML dataset; verify query values safely bound/escaped.
- **5.9 OS Command Injection:** Untrusted input alters OS command. *Safe check:* Review process-spawning code; use harmless args in local lab to verify argument separation and allowlisting.
- **5.10 Server-Side Template Injection (SSTI):** Untrusted input evaluated as template expression. *Safe check:* Test harmless arithmetic in sandbox template app; verify user data treated as data.
- **5.11 Expression Language Injection:** Untrusted input evaluated by expression engine. *Safe check:* Review dynamic expression evaluation; test benign expressions locally.
- **5.12 CRLF Injection:** CR/LF characters cause unintended HTTP header or log boundaries. *Safe check:* Inspect response headers/logs on local test endpoint; reject/encode control chars.
- **5.13 HTTP Header Injection:** Untrusted values influence response headers. *Safe check:* Test controlled header values locally; use framework APIs and strict validation.
- **5.14 XML External Entity (XXE):** XML parser processes external entities. *Safe check:* Test harmless test entities on local lab XML parser; disable external entities/DTDs.
- **5.15 Code Injection:** Untrusted input evaluated as executable code. *Safe check:* Audit dynamic `eval`/`exec` with harmless lab inputs; replace with safe APIs.
- **5.16 CSV Injection:** Spreadsheet software interprets CSV cells as formulas. *Safe check:* Export test strings starting with formula triggers; verify safe neutralization on export.
- **5.17 Email Header Injection:** Untrusted input adds/changes email headers. *Safe check:* Test newline handling in controlled email forms; validate addresses, reject CR/LF.
- **5.18 Server-Side Includes (SSI) Injection:** Untrusted input interpreted as SSI directives. *Safe check:* Review SSI-enabled directories/templates in lab; disable SSI for untrusted content.

---

## 6. Cross-Site Scripting (XSS) Testing
Identify input source, transformation, sink, and victim browser context.

- **6.1 Reflected XSS:** Input immediately reflected in executable browser context. *Safe check:* Use harmless marker payload on test page; verify context-aware encoding.
- **6.2 Stored XSS:** Attacker content stored and executed in another user's browser. *Safe check:* Submit harmless markup in test comment/profile; inspect rendered view as second test user.
- **6.3 DOM-Based XSS:** Client-side JS moves untrusted data into unsafe DOM sink. *Safe check:* Trace URL fragments to sinks like `innerHTML`; use `textContent` or safe DOM APIs.
- **6.4 Blind XSS:** Injected content executes later in separate interface/context. *Safe check:* Use controlled callback endpoint in authorized lab with synthetic payloads.
- **6.5 Self-XSS:** Script executes only in user's own browser. *Safe check:* Determine if behavior can cross user boundaries or be triggered via victim-facing workflow.
- **6.6 Mutation XSS:** Browser parsing/DOM mutation turns sanitized markup executable. *Safe check:* Test sanitizer with dedicated lab corpus; ensure context-aware sanitization.
- **6.7 HTML Injection:** Untrusted input alters markup without script execution. *Safe check:* Use harmless markup markers; encode text and sanitize allowed rich text.
- **6.8 JavaScript Injection:** Untrusted data inserted into executable JS contexts. *Safe check:* Review inline script construction; use safe serialization instead of string concatenation.
- **6.9 Attribute Injection:** Untrusted data changes/creates HTML attributes. *Safe check:* Test quoted/unquoted attribute contexts in lab; apply context-specific encoding.
- **6.10 Context-Based XSS:** Encoding incorrect for HTML, attribute, JS, CSS, or URL context. *Safe check:* Identify exact sink context; verify matching encoding and safe API.
- **6.11 CSP Bypass:** Content Security Policy ineffective due to unsafe directives/trust assumptions. *Safe check:* Inspect CSP directives, nonces, hashes, wildcards, `unsafe-inline`/`unsafe-eval` with browser tooling.

---

## 7. CSRF and Browser Security
- **7.1 CSRF:** Victim browser induced to perform authenticated state-changing action. *Safe check:* Test harmless preference change from cross-site context in lab; verify anti-CSRF tokens & origin checks.
- **7.2 Login CSRF:** Victim forced into attacker-controlled account/session. *Safe check:* Inspect login CSRF protections, state, origin validation with two test accounts.
- **7.3 Logout CSRF:** Cross-site request triggers unwanted logout. *Safe check:* Review logout method/protections; verify cross-site pages cannot trigger state changes.
- **7.4 SameSite Cookie Misconfiguration:** Allows unintended cross-site cookie sending. *Safe check:* Inspect cookie attributes; use `Lax`/`Strict` where compatible.
- **7.5 Clickjacking:** Page framed and users tricked into clicking hidden controls. *Safe check:* Inspect CSP `frame-ancestors` and `X-Frame-Options`; test framing only on local/authorized page.
- **7.6 CORS Misconfiguration:** Policy lets untrusted origin read protected responses. *Safe check:* Test controlled origins/credentials; verify explicit origin allowlists and `Vary: Origin`.
- **7.7 Origin Validation Bypass:** Weak origin matching trusts lookalike origins. *Safe check:* Review exact scheme/host/port comparisons; test controlled lookalike origins.
- **7.8 PostMessage Vulnerability:** Cross-window messages trusted without sender origin/schema checks. *Safe check:* Inspect message handlers; verify exact `origin`, `source`, and schema validation.
- **7.9 Open Redirect:** Redirect parameter sends users to untrusted destination. *Safe check:* Test controlled redirect targets; verify allowlisted relative paths or trusted hosts.
- **7.10 DOM Clobbering:** Named HTML elements shadow JS properties. *Safe check:* Review global/document named-property usage locally; use explicit references and robust types.
- **7.11 Web Cache Deception:** Cache stores sensitive dynamic content under static-looking URL. *Safe check:* Inspect cache rules, content types, path normalization with test accounts; prevent caching sensitive responses.
- **7.12 Web Cache Poisoning:** Unkeyed/inconsistently keyed request data influences shared cached response. *Safe check:* Compare cache keys and response variation in lab; key all response-affecting inputs or disable caching.

---

## 8. Server-Side Request Forgery (SSRF)
Use controlled endpoints and isolated networks.

- **8.1 Basic SSRF:** Server fetches user-controlled destination. *Safe check:* Use owned controlled endpoint in lab URL-fetch feature; verify strict destination allowlisting.
- **8.2 Blind SSRF:** Server-side request occurs without returning response. *Safe check:* Use controlled DNS/HTTP interaction service in authorized lab with unique test ID.
- **8.3 Internal Network SSRF:** Server contacts internal services. *Safe check:* Use isolated test network with mock internal services; verify egress controls.
- **8.4 Cloud Metadata SSRF:** Fetcher reaches cloud instance metadata endpoints. *Safe check:* Audit metadata protections and egress policy in own cloud env; never query third-party metadata.
- **8.5 DNS-Based SSRF:** DNS resolution enables unintended destinations. *Safe check:* Inspect resolution/connection on owned domain; defend against rebinding and validate resolved IPs.
- **8.6 Redirect-Based SSRF:** Safe URL redirects server to untrusted destination. *Safe check:* Test redirects to controlled host; verify every redirect target is revalidated.
- **8.7 SSRF Filter Bypass:** URL parsing/normalization/filtering evaded. *Safe check:* Review canonicalization, scheme/host allowlists, IP literal handling, DNS resolution in lab.
- **8.8 Protocol-Based SSRF:** Fetcher accepts unsafe URL schemes. *Safe check:* Inspect supported schemes; restrict to required HTTP/HTTPS.
- **8.9 Host Validation Bypass:** Hostname trusted without robust normalization/resolution checks. *Safe check:* Test controlled edge cases in lab; bind host parsing, DNS resolution, and connection destination safely.

---

## 9. API Security Testing
- **9.1 BOLA:** Missing object-level authz. *Safe check:* Compare read/update/delete across two test users' objects.
- **9.2 BFLA:** Function invoked beyond role. *Safe check:* Enumerate documented ops; test with role-specific identities.
- **9.3 BOPLA:** Exposes/accepts properties beyond permission. *Safe check:* Inspect JSON fields; submit harmless unexpected properties; enforce field-level allowlists.
- **9.4 Broken API Authentication:** Inconsistent auth/identity validation. *Safe check:* Test missing, expired, malformed, revoked credentials on protected routes.
- **9.5 Mass Assignment:** Model binding accepts restricted fields. *Safe check:* Submit extra benign fields; verify server-managed properties unchanged.
- **9.6 Excessive Data Exposure:** Responses include unnecessary sensitive fields. *Safe check:* Compare response schema with minimum client-required data.
- **9.7 Rate-Limit Testing:** Missing/weak request quotas. *Safe check:* Use test endpoint + low volume to confirm per-user/IP quotas and `429` behavior.
- **9.8 Resource-Consumption Testing:** Requests consume excessive CPU/memory/storage/paid resources. *Safe check:* Use bounded payloads in staging; inspect pagination, upload, query complexity controls.
- **9.9 API Inventory Testing:** Old/undocumented/shadow API versions exposed. *Safe check:* Compare gateway routes, code, docs, observed frontend calls.
- **9.10 API Version Testing:** Older versions lack current security controls. *Safe check:* Test owned legacy versions; compare auth, authz, validation.
- **9.11 GraphQL Introspection:** Schema metadata exposed broadly. *Safe check:* Review introspection policy and appropriateness (exposure alone is not necessarily a vuln).
- **9.12 GraphQL Authorization:** Fields/resolvers lack object/field permissions. *Safe check:* Compare resolver access across test users/roles.
- **9.13 GraphQL Batching:** Batch ops bypass limits or amplify resource use. *Safe check:* Test bounded batch counts; enforce query complexity and request limits.
- **9.14 WebSocket Authorization:** Messages/channels lack per-action authz. *Safe check:* Connect test users, send permitted test messages, verify server checks each action.
- **9.15 WebSocket Origin Validation:** Handshake accepts untrusted browser origins. *Safe check:* Review `Origin` validation and cookie-authenticated connection behavior.
- **9.16 Unsafe Third-Party API Consumption:** Trusts external API responses without validation. *Safe check:* Mock malformed provider responses in staging; verify schema validation and safe error handling.
- **9.17 API Schema Validation:** Accepts malformed/unexpected/unsafe data. *Safe check:* Fuzz types/boundaries with schema-aware harness in staging; reject invalid inputs consistently.

---

## 10. File Upload and Download Security
- **10.1 Unrestricted File Upload:** Accepts dangerous/unapproved content. *Safe check:* Test benign allowed/disallowed formats in staging; enforce extension, MIME, and content-signature checks.
- **10.2 MIME Type Validation:** Trusts client-supplied `Content-Type`. *Safe check:* Upload mismatched declared MIME vs. actual content; detect type server-side.
- **10.3 Extension Validation:** Extensions not safely restricted/normalized. *Safe check:* Test case variations and multiple suffixes with harmless files; use allowlists and server-generated names.
- **10.4 Double Extension Testing:** Parsing treats dangerous suffix as harmless. *Safe check:* Test harmless multi-suffix filenames; verify canonical type decision.
- **10.5 Path Traversal:** Path components access outside intended directory. *Safe check:* Test normalization in local file service; use canonical paths and fixed storage roots.
- **10.6 Zip Slip:** Archive extraction writes outside target directory. *Safe check:* Use crafted archive only in disposable lab; verify canonicalized, contained extraction paths.
- **10.7 Stored File XSS:** Uploaded content served in browser-executable context. *Safe check:* Upload harmless HTML-like content; inspect `Content-Type`, `Content-Disposition`, serving origin.
- **10.8 File Overwrite:** Overwrite another file or trusted artifact. *Safe check:* Test filename collisions across separate accounts; use unique server-side object IDs and ownership checks.
- **10.9 Unauthorized File Download:** Download without required permission. *Safe check:* Create private files under two test accounts; compare direct-link access.
- **10.10 Public File Exposure:** Storage permissions make private files public. *Safe check:* Review bucket/container ACLs; test with unauthenticated client.
- **10.11 Malware Scanning:** Uploaded files not scanned/quarantined. *Safe check:* Review scanning pipeline using benign AV test files in isolated environment.
- **10.12 File Size Restriction:** Uploads exceed size/resource limits. *Safe check:* Test just below/above documented limits in staging; enforce at proxy and app layers.
