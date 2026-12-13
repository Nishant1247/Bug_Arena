# Validation, Tools, Bug Arena Architecture, Reporting & Glossary (Chapters 20–25)

---

## Ch. 20: Vulnerability Validation and Reporting Checks

Validation converts a suspicion into a defensible, reproducible security finding:

| ID | Check | Purpose | Safe Check |
| --- | --- | --- | --- |
| 20.1 | Finding Reproducibility | Confirm issue consistently occurs under stated conditions. | Repeat test with same account, state, and request; record environmental differences. |
| 20.2 | False Positive Validation | Confirm scanner alert is actually exploitable/security-relevant. | Manually inspect behavior, reproduce condition, and rule out benign explanations. |
| 20.3 | Impact Validation | Establish demonstrable CIA impact. | Use only synthetic records and controlled accounts; prove the smallest safe impact. |
| 20.4 | Root Cause Analysis | Identify missing or defective control responsible. | Trace request flow, authorization checks, validation, storage, and relevant code paths. |
| 20.5 | Exploitability Assessment | Assess prerequisites, attacker position, interaction, constraints. | Document required role, network position, victim interaction, and environmental assumptions. |
| 20.6 | Authentication Requirement Test | Determine whether finding requires a valid account/session. | Compare unauthenticated and authenticated test requests. |
| 20.7 | Privilege Requirement Test | Determine which role or permission level is needed. | Repeat with controlled roles and record minimum privilege required. |
| 20.8 | Scope Validation | Confirm affected asset is included in program's scope. | Check program rules, exclusions, third-party ownership, and permitted testing methods. |
| 20.9 | Duplicate Finding Detection | Determine whether same root cause is already reported/known. | Compare affected component, root cause, and impact rather than title alone. |
| 20.10 | Remediation Validation | Check whether a patch removes the underlying vulnerability. | Repeat original test after patching and verify control works server-side. |
| 20.11 | Regression Testing | Check whether fix breaks adjacent functionality or reintroduces issues. | Run related negative and positive tests against the patched build. |
| 20.12 | Severity Assessment | Rate risk using exploitability, impact, and context. | Use CVSS as a structured aid and explain business impact and environmental assumptions. |

---

## Ch. 22: Security Testing Tools and Capabilities

Tools assist testing; they do not replace scope review, manual reasoning, or verification.

| Tool | Primary Capability | Safe Usage Boundary |
| --- | --- | --- |
| **Burp Suite** | Intercepting proxy, HTTP history, Repeater, Intruder, extensions | Use authorized projects and safe request rates. |
| **OWASP ZAP** | Web proxy and automated scanner | Start with passive scanning; use active scanning only when authorized. |
| **Nmap** | Network discovery and service enumeration | Scan only approved IPs and ports. |
| **Nuclei** | Template-based checks | Inspect templates, exclude intrusive checks, and rate-limit. |
| **Subfinder** | Passive subdomain discovery | Verify discovered assets are in scope. |
| **Amass** | Attack-surface mapping and DNS intelligence | Keep active enumeration within authorization. |
| **httpx** | HTTP service probing and metadata collection | Avoid aggressive probing. |
| **Katana** | Web crawling and endpoint discovery | Configure scope and crawl limits. |
| **SQLmap** | Automated SQL injection testing | Use only on deliberately vulnerable labs or explicitly authorized targets. |
| **Nikto** | Web server misconfiguration checks | Review findings manually. |
| **Semgrep** | Static application security testing (SAST) on source code | Pair with reachability/exploitability review. |
| **Gitleaks** | Secret detection in repositories and git history | Rotate any exposed credentials immediately. |
| **Trivy** | Dependency, container, filesystem, and config scanning | Prioritize reachable, exploitable issues. |
| **Postman** | API request construction, collections, environments, assertions | Keep test tokens/collections sanitized. |
| **MobSF** | Static and dynamic mobile application security analysis | Run in an isolated lab environment. |

---

## Ch. 23: Applying the Taxonomy to Bug Arena

A modular security-testing system must separate discovery, test execution, evidence collection, verification, risk assessment, and reporting—never use one giant prompt claiming to test every vulnerability class.

### 6-Layer Modular Architecture

| Layer | Responsibility | Output |
| --- | --- | --- |
| **Orchestrator** | Scope enforcement, job planning, rate limits, tool permissions | Approved test plan |
| **Recon agent** | Asset and endpoint inventory | In-scope attack surface |
| **Specialist agents** | Auth, authorization, injection, API, cloud, file, business logic, mobile, network checks | Candidate findings + raw evidence |
| **Verification engine** | Independent reproduction, false-positive rejection, confidence scoring | Validated findings |
| **Risk engine** | CVSS-informed severity and business impact | Severity + rationale |
| **Report engine** | Sanitization, reproduction steps, remediation, deduplication | Auditable report |

### Required 15-Field Structure for Every Bug Arena Test Module

1. **Test ID:** Stable unique identifier (e.g., `AUTHZ-IDOR-001`).
2. **Category / test name:** Canonical vulnerability class and subcategory.
3. **Objective:** The security property being evaluated.
4. **Scope requirements:** Allowed hosts, routes, accounts, roles, and test environment.
5. **Preconditions:** Required account state, role, object, feature, or configuration.
6. **Test procedure:** Deterministic, bounded, repeatable steps.
7. **Safe test data:** Synthetic records, harmless values, and controlled callbacks.
8. **Expected secure behavior:** Behavior indicating the control works.
9. **Detection signals:** Observable evidence that may indicate a defect.
10. **Verification procedure:** Independent confirmation and false-positive checks.
11. **Evidence:** Sanitized request/response, logs, screenshots, and timestamps.
12. **Confidence:** Evidence-backed confidence (not model certainty).
13. **Severity rationale:** Impact, exploitability, privileges, user interaction, and scope.
14. **Remediation:** Root-cause fix and defensive coding/configuration guidance.
15. **Regression test:** A repeatable check that should pass after remediation.

### Bug Arena Evaluation Metrics

Use a benchmark containing known vulnerable and known secure cases. **Report results per vulnerability category and test condition**—a single overall accuracy percentage can hide poor recall in one category or high false-positive rates in another.

- **Precision:** `TP / (TP + FP)` — proportion of reported positives that are truly vulnerable.
- **Recall:** `TP / (TP + FN)` — proportion of seeded vulnerabilities detected.
- **F1 score:** Harmonic mean of precision and recall; balances false positives and missed defects.
- **False-positive rate:** `FP / (FP + TN)` — proportion of secure cases incorrectly flagged.
- **False-negative rate:** `FN / (FN + TP)` — proportion of vulnerable cases missed.
- **Verification accuracy:** Share of findings correctly classified after independent validation.
- **Severity accuracy:** Agreement between assigned severity and expert-reviewed severity.
- **Reproducibility:** Share of findings reproducible under documented conditions.
- **Remediation accuracy:** Share of suggested fixes addressing root cause without merely suppressing symptoms.
- **Regression rate:** Rate at which fixes introduce new defects or original vulnerability reappears.
- **Category coverage:** Share of test cases/categories exercised (coverage != detection quality).
- **Execution cost:** Time, compute, tool calls, and analyst effort per audit.

---

## Ch. 24: Professional Vulnerability Report Template

Every vulnerability report should contain these 13 fields:

1. **Title:** Concise vulnerability class and affected component.
2. **Asset:** Exact in-scope hostname, route, API, or application version.
3. **Severity:** Rating and rationale; include CVSS vector when appropriate.
4. **Summary:** One paragraph describing the security failure and impact.
5. **Prerequisites:** Required account, role, network position, or victim interaction.
6. **Steps to reproduce:** Numbered, minimal, deterministic steps using test accounts.
7. **Evidence:** Sanitized request/response, logs, screenshots, and timestamps.
8. **Expected behavior:** What a secure system should do.
9. **Actual behavior:** What happened and how it was verified.
10. **Impact:** Demonstrated confidentiality, integrity, or availability consequences.
11. **Root cause:** Missing or defective control.
12. **Remediation:** Specific server-side or configuration fix.
13. **Regression test:** Steps to verify the fix.

### Example Lab Report (BOLA)
- **Title:** Broken object-level authorization allows cross-account access to private test documents.
- **Asset:** `training.example.test /api/documents/{id}`.
- **Prerequisites:** Two test accounts, A and B, each with a private synthetic document.
- **Steps:** (1) Sign in as A. (2) Request A's document and confirm normal access. (3) Request B's synthetic document ID using A's session. (4) Record the response without accessing real-user data.
- **Expected:** Server denies access to B's private document.
- **Actual:** In a deliberately vulnerable lab, the API returns B's document to A.
- **Impact:** Cross-account disclosure of private documents in the lab scenario.
- **Root cause:** Object lookup is performed without verifying ownership/ACL permissions.
- **Remediation:** Enforce authorization in the service/data-access layer for every object operation; add negative tests for cross-account access.

---

## Ch. 25: Glossary & Recommended Learning References

### Glossary (20 Terms)
- **Asset:** System, domain, application, API, host, account, or data store that has value and may be in scope.
- **Attack surface:** Collection of reachable entry points and trust boundaries an attacker could interact with.
- **Authentication:** Process of verifying an identity.
- **Authorization:** Process of deciding what an authenticated identity is permitted to do.
- **BOLA:** Broken Object Level Authorization; API object access not properly authorized.
- **BFLA:** Broken Function Level Authorization; caller can invoke a function beyond their role.
- **BOPLA:** Broken Object Property Level Authorization; object fields exposed or modifiable beyond permission.
- **CORS:** Cross-Origin Resource Sharing; browser policy controlling cross-origin access to responses.
- **CSRF:** Cross-Site Request Forgery; browser induced to send an authenticated request without intended user action.
- **CSP:** Content Security Policy; browser policy controlling permitted resource and script execution.
- **CVSS:** Common Vulnerability Scoring System; standardized framework for expressing vulnerability severity.
- **IDOR:** Insecure Direct Object Reference; object reference exposed with missing/inadequate access checks.
- **MFA:** Multi-Factor Authentication; authentication using more than one factor.
- **OWASP:** Open Worldwide Application Security Project.
- **PII:** Personally Identifiable Information.
- **RLS:** Row Level Security; database policies restricting rows visible/modifiable by a database role.
- **SSRF:** Server-Side Request Forgery; user input causes a server to make an unintended request.
- **SSTI:** Server-Side Template Injection; untrusted input interpreted as template instructions.
- **TOCTOU:** Time-of-check/time-of-use; resource changes between validation and use.
- **WSTG:** OWASP Web Security Testing Guide.

### Recommended Official References
- OWASP Web Security Testing Guide: https://owasp.org/www-project-web-security-testing-guide/
- OWASP API Security Top 10: https://owasp.org/www-project-api-security/
- PortSwigger Web Security Academy: https://portswigger.net/web-security
- OWASP Juice Shop: https://owasp.org/www-project-juice-shop/
- OWASP crAPI: https://github.com/OWASP/crAPI
- OWASP Mobile Application Security: https://mas.owasp.org/
- OWASP ASVS: https://owasp.org/www-project-application-security-verification-standard/
- OWASP Top 10: https://owasp.org/www-project-top-ten/
