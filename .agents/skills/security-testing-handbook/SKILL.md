---
name: security-testing-handbook
description: >-
  Structured security testing methodology, 19-domain vulnerability taxonomy, safe
  validation rules, tool capabilities, Bug Arena test-module architecture, and
  professional reporting template from the Complete Bug Bounty Security Testing Handbook.
  Use when planning or executing authorized security tests, triaging or validating
  findings, authoring Bug Arena audit modules, or writing vulnerability reports.
---

# Complete Bug Bounty Security Testing Handbook

Structured reference for authorized security testing, defensive engineering, and Bug Arena test-module design across web applications, APIs, authentication, authorization, session management, cloud, network, business logic, AI/LLM, and MCP security.

## Core Safety & Accuracy Rules

1. **Authorization & Scope First:** Test only systems you own, intentionally vulnerable labs, or assets explicitly included in an authorized program's scope. Respect program rules, rate limits, data-handling requirements, and exclusions.
2. **Do Not Harm or Access Real Data:** Never access real users' private data, disrupt production services, perform destructive actions, exfiltrate information, persist access, test third-party infrastructure without permission, or use real stolen credentials. Use synthetic records, test accounts, and isolated environments.
3. **Proof Over Scanner Alerts:** A scanner alert, unusual response, exposed banner, missing header, or changed status code is **not** automatically a vulnerability. Validate security impact, exploitability, scope, and root cause. Informational findings (e.g., GraphQL introspection or technology disclosure) may not be reportable defects.
4. **Contextual Severity:** A vulnerability's name alone does not determine severity; consider reachable impact, required privileges, user interaction, exploit reliability, affected data, and program policy.
5. **Sanitized Evidence Standard:** For every finding record affected in-scope URL/component, test identity/role, sanitized request/response, timestamp, preconditions, observed result, expected result, and repeatability. Remove cookies, tokens, personal data, and secrets before sharing.
6. **Baseline Remediation Pattern:** Enforce controls at the trusted server-side boundary, validate input using allowlists and schemas, apply least privilege, use safe framework APIs, log security-relevant events without recording secrets, and add regression tests.

## Standard 9-Step Testing Workflow (Ch. 21)

Use this sequence as a repeatable engagement lifecycle—never jump directly from scanner output to a vulnerability claim:

1. **Scope and Authorization:** Read program policy, identify in-scope assets, exclusions, rate limits, data-handling rules, and prohibited actions. Obtain explicit permission before active testing.
2. **Reconnaissance:** Build a passive and active asset inventory (domains, IP ranges, applications, API versions, technologies, and ownership evidence).
3. **Attack-Surface Mapping:** Map user roles, entry points, parameters, APIs, file workflows, payment flows, integrations, and sensitive data stores.
4. **Safe Automated Checks:** Use passive proxy analysis, SAST, dependency scanning, and low-impact configuration checks. Tune scan rate and avoid destructive templates.
5. **Manual Testing:** Test one vulnerability class at a time with controlled accounts and synthetic data. Keep requests reproducible and change one variable per test.
6. **Verification:** Reproduce findings, establish server-side impact, eliminate false positives, and identify the root cause.
7. **Impact and Severity:** Assess confidentiality, integrity, and availability (CIA) impact, required privileges, user interaction, scope, and business context.
8. **Reporting:** Include concise title, affected asset, severity, prerequisites, minimal deterministic reproduction steps, sanitized evidence, expected vs. actual behavior, impact, root cause, remediation, and regression test.
9. **Retest:** After a fix, repeat the original test and related regression checks. Confirm that the security control is enforced server-side.

## Reference Guides (Progressive Disclosure)

- **Chapters 1–19 (Vulnerability Taxonomy & Safe Checks):** Read [references/vulnerability-taxonomy.md](./references/vulnerability-taxonomy.md) for definitions and safe checks across all 19 domains:
  1. Reconnaissance & Attack-Surface Discovery (1.1–1.15)
  2. Authentication Testing (2.1–2.18)
  3. Authorization & Access-Control Testing (3.1–3.14)
  4. Session Management Testing (4.1–4.13)
  5. Injection Vulnerability Testing (5.1–5.18)
  6. Cross-Site Scripting / XSS Testing (6.1–6.11)
  7. CSRF & Browser Security (7.1–7.12)
  8. Server-Side Request Forgery / SSRF (8.1–8.9)
  9. API Security Testing (9.1–9.17)
  10. File Upload & Download Security (10.1–10.12)
  11. Business Logic Testing (11.1–11.15)
  12. Cryptography & Sensitive Data (12.1–12.12)
  13. Security Misconfiguration (13.1–13.15)
  14. Information Disclosure (14.1–14.12)
  15. Race Condition Testing (15.1–15.10)
  16. Client-Side Security (16.1–16.13)
  17. Cloud Security (17.1–17.12)
  18. Network Security (18.1–18.10)
  19. Advanced & Emerging Vulnerabilities — Smuggling, Deserialization, GraphQL, WebSocket, WASM, OAuth/JWT, LLM Prompt Injection, MCP Security, Supply Chain (19.1–19.22)

- **Chapters 20–25 (Validation, Tools, Bug Arena Architecture, Reporting & Glossary):** Read [references/validation-bugarena-reporting.md](./references/validation-bugarena-reporting.md) for:
  - Ch. 20: 12-step Vulnerability Validation & Reporting checks (20.1–20.12)
  - Ch. 22: 15 Security Testing Tools & safe usage boundaries
  - Ch. 23: Bug Arena 6-layer modular architecture, 15-field test-module schema, and 12 per-category evaluation metrics
  - Ch. 24: 13-field Professional Vulnerability Report Template + BOLA lab example
  - Ch. 25: Glossary (20 terms) & Official OWASP / PortSwigger learning references
