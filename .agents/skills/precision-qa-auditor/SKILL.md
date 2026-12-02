---
name: precision-qa-auditor
description: >-
  Run a read-only precision-qa-auditor website QA audit through BugArena MCP with local
  ledger persistence, strict 3/3 isolated verification, THINK/REASON/CALC SubagentPackets,
  S1-S9 specialist probes, L1-L7 false-positive filtering, C1-C5 calibration, and an 80%
  precision quality gate.
---

# Precision QA Auditor (`BugArena MCP`)

Read-only, evidence-verified Chrome QA auditing integrated into BugArena MCP. For repository-only bug repair or code audits without a browser target, use `bugarena-repair` or `audit_start` / `audit_round` and leave browser checks marked **not tested**.

## When to Activate

- The user requests a read-only website QA audit, browser precision audit, `precision-qa-auditor` run, or Chrome DevTools evidence-verified site audit.
- The user provides an authorized target URL (`TARGET`) and wants multi-viewport (`1440x900`, `768x1024`, `390x900`), `3/3` isolated verification, `S1–S9` specialist checks, and an `80%` precision quality gate.
- Do NOT use for repository-only code repair without a target URL (use `bugarena-repair` instead).

---

## 1. Ledger, Profile Defaults & Optional Sync

- **Config Mapping (`TARGET`, `PROFILE`, `MAX_ITERATIONS`, `USER_API`):**
  - `TARGET` -> authorized `url` passed to `session_confirm` and `site_audit_start`
  - `PROFILE` -> `precision_profile="strict"` (default; supports `strict`, `standard`, `minimal`)
  - `MAX_ITERATIONS` -> `max_iterations=60` (default; allowed `1..60`)
  - `USER_API` -> optional control-plane sync configured via `USER_API_BASE_URL` and `USER_API_KEY_ENV`
- **Default Persistence (Local BugArena Ledger):** All run state, evidence, and learned rules persist locally under `.bugarena/` (`precision_ledger.json`, hash-chained `EvidenceVault`, and `.bugarena/learned_rules.json`). No external control-plane API is required.
- **Default Profile & Cap:** `precision_profile="strict"`, `max_iterations=60` (allowed `max_iterations`: `1..60`).
  - `strict`: Requires `3/3` clean Verifier reproductions plus a second deterministic `G1` confirmation for `CONFIRMED`. A verified `2/3` (+ `G1`) result is recorded separately as `INTERMITTENT` (`Low`).
  - `standard`: Requires `2/2` clean Verifier reproductions (+ `G1`).
  - `minimal`: Logs leads only (`LOGGED`), without multi-run verification.
- **Optional Control-Plane Sync (`USER_API_BASE_URL` / `USER_API_KEY_ENV`):**
  - Configure `USER_API_BASE_URL` (HTTPS base URL on a host distinct from the target site) and `USER_API_KEY_ENV` (name of the environment variable holding the bearer token) on the MCP server to mirror scrubbed candidates, visible-page PNG screenshots/logs, status, and `/learned-rules` with idempotency keys and 1 retry (2 attempts total).
  - Keep bearer tokens, cookies, and raw credentials out of tool calls, evidence, and reports.
  - If unconfigured or if sync fails after retry, continue automatically on the local BugArena ledger and record **API sync failed** under `Coverage and limits` (`not tested`).
- **Optional Advisory Reasoning (`BUGARENA_PRECISION_BRAIN=1`):** When enabled (with optional `BUGARENA_PRECISION_BRAIN_MODEL`), sends bounded, secret/PII-scrubbed summaries (never screenshots, cookies, or raw logs; capped at 12 candidates) for advisory `THINK` plans and `REASON` counterarguments. Advisory model output never alters evidence or confirms verdicts.

---

## 2. Rules R1–R10

| Rule | Name | Requirement |
| --- | --- | --- |
| **R1** | Authorization & Scope Lock | Require explicit target URL, authorized scope via `session_prepare` and `session_confirm`, and explicit Chrome grant (`access_level="passive"` for public QA). Stay within origin, `scope_paths`, `robots.txt`, `max_pages`, and `max_iterations`. Mark browser checks **not tested** when only source code is available. |
| **R2** | Local Ledger & Secret Hygiene | Default to the local BugArena ledger (`precision_ledger.json`, `EvidenceVault`, `.bugarena/learned_rules.json`). If `USER_API_BASE_URL` / `USER_API_KEY_ENV` sync fails after 1 retry, continue locally and log `API sync failed` under `Coverage and limits`. Never leak tokens, cookies, or credentials into calls, evidence, or reports. |
| **R3** | EvidenceVault Proof & No CoT Leak | Every `SubagentPacket` and confirmed finding requires a visible-page screenshot plus at least one finding-specific telemetry `EvidenceVault` reference (`evidence_refs[]`), reproducible `steps`, `expected`, `observed`, and a one-sentence `impact`. Keep private reasoning out of evidence and reports. |
| **R4** | Multi-Viewport & Deterministic `CALC` | Inspect all 3 viewports (`1440x900`, `768x1024`, `390x900`) per route. Every specialist packet must document 2–3 competing hypotheses, a `REASON` counterargument (`LEAD \| DISCARD`), and explicit `CALC` formula + inputs with units. Never fabricate numbers; mark missing measurements **not tested**. |
| **R5** | Dedupe & `L1–L7` Filtering | Filter `KNOWN_FALSE_POSITIVE_CLASSES` (`L1–L7`) before promotion and merge duplicate symptoms sharing a `root_cause_key` into one canonical entry with `affected_locations[]`. |
| **R6** | Impact Severity & Hardening Gaps | Score `High` / `Medium` / `Low` strictly from user/system `IMPACT` (`SeverityImpactScorer`). Missing security headers and missing cookie flags (`is_hardening_gap=true`) are strictly `Low` `"configuration gap"` findings—never call them `"vulnerabilities"` without demonstrated impact. |
| **R7** | Strict Read-Only & PreToolUse Block | Permit only same-origin public `GET`s and safe local read-only controls. Block form submits, `POST`s, logins, signups, checkouts, paid downloads, redirects, and third-party origins; log every blocked or skipped item under `not tested`. |
| **R8** | Context Attribution & `UNKNOWN` | Record `region`, UTC `timestamp`, and `viewport` for dynamic/localized claims (e.g., pricing and `C5`). Never invent results; report `UNKNOWN` or **not tested** when unconfirmed. |
| **R9** | Finder/Verifier Isolation | Finders (`S1–S9`) emit `LEAD` or `DISCARD` only—never `CONFIRMED`. `PrecisionVerifier.strip_finder_context` strips Finder `hypotheses`, `rationale`, and `calculation` so the isolated Verifier receives only `{ route, viewport, steps, expected }` and executes fresh replays + a second deterministic `G1` check. |
| **R10** | Quality Gate & Honest Reporting | Enforce `PrecisionQualityGate` (`precision = confirmed / (confirmed + retracted) >= 80%`) every 5 iterations and before `/report`. Below 80%, halt new discovery, re-verify confirmed items, and capture `/learn` rules. Never erase retractions, and always state `Precision does not measure recall.` |

---

## 3. Subagent Contract & Context Isolation

### `THINK` -> Act -> `REASON` -> `CALC`

1. **`THINK`:** Before inspecting telemetry, state **2–3 competing hypotheses** explaining the potential behavior and identify the observation that separates them.
2. **Act (Observe):** Capture deterministic CDP/DOM/network/header observations and record artifacts + screenshots in `EvidenceVault` (`EV-xxxx`).
3. **`REASON`:** Actively argue against your own leading hypothesis, apply `L1–L7` false-positive checks and Rule R6, and output `verdict="LEAD"` or `verdict="DISCARD"` (never `CONFIRMED`).
4. **`CALC`:** Show explicit arithmetic, formula, inputs, and units (e.g., contrast ratio, overflow pixels, failure rate, CLS window sum, normalized annual price).

### `SubagentPacket` Schema

Core contract emitted by every `S1–S9` specialist:

```json
{
  "agent": "dom-a11y-analyst",
  "route": "/pricing",
  "viewport": "1440x900",
  "hypotheses": [
    "Foreground/background palette fails WCAG AA contrast.",
    "Transparent or inherited parent background masks computed contrast."
  ],
  "observation": "p.muted measured contrast 3.21 < 4.5",
  "calculation": "contrast = (0.450+0.05)/(0.105+0.05) = 3.23 < 4.5 -> fails AA",
  "verdict": "LEAD",
  "rationale": "Computed fg/bg colors are opaque and remain below 4.5:1 AA threshold.",
  "evidence_refs": ["EV-0001", "EV-0002"],
  "root_cause_key": "a11y:low-contrast:p.muted",
  "confidence": 0.9
}
```

BugArena's `SubagentPacket` model (`src/bugarena/inspect/precision.py`) also enforces non-empty `impact` (one sentence) and supports `steps[]`, `expected`, `observed`, `affected_locations[]`, `suggested_fix`, `model_review`, `model_suggested_verdict`, and `is_hardening_gap`.

### Finder / Verifier Context Isolation

- `PrecisionVerifier.strip_finder_context(pkt)` removes `hypotheses`, `rationale`, `calculation`, and confidence before invoking the isolated `VERIFIER`.
- The `VERIFIER` receives only `{ "route": ..., "viewport": ..., "steps": [...], "expected": ... }`, opens a clean replay without Finder commentary, checks `3/3` (`strict`) or `2/2` (`standard`), and requires a second independent deterministic `G1` confirmation (`independent_checks`) that uses a distinct `evidence_ref`.

---

## 4. Agents & Specialist Formulas (S1–S9)

### Coordinating & Cross-Cutting Roles

| Logical Role | BugArena Role / Component | Responsibility |
| --- | --- | --- |
| `ORCHESTRATOR` | Coordinator (`PrecisionRun`, `SiteAuditCoordinator`) | Owns `session_token`, advances MCP loop, enforces R1–R10, triggers gates every 5 iterations and at stop. |
| `PLANNER` | Route Planner (`SEED_ROUTES`, `/sitemap.xml`, `PrecisionBrain.think`) | Seeds same-origin `ROUTE_QUEUE`, orders 3 viewports per route, keeps discovery inside authorized scope. |
| `FINDER` (S1–S9) | `PRECISION_QA_ROLES` specialists `S1–S9` | Execute `THINK` -> act -> `REASON` -> `CALC` and emit `SubagentPacket` (`LEAD \| DISCARD` only). |
| `triage-reasoner` | `triage-reasoner` (`dedupe_by_root_cause_key`) | Filters `L1–L7`, collapses duplicate symptoms by `root_cause_key`, merges `affected_locations[]`, strips context for Verifier. |
| `severity-calculator` | `severity-calculator` (`SeverityImpactScorer`) | Computes `High` / `Medium` / `Low` from `users_affected * blocking_level * workaround_exists`; forces `Low` `"configuration gap"` when `is_hardening_gap=true` (R6). |
| `VERIFIER` | `verifier` (`PrecisionVerifier`) | Context-isolated clean replay (`3/3` strict, `2/3` + G1 intermittent `Low`, `2/2` standard) + second deterministic `G1` check. |
| `SECURITY` | `storage-security-analyst` (`S8`) | Passive document headers, mixed content, cookie flags (`Secure`, `HttpOnly`, `SameSite`), storage key shapes (R6 + R7). |
| `precision-calculator` | `precision-calculator` (`PrecisionQualityGate`) | Computes `precision = confirmed / (confirmed + retracted)` every 5 iterations and before `/report`; blocks `< 80%`. |
| `REPORTER` | `report-writer` (`build_precision_report`) | Renders the 7-section `REPORT.md`, `report.json`, and `REPORT.pdf` strictly from gated `CONFIRMED` claims and intact vault hashes. |

### Specialist Formulas (S1–S9)

| ID | Agent | Checks | Formula / Calculation Inputs |
| --- | --- | --- | --- |
| **S1** | `keyboard-a11y-analyst` | Skip link, focus indicator (`outlineStyle === 'none' && boxShadow === 'none'`), overlay `role="dialog"`, `inert` background, Tab trap, Escape close, focus return. | `no_visible_focus = noVisibleFocus / tabStops * 100%`; `escaping_transitions = escape_count / (samples - 1)`. |
| **S2** | `network-analyst` | Same-origin HTTP 4xx/5xx, failed loads, slow `/api/` (`>= 300 ms`), visible broken images (`complete && naturalWidth === 0`). | `failure_rate = failed_requests / total_requests * 100%`; exact `status` and `duration_ms`. |
| **S3** | `console-analyst` | CDP `Runtime.exceptionThrown`, `console.error` / `console.assert`, `Log.entryAdded`, `Audits.issueAdded`; visible `[role="alert"]` exception pairing. | `exception_count`, `console_error_count`, `log_error_count`, `audits_issue_count`; `recurrence = recurring_hits / reload_attempts`. |
| **S4** | `dom-a11y-analyst` | `Accessibility.getFullAXTree`, missing `alt` (`img:not([alt])`), unlabeled inputs, duplicate IDs, missing `lang`/charset, WCAG contrast. | `contrast = (L1 + 0.05) / (L2 + 0.05)` vs `4.5` AA threshold; `missing_alt_count`, `unlabeled_inputs`, `duplicate_id_groups`, `ax_nodes`. |
| **S5** | `responsive-analyst` | All 3 viewports (`1440x900`, `768x1024`, `390x900`), horizontal overflow, tap-target size, broken media, print CSS. | `horizontal_overflow = scrollWidth - clientWidth` (px at `<viewport>`); `small_tap_targets / total_tap_targets` where `min(width, height) < 44` px. |
| **S6** | `content-consistency-analyst` | Pricing, billing periods (`monthly`/`annual`/`lifetime`), plan claims, FAQ consistency; logs `region`, UTC `timestamp`, `viewport` (R8). | `normalized_annual = monthly_amount * 12` vs stated annual; `distinct displayed values for the same field = N`. |
| **S7** | `interaction-analyst` | Safe read-only controls (`details > summary`, `input[type=search]`, filter `select`, `button[role=tab]`/`[aria-expanded]`/`[aria-controls]`, `404` probe). | `interaction_coverage = controls_tried / controls_found * 100%`; `Open disclosures after activating this control = 0 / 1`. |
| **S8** | `storage-security-analyst` | Passive 5 headers (`Content-Security-Policy`, `X-Frame-Options`, `Referrer-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`), mixed content, cookie flags. | `headers_present = present_count / 5`; `cookie_flag_gaps = cookies_missing_flags / total_cookies`. Missing headers/flags -> `Low` `"configuration gap"` (R6). |
| **S9** | `performance-memory-analyst` | `layout-shift` entries, `longtask` (`> 50 ms`), `JSHeapUsedSize`, asset `encodedBodySize`/`transferSize`, detached nodes (`__leakedNodes`). | `CLS = max(session window sums of impact * distance)` (`> 0.10` threshold; gaps `< 1000 ms`, window `< 5000 ms`); `long_tasks_over_50ms`; `heap_delta = heap_after - heap_before` (`> 500_000` bytes). |

---

## 5. Known False-Positive Classes (L1–L7)

- **L1:** Lazy-load notices on images that load and render fine (report only on HTTP 404/`naturalWidth === 0`/CLS).
- **L2:** Console or network noise from ad-blockers or blocked third-party trackers (`ERR_BLOCKED_BY_CLIENT`).
- **L3:** Static code-pattern matches (`document.write`, `innerHTML`) with no runtime failure.
- **L4:** One-time navigation aborts (`net::ERR_ABORTED`) that do not recur across reloads.
- **L5:** Transient errors that vanish cleanly on a second reload.
- **L6:** Generic best-practice advice with no demonstrable user or system harm.
- **L7:** Single root cause counted redundantly across multiple locations without deduplication.

---

## 6. Loop Commands, Queue, Verification & Quality Gate

Use the exact BugArena MCP tool names: `session_prepare`, `session_confirm`, `site_audit_start`, `site_audit_round`, `site_audit_status`, `report_build`, `claim_retract`.

1. **`/plan`** — Call `session_prepare` and `session_confirm` (authorized URL, `access_level="passive"`, Chrome grant, page budget). Start with:
   `site_audit_start(url, run_id, session_token, precision_profile="strict", max_iterations=60)`
   Seeds `ROUTE_QUEUE` (`SEED_ROUTES`: `/`, `/backgrounds`, `/academy`, `/public-contact`, `/auth`, `/unlimited`, `/mcp`, `/affiliates`, `/apps`, `/sections`, `/templates`, `/3d-websites`, `/terms`, `/privacy`, `/cookie-policy`, `/refund-policy`, plus `/sitemap.xml` and same-origin links) and runs `C1–C5` calibration on iteration 1.
2. **`/explore`** — Advance the queue one route per iteration across `1440x900`, `768x1024`, and `390x900` via `site_audit_round(run_id, session_token=...)`.
   - **`PreToolUse` Hook:** `_PrecisionTransport` and `AccessPolicy` block form submits, `POST`s, logins, signups, checkouts, paid downloads, redirects, and third-party origins; log every blocked or unexercised control under **not tested**.
   - **`PostToolUse` Hook:** Every captured screenshot and telemetry artifact is recorded in hash-chained `EvidenceVault` (`EV-xxxx`) with automatic secret/PII scrubbing (`_scrub_payload` / `scrub_evidence_text`) before persistence or optional sync.
   - After the initial queue empties, re-check the top 3 interactive routes until an extra pass yields no new root causes or `max_iterations` / `max_pages` is reached.
3. **`/dedupe`** — `triage-reasoner` filters `L1–L7` and collapses candidates sharing `root_cause_key` into one canonical packet with merged `affected_locations[]`.
4. **`/verify`** — `PrecisionVerifier` runs context-isolated replays + second deterministic `G1` check:
   - `strict`: `3/3` (+ `G1`) -> `CONFIRMED`; `2/3` (+ `G1`) -> `INTERMITTENT` (`Low`); otherwise -> `RETRACTED` (`claim_retract`).
   - `standard`: `2/2` (+ `G1`) -> `CONFIRMED`.
   - `minimal`: `LOGGED` leads only.
5. **`/learn`** — Persist false-positive / retraction patterns to `.bugarena/learned_rules.json` (and optional sync `PUT /learned-rules`) as `<pattern> -> <not a bug> -> <how to recognize>`.
6. **`/quality-gate`** — Runs every 5 iterations and before `/report`:
   - `precision = confirmed / (confirmed + retracted) >= 80%` (with explicit arithmetic).
   - Every confirmed finding must have non-empty `impact`, `>= 1` `evidence_ref`, unique `root_cause_key`, and valid `EvidenceVault` SHA-256 chain.
   - If `< 80%`, halt new discovery, re-verify confirmed items, and capture `/learn` rules. Never delete retractions to raise precision.
7. **`/loop-status`** — Call `site_audit_status(run_id, session_token=...)` to inspect `iteration`, `routes_left`, `candidates`, `confirmed`, `retracted`, `completed`, `stop_reason`, `quality_gate`, and `coverage_and_limits`.
8. **`/report` (`Stop` Hook)** — The `Stop` gate requires `completed=true`, `PrecisionQualityGate >= 80%` (`quality_gate.passed=true`), and `EvidenceVault.verify_chain()` valid before `report_build(run_id, formats=["md", "pdf"])` (or `["md"]`) emits the 7-section report.

---

## 7. Calibration (C1–C5) & 7-Section Final Output

### Calibration Checks (Iteration 1, Separate from Findings)

- **C1:** Search overlay focus behavior (`Tab` escapes to background links, missing `role="dialog"` -> expected `reproduces`).
- **C2:** Media asset `am-new-noise.avif` failure status and content-type check (expected `fails`, or `not tested` if blocked by same-origin policy).
- **C3:** `GET /cdn-cgi/trace` status check (expected `404`).
- **C4:** Document headers `Content-Security-Policy`, `X-Frame-Options`, `Referrer-Policy` absent check (expected `absent` / `pass` when absent).
- **C5:** Pricing consistency on `/unlimited` (lifetime offer vs FAQ — record both values, `region`, UTC `timestamp`, `viewport`; mark `UNKNOWN` / `not tested` when unconfirmed).
- Record `not tested` / non-applicable on other targets. Never contact the example CDN outside the approved origin.

### 7-Section Final Output

1. **Confirmed Findings (Priority Table + Evidence & Fixes):** Ranked `High`, `Medium`, `Low` (`Low` `"configuration gap"` for hardening gaps) with one-sentence `Impact`, `EvidenceVault` links, `Affected locations`, repro `Steps`, `Expected` / `Observed`, `THINK` competing hypotheses, `REASON` rationale, `CALC` formula + inputs, optional advisory review, and `Suggested fix`.
2. **Intermittent (`2/3` Strict -> `Low`):** Verified `2/3` findings under `strict` profile.
3. **Retracted & Not Reproduced:** Refuted leads logged via `claim_retract` with retraction reason (never erased).
4. **Metrics & Calibration (`C1–C5`):** `unique_confirmed`, `affected_locations`, `retracted`, exact `precision = confirmed / (confirmed + retracted)` arithmetic, `controls_tried` / `controls_found` / `interaction_coverage_pct`, and `C1–C5` status.
5. **Coverage & Limits (`not tested`):** Unvisited routes, PreToolUse-blocked actions (forms, POSTs, auth, checkout, downloads), unavailable measurements, non-Chrome browsers, `API sync failed` (if sync errored), and advisory AI status.
6. **Precision Disclaimer:** `Precision does not measure recall.`
7. **Pasteable `LEARNED_RULES`:** `<pattern> -> <not a bug> -> <how to recognize>` list from `.bugarena/learned_rules.json` ready to paste into future runs.

---

## Anti-Patterns

- Never let a Finder (`S1–S9`) or advisory model mark a finding `CONFIRMED`, or pass Finder `hypotheses`/`rationale`/`calculation` to the isolated `VERIFIER`.
- Never submit forms, issue `POST` requests, follow third-party redirects, or probe unauthorized origins during read-only QA.
- Never delete retractions to inflate `PrecisionQualityGate`, fabricate missing metrics (mark them **not tested** or `UNKNOWN`), or label `is_hardening_gap=true` items `"vulnerabilities"`.
- Never log or sync raw bearer tokens, cookies, or private chain-of-thought.
