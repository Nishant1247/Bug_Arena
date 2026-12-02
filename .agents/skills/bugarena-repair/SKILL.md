---
name: bugarena-repair
description: >-
  Use BugArena MCP for a precision-qa-auditor read-only website QA run with Chrome evidence,
  independent verification and impact-ranked reporting, or for a repository bug repair tournament
  that reproduces a failure, compares patches and checks regressions.
---

# BugArena Multi-Agent Bug Repair & Tournament Skill

## Precision QA mode

Use this branch (or the standalone [precision-qa-auditor](../precision-qa-auditor/SKILL.md) skill) for a read-only public website QA audit. For a repository target, use the read-only repository audit tools (`audit_start`, `audit_round`, `audit_status`, `finding_verify`, `audit_report`). A browser audit requires an explicit site URL; leave browser checks marked **not tested** when only source code is available.

### 1. Ledger, Profile Defaults & Optional Sync

- **Config Mapping (`TARGET`, `PROFILE`, `MAX_ITERATIONS`, `USER_API`):** `TARGET` maps to the authorized `url` (`session_confirm` / `site_audit_start`), `PROFILE` maps to `precision_profile="strict"`, `MAX_ITERATIONS` maps to `max_iterations=60` (`1..60`), and `USER_API` maps to optional `USER_API_BASE_URL` / `USER_API_KEY_ENV`.
- **Local BugArena Ledger (Default):** State, hash-chained `EvidenceVault` artifacts, and learned patterns persist locally under `.bugarena/` (`precision_ledger.json`, `EvidenceVault`, `.bugarena/learned_rules.json`).
- **Default Profile & Cap:** `precision_profile="strict"`, `max_iterations=60` (`1..60`). Profiles: `strict` (`3/3` clean reproductions + 2nd deterministic `G1` check; `2/3` + `G1` -> `INTERMITTENT` `Low`), `standard` (`2/2` + `G1`), `minimal` (`LOGGED` leads only).
- **Optional Control-Plane Sync (`USER_API_BASE_URL` / `USER_API_KEY_ENV`):** Set `USER_API_BASE_URL` (HTTPS host distinct from the target) and `USER_API_KEY_ENV` (name of the env var holding the bearer token) on the MCP server. Keep tokens, cookies, and raw credentials out of tool calls, evidence, and reports. Synced screenshots contain visible page pixels only. If sync fails after 1 retry, continue on the local BugArena ledger and record **API sync failed** under `Coverage and limits` (`not tested`).
- **Optional Advisory Reasoning (`BUGARENA_PRECISION_BRAIN=1`):** Sends bounded, secret/PII-scrubbed candidate summaries (max 12 candidates) for advisory `THINK`/`REASON` checks (`BUGARENA_PRECISION_BRAIN_MODEL`); it cannot mutate evidence or mark findings `CONFIRMED`.

### 2. Rules R1–R10

- **R1 (Authorization & Scope Lock):** Run `session_prepare` and `session_confirm` with target URL, `access_level="passive"`, scope, and explicit Chrome grant; respect `scope_paths`, `robots.txt`, `max_pages`, and `max_iterations`.
- **R2 (Local Ledger & Secret Hygiene):** Persist locally by default; fall back cleanly if optional `USER_API_BASE_URL` / `USER_API_KEY_ENV` fails; redact secrets/tokens/cookies everywhere.
- **R3 (EvidenceVault Proof & No CoT Leak):** Every `SubagentPacket` and confirmed finding requires a visible-page screenshot + finding-specific telemetry `evidence_refs[]`, `steps`, `expected`, `observed`, and one-sentence `impact`. Keep private chain-of-thought out of evidence/reports.
- **R4 (Multi-Viewport & Deterministic `CALC`):** Inspect `1440x900`, `768x1024`, and `390x900` per route; include `THINK` (2–3 hypotheses), `REASON` (`LEAD | DISCARD`), and `CALC` (formula + inputs + units). Mark unmeasured values **not tested**.
- **R5 (Dedupe & `L1–L7` Filtering):** Filter `KNOWN_FALSE_POSITIVE_CLASSES` (`L1–L7`) and collapse duplicate symptoms by `root_cause_key` with merged `affected_locations[]`.
- **R6 (Impact Severity & Hardening Gaps):** Score `High` / `Medium` / `Low` strictly from `IMPACT` (`SeverityImpactScorer`); missing headers and cookie flags (`is_hardening_gap=true`) are strictly `Low` `"configuration gap"`, never `"vulnerabilities"`.
- **R7 (Strict Read-Only & PreToolUse Block):** Allow same-origin public `GET`s and safe local controls only; PreToolUse / `_PrecisionTransport` blocks forms, `POST`s, logins, signups, checkouts, downloads, redirects, and third-party origins, logging blocked items under `not tested`.
- **R8 (Context Attribution & `UNKNOWN`):** Record `region`, UTC `timestamp`, and `viewport` for dynamic/localized checks (pricing, `C5`); report `UNKNOWN` or **not tested** when unconfirmed.
- **R9 (Finder/Verifier Isolation):** Finders (`S1–S9`) emit `LEAD | DISCARD` only, never `CONFIRMED`. `PrecisionVerifier.strip_finder_context` strips Finder `hypotheses`, `rationale`, and `calculation` before isolated clean replay (`3/3` strict / `2/2` standard) + second deterministic `G1` check.
- **R10 (Quality Gate & Honest Reporting):** Enforce `PrecisionQualityGate` (`precision = confirmed / (confirmed + retracted) >= 80%`) every 5 iterations and before `/report`; below 80%, halt discovery, re-verify confirmed items, and capture `/learn` rules. Never delete retractions; always state `Precision does not measure recall.`

### 3. Subagent Contract, `SubagentPacket` & Context Isolation

Every specialist executes **`THINK` (2–3 competing hypotheses) -> act -> `REASON` (argue against own hypothesis, `LEAD | DISCARD`) -> `CALC` (formula + inputs)** and emits a `SubagentPacket`:

```json
{
  "agent": "S1-S9 role name",
  "route": "/path",
  "viewport": "1440x900",
  "hypotheses": ["Hypothesis A", "Hypothesis B"],
  "observation": "Exact measured observation from EvidenceVault",
  "calculation": "explicit_formula = inputs -> result",
  "verdict": "LEAD | DISCARD",
  "rationale": "Counterargument check and why lead stands or is discarded",
  "evidence_refs": ["EV-0001", "EV-0002"],
  "root_cause_key": "domain:root-cause:selector-or-path",
  "confidence": 0.9
}
```

(`SubagentPacket` also enforces one-sentence `impact` and carries `steps[]`, `expected`, `observed`, `affected_locations[]`, `suggested_fix`, `model_review`, `model_suggested_verdict`, and `is_hardening_gap`.) For Finder/Verifier context isolation, `PrecisionVerifier.strip_finder_context` passes only `{ route, viewport, steps, expected }` to the clean `VERIFIER`.

### 4. Agents & S1–S9 Formulas

- **Coordinating & Cross-Cutting Roles:** `ORCHESTRATOR` (coordinating agent / `PrecisionRun`), `PLANNER` (`SEED_ROUTES`, `/sitemap.xml`, `PrecisionBrain.think`), `FINDER` (`S1–S9`), `VERIFIER` (`verifier`), `SECURITY` (`S8` `storage-security-analyst`), `REPORTER` (`report-writer` / `build_precision_report`), `triage-reasoner`, `severity-calculator`, and `precision-calculator`.
- **S1 `keyboard-a11y-analyst`:** Tab/Escape traversal, skip link, focus ring, overlay `role="dialog"`, `inert` background; formulas `no_visible_focus = noVisibleFocus / tabStops * 100%` and `escaping_transitions = escape_count / (samples - 1)`.
- **S2 `network-analyst`:** Same-origin HTTP 4xx/5xx, failed loads, slow `/api/` (`>= 300 ms`), visible broken images (`naturalWidth === 0`); formula `failure_rate = failed_requests / total_requests * 100%`.
- **S3 `console-analyst`:** CDP exceptions, `console.error`/`assert`, `Log.entryAdded`, `Audits.issueAdded`, `[role="alert"]` exception pairing; formulas `exception_count`, `console_error_count`, `log_error_count`, `audits_issue_count`, `recurrence = recurring_hits / reload_attempts`.
- **S4 `dom-a11y-analyst`:** DOM + `Accessibility.getFullAXTree`, missing `alt`, unlabeled inputs, duplicate IDs, `lang`/charset, WCAG contrast; formula `contrast = (L1 + 0.05) / (L2 + 0.05)` vs `4.5` AA threshold, plus `missing_alt_count`, `unlabeled_inputs`, `duplicate_id_groups`, `ax_nodes`.
- **S5 `responsive-analyst`:** All 3 viewports (`1440x900`, `768x1024`, `390x900`); formulas `horizontal_overflow = scrollWidth - clientWidth` (CSS px) and `small_tap_targets / total_tap_targets` (`min(width, height) < 44` px).
- **S6 `content-consistency-analyst`:** Compare plans, currencies, billing periods, FAQ vs offer (`region`, UTC `timestamp`, `viewport` per R8); formulas `normalized_annual = monthly_amount * 12` vs stated annual, `distinct displayed values for the same field = N`.
- **S7 `interaction-analyst`:** Safe read-only controls (`details > summary`, `input[type=search]`, filter `select`, tabs/disclosures, `404` probe); PreToolUse blocks forms/POSTs/auth/checkout/downloads (`not tested`); formulas `interaction_coverage = controls_tried / controls_found * 100%`, `Open disclosures after activating this control = 0 / 1`.
- **S8 `storage-security-analyst` (`SECURITY`):** Passive 5 headers (`Content-Security-Policy`, `X-Frame-Options`, `Referrer-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`), mixed content, cookie flags (`Secure`, `HttpOnly`, `SameSite`); formulas `headers_present = present_count / 5`, `cookie_flag_gaps = cookies_missing_flags / total_cookies`. Strictly `Low` `"configuration gap"` (Rule R6).
- **S9 `performance-memory-analyst`:** `CLS = max(session window sums of impact * distance)` (`> 0.10`), `long_tasks_over_50ms` (`> 50 ms`), `heap_delta = heap_after - heap_before` (`> 500_000` bytes or detached `leakedCount > 0`), transferred/encoded bytes; mark post-cutoff or unavailable metrics **not tested**.

### 5. Known False-Positive Classes (L1–L7)

- **L1:** Lazy-load notices on images that load and render fine (report only on HTTP 404/`naturalWidth === 0`/CLS).
- **L2:** Console or network noise from ad-blockers or blocked third-party trackers (`ERR_BLOCKED_BY_CLIENT`).
- **L3:** Static code-pattern matches (`document.write`, `innerHTML`) with no runtime failure.
- **L4:** One-time navigation aborts (`net::ERR_ABORTED`) that do not recur across reloads.
- **L5:** Transient errors that vanish cleanly on a second reload.
- **L6:** Generic best-practice advice with no demonstrable user or system harm.
- **L7:** Single root cause counted redundantly across multiple locations without deduplication.

### 6. Loop Commands, Queue, Quality Gate, Calibration (C1–C5) & 7-Section Final Output

- **Loop Commands & MCP Tools:** `/plan` (`session_prepare`, `session_confirm`, `site_audit_start(url, run_id, session_token, precision_profile="strict", max_iterations=60)` seeding `ROUTE_QUEUE` from `SEED_ROUTES` + `/sitemap.xml`), `/explore` (`site_audit_round` across 3 viewports with `PreToolUse` blocking logged under `not tested` and `PostToolUse` `EvidenceVault` capture + secret scrubbing), `/dedupe` (`triage-reasoner` `root_cause_key` merge + `L1–L7` filter), `/verify` (`3/3` strict + G1 -> `CONFIRMED`, `2/3` + G1 -> `INTERMITTENT` `Low`, `2/2` standard, failed -> `claim_retract`), `/learn` (`.bugarena/learned_rules.json`), `/quality-gate` (every 5 iterations and before `/report`: `precision = confirmed / (confirmed + retracted) >= 80%`), `/loop-status` (`site_audit_status`), `/report` (`Stop` hook enforcing `completed=true`, `PrecisionQualityGate >= 80%`, and `EvidenceVault.verify_chain()` before `report_build`).
- **Calibration (C1–C5, Iteration 1 Separate from Findings):** Search overlay focus behavior (**C1**), `am-new-noise.avif` failure/content-type (**C2**), `/cdn-cgi/trace` status (**C3**, expected `404`), document headers `Content-Security-Policy` / `X-Frame-Options` / `Referrer-Policy` (**C4**), and `/unlimited` lifetime offer vs FAQ (**C5** with `region`, UTC `timestamp`, `viewport`). Record non-applicable or **not tested** on other targets; never contact the example CDN outside the approved origin.
- **7-Section Final Output:** (1) Priority-ranked Confirmed Findings + repro/THINK/REASON/CALC/fix, (2) Intermittent (`2/3` strict `Low`), (3) Retracted & Not Reproduced (`claim_retract`), (4) Metrics & Calibration (`C1–C5`), (5) Coverage & Limits (`not tested`, unvisited routes, PreToolUse blocks, `API sync failed` if any), (6) `Precision does not measure recall.`, and (7) pasteable `LEARNED_RULES` (`<pattern> -> <not a bug> -> <how to recognize>`).

This skill guides the agent through an autonomous, verified bug lifecycle. Rather than accepting a single LLM fix proposal that might introduce subtle regressions or excessive code churn, this workflow runs a competitive tournament where multiple candidate patches are objectively tested and scored.

---

## When to Activate

- The user reports a bug, error log, runtime exception, or unexpected behavior in a codebase.
- The user requests to "find and fix bugs with multiple agents", "recreate the bug and test fixes", or "compare bug fixes across agents".
- The user needs an objective guarantee that a proposed patch does not break existing test suites.

---

## Anti-Patterns

- Never evaluate patches without a failing Red reproduction baseline (`bug_reproduce`) or bypass sandbox regression checks.
- In Precision QA mode, never let Finders mark `CONFIRMED`, never pass Finder reasoning to `VERIFIER`, never delete retractions to pass `PrecisionQualityGate`, and never emit `POST`/form/third-party requests in read-only mode.
- Never leak bearer tokens, cookies, or private chain-of-thought into `EvidenceVault`, sync payloads, or reports.

---

## Prerequisites & Tools

Ensure the `bugarena` MCP server is active in `mcp_config.json`. The server exposes:
- `bug_detect`: Scans repository and stack traces to isolate suspect AST scopes.
- `bug_reproduce`: Synthesizes a minimal pytest case and asserts the **Red baseline** (must fail on unpatched code).
- `agent_fix_tournament`: Registers candidate patches from distinct agent personas.
- `evaluate_patches`: Applies each patch in an ephemeral sandbox, executes reproduction + regression tests, and scores accuracy.
- `generate_fix_report`: Produces a comparative leaderboard and git-apply patch, saving a complete `.md` report to disk.
- `generate_bug_report`: Generates and saves a standalone `.md` diagnostic report containing the bug description, suspects, and reproduction test.
- `bugarena_autonomous_repair`: Executes the entire 5-stage tournament end-to-end and saves the `.md` report.
- `audit_start`: Initializes a read-only multi-agent audit run and module coverage tracker.
- `audit_round`: Runs one specialist detection, deduplication, and probe round.
- `audit_status`: Queries current round ledger counts and coverage percentage.
- `finding_verify`: Independently verifies or dismisses a candidate finding in the ledger.
- `audit_report`: Writes an evidence-graded audit report under `.bugarena/`.
- `fix_loop_start`: Orchestrates test-first remediation over confirmed audit findings.
- `session_prepare`: Detects installed browsers and keys and returns the pre-start questionnaire.
- `session_confirm`: Enforces authorization gate, writes `scope_and_authorization.md`, and issues session token.
- `site_audit_start`: Runs multi-browser CDP site audit for an authorized session.
- `site_audit_round`: Runs an additional multi-browser site audit and verification round.
- `site_audit_status`: Returns claim statuses and vault integrity.
- `browser_cursor_list`: Lists isolated `[mcp_<browser>]` cursors.
- `inspect_panel`: Inspects one DevTools panel on a granted browser.
- `project_audit_start`: Runs project audit and links site findings through source maps.
- `report_build`: Generates `REPORT.md`, `REPORT.pdf`, `report.json`, and per-finding evidence folders.
- `verify_pack_build`: Generates offline `verify.py` and `VERIFY_PROMPT.md`.
- `claim_retract`: Logs a first-class claim retraction into `corrections_log.md`.
- `agent_scoreboard`: Reads honesty, precision, and Brier calibration scores.
- `merge_both_skills`: Quarantines, security-scans, and merges external skills while keeping BugArena primary.
- `watch_open`: Opens the authenticated local Watch Mode live dashboard for a run.
- `run_pause`: Pauses Watch Mode execution at the next step boundary.
- `run_resume`: Resumes Watch Mode execution into autopilot mode.
- `run_step`: Executes one planned Watch Mode step cleanly.
- `run_stop`: Stops Watch Mode execution cleanly.
- `run_speed`: Sets slow-motion factor (`1.0x`–`10.0x`).
- `plan_get`: Lists planned Watch Mode steps, rationale, dependencies, and suggestions.
- `plan_edit`: Edits, skips, reorders, or narrows Watch Mode plan steps safely.
- `run_mode`: Switches Watch Mode interaction between `view_only` and `co_pilot`.
- `run_note`: Records a user note into the hash-chained Watch Mode event log.
- `window_layout`: Sets cursor window tiling layout (`tile_primary`, `secondary`, `cascade`).
- `run_events`: Polls hash-chained Watch Mode events since a given sequence number.

---

## The 5-Stage Repair Workflow

### Stage 1: Bug Localization & AST Slicing
1. Call `bug_detect(repo_path, error_log, hint)` with the stack trace or error log.
2. Review the returned `suspects`:
   - Inspect `file_path`, `function_name`, `line_range`, and `code_snippet`.
   - Identify the primary suspect (highest confidence frame).

### Stage 2: Deterministic Red-First Reproduction
1. Call `bug_reproduce(repo_path, suspect_file, bug_description, function_name, call_expr, expected_behavior)`.
2. Verify the response status:
   - **`REPRODUCED_RED`**: Confirmed! The synthesized test fails on the original codebase with the expected error signature.
   - **`FALSE_POSITIVE_REPRO`**: The test passed on the unpatched codebase. Adjust `call_expr` or `expected_behavior` to accurately capture the defect.
3. Save `test_file_path` and `test_code` for verification.

### Stage 3: Multi-Agent Candidate Generation
Formulate candidate patches using 4 distinct engineering perspectives:
1. **Surgical Minimalist**:
   - Objective: Minimum lines changed, zero reformatting, exact control flow preserved.
   - Ideal for: Hotfixes and critical paths.
2. **Defensive Guardian**:
   - Objective: Robust guard clauses, precondition checks, null-safety, and exception handling.
   - Ideal for: Boundary errors and uncaught exceptions.
3. **Deep Architectural Fixer**:
   - Objective: Identifies root design flaws and refactors clean abstractions.
   - Ideal for: State synchronization, race conditions, or bad contracts.
4. **Contract & Type Enforcer**:
   - Objective: Enforces strict type signatures, Pydantic/dataclass validation, and invariants.

Submit candidate diffs using `agent_fix_tournament(repo_path, repro_test_file, candidate_patches_raw)`.

### Stage 4: Sandboxed Verification & Scoring
1. Call `evaluate_patches(repo_path, tournament_id, repro_test_file, repro_code)`.
2. Each patch is tested inside an ephemeral temp-directory copy of the repository (or optional `docker`/`podman --network=none --read-only --cap-drop=ALL` container when `BUGARENA_SANDBOX_MODE=container`):
   - **Red-to-Green Gate**: The reproduction test must PASS.
   - **Zero Regression Gate**: Regressions in existing tests must equal 0.
   - **AST & Churn Analysis**: Penalizes unnecessary churn ($Q_{\text{churn}}$) and cyclomatic complexity increases ($Q_{\text{complexity}}$).
3. The server computes the composite score $S(p) \in [0, 100]$:
   $$S(p) = 40 \cdot R(p) + 30 \cdot Q_{\text{reg}}(p) + 15 \cdot Q_{\text{churn}} + 10 \cdot Q_{\text{complexity}} + 5 \cdot Q_{\text{mutation}}$$
   (`Q_reg = 0` when `total_regressions_checked == 0`, and `Q_mutation = 0` when unmeasured.)

### Stage 5: Fix Presentation & Application
1. Call `generate_fix_report(tournament_id, format="markdown")`.
2. Present the winning **Champion Patch** to the user with:
   - Comparative leaderboard showing all competing personas.
   - Why the champion won (e.g., zero regressions + minimal churn).
   - Unified git diff.
   - Command to apply: `git apply fix.patch`.

---

## Fast-Path: End-to-End Autonomous Repair

For single-call execution, invoke `bugarena_autonomous_repair`:
```python
result = call_mcp_tool(
    "bugarena",
    "bugarena_autonomous_repair",
    {
        "repo_path": "/path/to/repo",
        "error_log": "<stack trace>",
        "bug_description": "divide(10, 0) raises ZeroDivisionError instead of returning 0.0",
        "call_expr": "Calculator().divide(10, 0)",
        "expected_behavior": "Calculator().divide(10, 0) == 0.0",
        "candidate_patches_raw": [
            {
                "candidate_id": "cand_surgical_01",
                "persona": "surgical_minimalist",
                "explanation": "Added zero check guard clause",
                "diff": "--- a/src/calc.py\n+++ b/src/calc.py\n@@ -3,2 +3,4 @@\n def divide(self, a: float, b: float) -> float:\n+    if b == 0:\n+        return 0.0\n     return a / b\n",
            }
        ],
    },
)
```
