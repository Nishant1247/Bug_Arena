---
name: bugarena-repair
description: >-
  Use BugArena MCP for a precision-qa-auditor read-only website QA run with Chrome evidence,
  independent verification and impact-ranked reporting, or for a repository bug repair tournament
  that reproduces a failure, compares patches and checks regressions.
---

# BugArena Multi-Agent Bug Repair & Tournament Skill

## Precision QA mode

Use this branch for a public QA audit. For a repository target, use the read-only repository audit tools. A browser audit requires an explicit site URL. Leave browser checks marked **not tested** when only source is available.

1. **Plan.** Call `session_prepare` and `session_confirm` with the user's target, authorized scope, output location and Chrome grant. Set the page budget to the agreed coverage. Start with `site_audit_start(url, run_id, session_token, precision_profile="strict", max_iterations=60)`. The limit may be lowered. Commands such as `/plan`, `/explore`, `/dedupe`, `/verify` and `/learn` name stages within this workflow.
2. **Explore.** Use `site_audit_round` with the same run ID and token to advance the queue. Inspect the three viewports at 1440×900, 768×1024 and 390×900. Restrict discovery to permitted public routes on the same origin. Record blocked actions, failed loads and missing measurements under coverage. Keep private reasoning out of evidence. Record testable alternatives, observations, calculations with units and a short evidence-based verdict.
3. **Triage and verify.** A candidate needs steps, expected and observed behavior, a specific user impact, a screenshot and an exact DOM, accessibility, console, network or header record. Combine locations only when the root cause matches. Give the independent verifier the steps, expected behavior, route and viewport. Use fresh observations and a second deterministic method to rule out plausible alternative explanations. Strict requires 3/3 reproductions. A verified 2/3 result belongs in the separate Low priority intermittent section. Standard requires 2/2. Minimal collects leads only.
4. **Stop and report.** Inspect `site_audit_status` for counts, remaining routes and the stop reason. Continue until the extra pass finds no new candidates, the configured limit is reached or the quality gate blocks publication. At every fifth iteration and at stop, inspect the evidence, unique causes and precision. Below 80%, recheck confirmed items before further discovery. Never erase retractions to improve precision. Call `report_build` on a completed, passing run. List unvisited routes, blocked actions and measurements that did not run, even if the findings table is empty.

### Specialist checks

Request `access_level="passive"` for public QA and grant Chrome explicitly. Optional synchronization uses the operator's `USER_API_BASE_URL` and `USER_API_KEY_ENV` settings on the MCP server. The latter names the environment variable holding the bearer token. Keep the token out of calls, evidence and reports. Synced screenshots contain the visible page pixels. If the API fails after one retry, continue with the local ledger and include **API sync failed** under coverage and limits.

| Specialist | Evidence needed to advance a lead |
| --- | --- |
| Keyboard accessibility | Actual Tab and Escape behavior, focused element, overlay semantics, containment and focus return. Count stops leaving the overlay. |
| Network | Same-origin request, status, content type, observed breakage and recurrence. Count failed and total requests per load. |
| Console | Exact recurring error and the affected user action. Exclude tracker or browser blocking noise. |
| DOM and accessibility | Element or accessibility-tree node, accessible name, image alternative, broken anchor, clipping or measured contrast. Compare the correct threshold for text size. |
| Responsive layout | Viewport, element bounds and horizontal overflow in CSS pixels. Record tap-target dimensions. |
| Content consistency | Compare like plans, currencies, regions and billing periods. For a price discrepancy record both values, arithmetic, time and region if known. |
| Interaction | Exercise safe local controls such as disclosure widgets. Record tried / found. Skip actions with uncertain effects and all submissions, sign-ins, purchases and downloads. |
| Configuration | Inspect observed document headers and cookie attributes passively. Record configuration gaps as Low and require demonstrated impact for a finding. |
| Performance | Use measured layout-shift entries, long-task durations and observed transferred bytes. Mark unavailable measurements explicitly. |

On the first iteration, record calibration separately from findings. Check the search overlay's focus behavior (C1), observed media failure for `am-new-noise.avif` (C2), the permitted `/cdn-cgi/trace` status (C3), document headers (C4), and the lifetime offer versus FAQ on `/unlimited` (C5). Calibration expectations refer to the original example site. Record non-applicable or untested cases on other targets. Never contact the example CDN outside the approved origin.

Reject transient navigation aborts, tracker failures, harmless lazy loading, static pattern matches, duplicate locations, and generic advice without impact. A retraction should explain the cause and how to recognize it in a future run. Report confirmed findings by priority, exact evidence and locations, followed by steps and fixes, intermittent cases, retractions, metrics, coverage limits and pasteable learned rules. Precision measures reviewed verdicts. It does not measure recall.

This skill guides the agent through an autonomous, verified bug lifecycle. Rather than accepting a single LLM fix proposal that might introduce subtle regressions or excessive code churn, this workflow runs a competitive tournament where multiple candidate patches are objectively tested and scored.

---

## When to Activate

- The user reports a bug, error log, runtime exception, or unexpected behavior in a codebase.
- The user requests to "find and fix bugs with multiple agents", "recreate the bug and test fixes", or "compare bug fixes across agents".
- The user needs an objective guarantee that a proposed patch does not break existing test suites.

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
