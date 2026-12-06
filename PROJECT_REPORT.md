# BugArena MCP — Project & Audit Report

- **Generated (UTC):** `2026-12-06T16:57:19+00:00`
- **Repository:** `MCP server`
- **Branch / HEAD:** `main` @ `c00ba47`
- **Tracked Files:** `278` across `26` audited areas
- **Auto-Update Trigger:** `.githooks/pre-commit` + `scripts/update_project_report.py` + `AGENTS.md`

## Audit Verdict
- **Overall Status:** **PASS — Clean Audit & Verification**
- **Audit Engine Summary:** `ROUND 1 | new: 0 | confirmed: 0 | dismissed: 0 | fixed: 0 | open: 0`
- **Module Coverage:** `100.0%` (`100.0%` statically read)
- **Open Confirmed Bugs:** `0` | **Dismissed:** `0` | **Unverified:** `0`
- **Historical Ledger & Fix History:** `75` reconciled fixes (`43` `fix(...)` commits in git history; `2` prior dismissed)

## Verification Status
| Check | Result | Details |
| :--- | :--- | :--- |
| `ruff check src tests scripts` | **PASS (0 issues)** | `All checks passed!` |
| `pytest -q -m "not slow and not browser"` | **PASS (356 passed, 6 deselected in 152.02s (0:02:32))** | `Isolated unit + regression suites` |
| `LoopOperator` Read-Only Audit | **PASS** | `26 areas, 0 open confirmed` |

## MCP Tools
Total registered tools: **38**

| Tool | Description |
| :--- | :--- |
| `bug_detect` | Analyze an error log or traceback, map AST scopes, and locate suspect bug positions. |
| `bug_reproduce` | Synthesize a minimal pytest reproduction test and verify Red-baseline failure in an isolated sandbox. |
| `agent_fix_tournament` | Register, validate, or generate competing candidate patches across bug-fixing personas. |
| `evaluate_patches` | Evaluate tournament candidate patches in isolated sandboxes for Red-to-Green, regressions, AST syntax, and CC delta. |
| `generate_fix_report` | Generate a tournament diagnostic report in markdown, json, or diff format and optionally save it inside repo_path. |
| `generate_bug_report` | Generate and save a standalone Markdown diagnostic report covering suspects, traces, and reproduction status. |
| `bugarena_autonomous_repair` | Run the end-to-end autonomous repair lifecycle: detect, reproduce, tournament, evaluate, and report. |
| `audit_start` | Initialize a multi-agent read-only or fix audit run and return its run_id. |
| `audit_round` | Execute one multi-agent sweep, independent verification, dedupe, and coverage round. |
| `audit_status` | Return ledger counts, coverage percentage, and stop-condition state for an audit run. |
| `finding_verify` | Force independent second-agent dynamic re-verification of one ledger finding. |
| `audit_report` | Generate an evidence-graded audit report; output_file is confined by validate_safe_path. |
| `fix_loop_start` | Execute test-first fix evaluation over confirmed ledger findings (LLM generation gated by auto_generate). |
| `session_prepare` | Detect installed Chrome/Brave/Helium browsers, check API key presence, and return the 13-question pre-start gate without launching any browser. |
| `session_confirm` | Validate questionnaire answers, request IDE browser permission when omitted, enforce passive mode when unauthorized, write scope_and_authorization.md, and issue a session token. |
| `site_audit_start` | Start a site audit. Set precision_profile to strict, standard, or minimal for one read-only background Chrome QA iteration. |
| `site_audit_round` | Advance an authorized site audit by one round. Precision runs retain their profile and route queue. |
| `site_audit_status` | Return confirmed/retracted/rejected claim counts, vault integrity, and details for a site_audit run_id. |
| `browser_cursor_list` | List live or registered [mcp_<browser>] cursor workers, PIDs, ports, and states for a run_id. |
| `inspect_panel` | Run targeted DevTools panel inspection (Elements, Console, Network, Application, Performance/Sensors) on one granted browser. |
| `project_audit_start` | Run a read-only project audit and optionally link site stack frames to local source files via source maps. |
| `report_build` | Build Section 1 & 12 REPORT.md, Chromium REPORT.pdf, report.json, per-finding folders, and unverified_leads.md from CONFIRMED claims only. |
| `verify_pack_build` | Build standalone verification pack (verify/verify.py stdlib-only, VERIFY_PROMPT.md, claims.json, README.txt) for an audit run folder. |
| `claim_retract` | Retract a claim from an audit run; entries are preserved permanently in agents/corrections_log.md and raise self-correction honesty score. |
| `agent_scoreboard` | Return agent honesty, precision, Brier calibration, self-correction rate, and quarantine status for a run or cumulative scoreboard. |
| `merge_both_skills` | Quarantine, security-scan, compatibility-test, and merge an external bug-detecting skill while keeping BugArena as immutable primary MCP. |
| `watch_open` | Start/open the authenticated local Watch Mode live dashboard and return its single-use bootstrap URL. |
| `run_pause` | Pause a running Watch Mode site audit at the next step boundary. |
| `run_resume` | Resume a paused Watch Mode site audit into autopilot execution. |
| `run_step` | Execute exactly one planned step when Watch Mode is paused or stepping. |
| `run_stop` | Stop a running Watch Mode site audit cleanly and release active controls. |
| `run_speed` | Set Watch Mode slow-motion factor between 1.0x and 10.0x. |
| `plan_get` | Return planned Watch Mode steps with rationale, estimated time, dependencies, required flags, and optimization suggestions. |
| `plan_edit` | Skip, remove, restore, reorder, or narrow Watch Mode plan steps; locks required steps and rejects scope widening without re-authorization. |
| `run_mode` | Switch Watch Mode interaction mode between 'view_only' and 'co_pilot'. |
| `run_note` | Append an authenticated user observation or note to the hash-chained Watch Mode event log. |
| `window_layout` | Change Watch Mode cursor window tiling layout ('tile_primary', 'secondary', or 'cascade') and persist preference. |
| `run_events` | Poll hash-chained Watch Mode events emitted since event sequence number `since`. |

## Coverage Matrix
| Area | Files | Static Read | Dynamic / Tested | Findings |
| :--- | :---: | :---: | :---: | :--- |
| `agents` | 37 | YES | YES | - |
| `audit` | 18 | YES | YES | - |
| `browser` | 5 | YES | YES | - |
| `config` | 1 | YES | YES | - |
| `core` | 9 | YES | YES | - |
| `discovery` | 5 | YES | YES | - |
| `docs` | 23 | YES | YES | - |
| `evaluation` | 4 | YES | YES | - |
| `inspect` | 17 | YES | YES | - |
| `linking` | 2 | YES | YES | - |
| `models` | 6 | YES | YES | - |
| `packaging` | 5 | YES | YES | - |
| `personas` | 2 | YES | YES | - |
| `providers` | 3 | YES | YES | - |
| `reporting` | 3 | YES | YES | - |
| `sandbox` | 4 | YES | YES | - |
| `scripts` | 3 | YES | YES | - |
| `server` | 1 | YES | YES | - |
| `services` | 7 | YES | YES | - |
| `skills_merge` | 2 | YES | YES | - |
| `synthesizer` | 3 | YES | YES | - |
| `tests` | 97 | YES | YES | - |
| `tournament` | 3 | YES | YES | - |
| `truth` | 5 | YES | YES | - |
| `verify` | 2 | YES | YES | - |
| `watch` | 11 | YES | YES | - |

## Active Audit Findings
No open audit findings detected in the current codebase.

## Recent Changes
- `c00ba47 feat(discovery): add ECC bug-detection heuristics and wire into engine`
- `80fc5ba Register ecc-error-handling-reviewer persona in agent registry`
- `16c1b09 docs: illustrate BugArena workflows and explain precision QA on main`
- `071bfec feat(qa): expand precision audits and document all 38 MCP tools`
- `22aed28 feat(precision): wire site_audit MCP tools, reports, skills, and E2E tests`
- `8e5d54f feat(precision): extend S1-S9 collectors, ledger sync, and strict QA runner`
- `c3e61ca feat(precision): add S1-S9 roles, SubagentPacket schema, dedupe, verifier & quality gate`
- `3166dae chore(watch): harden security, truth verification, and traceability`
- `674a093 feat(watch): wire truth/safety gating, visible audit defaults, replay & verify pack`
- `192c11f feat(watch): add bounded screencast recorder and CSP-hardened offline replay`
- `a298aca feat(watch): add authenticated Starlette dashboard, 12 Watch MCP tools, and narration`
- `78bda14 feat(watch): add view-only shield, isolated-world co-pilot detection, and origin lock`

## Working Tree Snapshot (`git status --short`)
```text
M  .env.example
M  AGENTS.md
A  LICENSE
M  PROJECT_REPORT.md
M  README.md
M  docs/architecture.md
R  docs/DEVIATIONS.md -> docs/internal/DEVIATIONS.md
R  docs/PLAN.md -> docs/internal/PLAN.md
R  docs/PRECISION_QA_PLAN.md -> docs/internal/PRECISION_QA_PLAN.md
R  docs/REQUIREMENTS_TRACE.md -> docs/internal/REQUIREMENTS_TRACE.md
R  docs/STATE_VERIFICATION.md -> docs/internal/STATE_VERIFICATION.md
R  docs/TOOLING_AVAILABLE.md -> docs/internal/TOOLING_AVAILABLE.md
R  docs/WATCH_DIAGNOSIS.md -> docs/internal/WATCH_DIAGNOSIS.md
R  docs/WATCH_PLAN.md -> docs/internal/WATCH_PLAN.md
R  docs/WATCH_TRACE.md -> docs/internal/WATCH_TRACE.md
M  docs/repository-review.md
M  docs/tools.md
M  pyproject.toml
M  scripts/check_api_keys.py
M  scripts/update_project_report.py
M  src/bugarena/agents/registry.py
M  src/bugarena/agents/runner.py
A  src/bugarena/audit/contract_detectors.py
M  src/bugarena/audit/coverage.py
M  src/bugarena/audit/detectors.py
A  src/bugarena/audit/draft_factory.py
A  src/bugarena/audit/failure_detectors.py
M  src/bugarena/audit/ledger.py
A  src/bugarena/audit/logic_detectors.py
M  src/bugarena/audit/loop.py
M  src/bugarena/audit/probes.py
A  src/bugarena/audit/quality_detectors.py
M  src/bugarena/audit/report.py
A  src/bugarena/audit/security_detectors.py
M  src/bugarena/audit/tools.py
M  src/bugarena/browser/cdp.py
M  src/bugarena/browser/cursor.py
M  src/bugarena/browser/discovery.py
M  src/bugarena/browser/questionnaire.py
A  src/bugarena/core/__init__.py
A  src/bugarena/core/atomic_io.py
A  src/bugarena/core/diff.py
A  src/bugarena/core/filesystem.py
A  src/bugarena/core/hashing.py
A  src/bugarena/core/llm_client.py
A  src/bugarena/core/markdown.py
A  src/bugarena/core/process.py
A  src/bugarena/core/redaction.py
M  src/bugarena/discovery/ecc_heuristics.py
M  src/bugarena/discovery/engine.py
M  src/bugarena/evaluation/test_runner.py
A  src/bugarena/inspect/collector_common.py
M  src/bugarena/inspect/collectors.py
A  src/bugarena/inspect/dom_collectors.py
M  src/bugarena/inspect/matrix.py
A  src/bugarena/inspect/perf_interaction_collectors.py
M  src/bugarena/inspect/precision.py
A  src/bugarena/inspect/precision_brain.py
A  src/bugarena/inspect/precision_gate.py
A  src/bugarena/inspect/precision_models.py
A  src/bugarena/inspect/precision_observer.py
A  src/bugarena/inspect/precision_run.py
M  src/bugarena/inspect/runner.py
M  src/bugarena/inspect/site_audit.py
A  src/bugarena/inspect/site_runner.py
A  src/bugarena/inspect/sync.py
A  src/bugarena/inspect/telemetry_collectors.py
M  src/bugarena/models/tournament.py
M  src/bugarena/reporting/markdown_formatter.py
M  src/bugarena/reporting/v2_report.py
M  src/bugarena/sandbox/manager.py
M  src/bugarena/sandbox/runner.py
M  src/bugarena/sandbox/security.py
M  src/bugarena/server.py
A  src/bugarena/services/__init__.py
A  src/bugarena/services/audit_service.py
A  src/bugarena/services/payload_redaction.py
A  src/bugarena/services/repair_state.py
A  src/bugarena/services/repair_workflow.py
A  src/bugarena/services/site_session_service.py
A  src/bugarena/services/watch_service.py
M  src/bugarena/skills_merge/pipeline.py
M  src/bugarena/tournament/patch_parser.py
M  src/bugarena/tournament/providers/dispatcher.py
M  src/bugarena/truth/claims.py
M  src/bugarena/truth/scoreboard.py
M  src/bugarena/truth/transcript.py
M  src/bugarena/truth/vault.py
M  src/bugarena/verify/pack.py
M  src/bugarena/watch/dashboard/app.py
M  src/bugarena/watch/dashboard/static_html.py
M  src/bugarena/watch/events.py
M  src/bugarena/watch/plan.py
M  src/bugarena/watch/screencast.py
M  src/bugarena/watch/shield.py
M  src/bugarena/watch/windows.py
A  tests/e2e/conftest.py
A  tests/e2e/fixtures/mcp_tools_baseline.json
A  tests/e2e/test_tier1_cli_stdio.py
A  tests/e2e/test_tier1_mcp_contract.py
A  tests/e2e/test_tier1_public_api_compat.py
A  tests/e2e/test_tier2_auth_and_policy_gates.py
A  tests/e2e/test_tier2_path_and_payload_bounds.py
A  tests/e2e/test_tier2_plan_and_evidence_gates.py
A  tests/e2e/test_tier3_workflows.py
A  tests/e2e/test_tier4_scenarios.py
M  tests/regression/test_ecc_041_029_scrub_paths.py
A  tests/regression/test_m1_reporting_and_verify.py
A  tests/regression/test_m1_track_a_fixes.py
A  tests/regression/test_m1_truth_concurrency_and_perf.py
A  tests/regression/test_m2_audit_detectors.py
A  tests/unit/test_core_foundation.py
A  tests/unit/test_gravitas_gate.py
A  tests/unit/test_m2_audit_and_sync.py
A  tests/unit/test_m2_discovery_and_heuristics.py
A  tests/unit/test_m2_skills_merge.py
A  tests/unit/test_m3_browser_watch.py
A  tests/unit/test_m3_inspect_server.py
M  tests/unit/test_phase0_fixes.py
M  tests/unit/test_security.py
```

## How This Report Stays Updated
Run anytime after editing files (runs automatically on `git commit` when `.githooks` is active):
```bash
python scripts/update_project_report.py
```
