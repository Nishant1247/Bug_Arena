# BugArena MCP — Project & Audit Report

- **Generated (UTC):** `2026-12-02T14:45:57+00:00`
- **Repository:** `MCP server`
- **Branch / HEAD:** `upgrade/bugarena-agents` @ `22aed28`
- **Tracked Files:** `219` across `24` audited areas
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
| `pytest -q -m "not slow and not browser"` | **PASS (196 passed, 6 deselected in 131.70s (0:02:11))** | `Isolated unit + regression suites` |
| `LoopOperator` Read-Only Audit | **PASS** | `24 areas, 0 open confirmed` |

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
| `agents` | 36 | YES | YES | - |
| `audit` | 12 | YES | YES | - |
| `browser` | 5 | YES | YES | - |
| `config` | 1 | YES | YES | - |
| `discovery` | 4 | YES | YES | - |
| `docs` | 22 | YES | YES | - |
| `evaluation` | 4 | YES | YES | - |
| `inspect` | 6 | YES | YES | - |
| `linking` | 2 | YES | YES | - |
| `models` | 6 | YES | YES | - |
| `packaging` | 4 | YES | YES | - |
| `personas` | 2 | YES | YES | - |
| `providers` | 3 | YES | YES | - |
| `reporting` | 3 | YES | YES | - |
| `sandbox` | 4 | YES | YES | - |
| `scripts` | 3 | YES | YES | - |
| `server` | 1 | YES | YES | - |
| `skills_merge` | 2 | YES | YES | - |
| `synthesizer` | 3 | YES | YES | - |
| `tests` | 75 | YES | YES | - |
| `tournament` | 3 | YES | YES | - |
| `truth` | 5 | YES | YES | - |
| `verify` | 2 | YES | YES | - |
| `watch` | 11 | YES | YES | - |

## Active Audit Findings
No open audit findings detected in the current codebase.

## Recent Changes
- `22aed28 feat(precision): wire site_audit MCP tools, reports, skills, and E2E tests`
- `8e5d54f feat(precision): extend S1-S9 collectors, ledger sync, and strict QA runner`
- `c3e61ca feat(precision): add S1-S9 roles, SubagentPacket schema, dedupe, verifier & quality gate`
- `3166dae chore(watch): harden security, truth verification, and traceability`
- `674a093 feat(watch): wire truth/safety gating, visible audit defaults, replay & verify pack`
- `192c11f feat(watch): add bounded screencast recorder and CSP-hardened offline replay`
- `a298aca feat(watch): add authenticated Starlette dashboard, 12 Watch MCP tools, and narration`
- `78bda14 feat(watch): add view-only shield, isolated-world co-pilot detection, and origin lock`
- `d4dc59f feat(watch): add visible Watch Mode windows, tiling, anti-throttle, and focus checks`
- `0a56805 feat(watch): add RunEventBus, RunController, RunPlanManager, and Vault locks`
- `76623e0 docs: add Watch Mode Phase W0 diagnosis, tooling inventory, and W1 plan`
- `d617c4a Merge remote-tracking branch 'origin/main' into upgrade/bugarena-agents`

## Working Tree Snapshot (`git status --short`)
```text
M  .agents/skills/bugarena-repair/SKILL.md
A  .agents/skills/precision-qa-auditor/SKILL.md
M  .env.example
M  .gitignore
M  PROJECT_REPORT.md
M  README.md
M  docs/PRECISION_QA_PLAN.md
M  docs/architecture.md
M  docs/configuration.md
M  docs/tools.md
M  src/bugarena/agents/prompts/console_analyst.md
M  src/bugarena/agents/prompts/dom_a11y_analyst.md
M  src/bugarena/agents/prompts/network_analyst.md
M  src/bugarena/agents/prompts/performance_memory_analyst.md
M  src/bugarena/agents/prompts/precision_calculator.md
M  src/bugarena/agents/prompts/responsive_analyst.md
M  src/bugarena/agents/prompts/severity_calculator.md
M  src/bugarena/agents/prompts/storage_security_analyst.md
M  src/bugarena/agents/prompts/triage_reasoner.md
M  src/bugarena/inspect/collectors.py
M  src/bugarena/inspect/precision.py
M  src/bugarena/inspect/runner.py
M  src/bugarena/inspect/site_audit.py
M  src/bugarena/reporting/v2_report.py
M  src/bugarena/server.py
M  tests/unit/test_precision_collectors.py
M  tests/unit/test_precision_qa.py
```

## How This Report Stays Updated
Run anytime after editing files (runs automatically on `git commit` when `.githooks` is active):
```bash
python scripts/update_project_report.py
```
