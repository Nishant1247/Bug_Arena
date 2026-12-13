# BugArena MCP — Project & Audit Report

- **Generated (UTC):** `2026-12-12T21:18:37+00:00`
- **Repository:** `Bug_Arena`
- **Branch / HEAD:** `codex/gateway-redaction` @ `e703ec9`
- **Tracked Files:** `1769` across `27` audited areas
- **Auto-Update Trigger:** `.githooks/pre-commit` + `scripts/update_project_report.py` + `AGENTS.md`

## Audit Verdict
- **Overall Status:** **PASS — Clean Audit & Verification**
- **Audit Engine Summary:** `ROUND 1 | new: 0 | confirmed: 0 | dismissed: 0 | fixed: 0 | open: 0`
- **Module Coverage:** `100.0%` (`100.0%` statically read)
- **Open Confirmed Bugs:** `0` | **Dismissed:** `0` | **Unverified:** `0`
- **Historical Ledger & Fix History:** `0` reconciled fixes (`43` `fix(...)` commits in git history; `0` prior dismissed)

## Verification Status
| Check | Result | Details |
| :--- | :--- | :--- |
| `ruff check src tests scripts` | **PASS (0 issues)** | `All checks passed!` |
| `pytest -q --tb=short` | **PASS (440 passed in 229.39s (0:03:49))** | `Isolated unit + regression suites` |
| `LoopOperator` Read-Only Audit | **PASS** | `27 areas, 0 open confirmed` |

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
| `audit` | 28 | YES | YES | - |
| `browser` | 6 | YES | YES | - |
| `bugarena` | 1 | YES | YES | - |
| `config` | 1 | YES | YES | - |
| `core` | 9 | YES | YES | - |
| `discovery` | 5 | YES | YES | - |
| `docs` | 31 | YES | YES | - |
| `evaluation` | 4 | YES | YES | - |
| `inspect` | 17 | YES | YES | - |
| `linking` | 2 | YES | YES | - |
| `models` | 6 | YES | YES | - |
| `other` | 1465 | YES | YES | - |
| `packaging` | 5 | YES | YES | - |
| `personas` | 2 | YES | YES | - |
| `providers` | 3 | YES | YES | - |
| `reporting` | 3 | YES | YES | - |
| `sandbox` | 4 | YES | YES | - |
| `scripts` | 3 | YES | YES | - |
| `services` | 7 | YES | YES | - |
| `skills_merge` | 2 | YES | YES | - |
| `synthesizer` | 3 | YES | YES | - |
| `tests` | 104 | YES | YES | - |
| `tournament` | 3 | YES | YES | - |
| `truth` | 5 | YES | YES | - |
| `verify` | 2 | YES | YES | - |
| `watch` | 11 | YES | YES | - |

## Active Audit Findings
No open audit findings detected in the current codebase.

## Recent Changes
- `e703ec9 Merge pull request #4 from Nishant1247/alert-autofix-3`
- `d5d0eb0 Merge pull request #3 from Nishant1247/revert-2-alert-autofix-3`
- `c25743f Potential fix for code scanning alert no. 1: Clear-text storage of sensitive information`
- `2d96589 Potential fix for pull request finding 'CodeQL / Incomplete URL substring sanitization'`
- `7d04594 Potential fix for code scanning alert no. 2: Incomplete URL substring sanitization`
- `0d48f92 Revert "Potential fix for code scanning alert no. 3: Incomplete URL substring sanitization"`
- `4f6d886 Merge pull request #2 from Nishant1247/alert-autofix-3`
- `66ab8d8 Potential fix for code scanning alert no. 1: Clear-text storage of sensitive information`
- `b53ff2a Potential fix for code scanning alert no. 3: Incomplete URL substring sanitization`
- `6aa717d Configure GitHub language detection for BugArena source`
- `dc4fb02 Update Bug Arena`
- `107a8a5 docs: explain handbook audit metrics and Watch Mode login`

## Working Tree Snapshot (`git status --short`)
```text
A  .agents/skills/bugbounty-security-testing/SKILL.md
A  .agents/skills/bugbounty-security-testing/references/chapters-01-to-10.md
A  .agents/skills/bugbounty-security-testing/references/chapters-11-to-19.md
A  .agents/skills/security-testing-handbook/SKILL.md
A  .agents/skills/security-testing-handbook/references/validation-bugarena-reporting.md
A  .agents/skills/security-testing-handbook/references/vulnerability-taxonomy.md
 M PROJECT_REPORT.md
M  README.md
M  docs/architecture.md
M  packages/mcp-ts/package-lock.json
M  packages/mcp-ts/package.json
M  packages/mcp-ts/src/index.ts
M  packages/mcp-ts/src/router/engineRouter.ts
M  packages/mcp-ts/src/rpc/workerClient.ts
M  packages/mcp-ts/src/tools/registry.ts
M  packages/mcp-ts/tests/engineRouter.test.ts
M  packages/mcp-ts/tests/integration.test.ts
M  packages/mcp-ts/tests/registry.test.ts
M  packages/mcp-ts/tests/workerClient.test.ts
M  src/bugarena/core/redaction.py
M  src/bugarena/services/payload_redaction.py
M  src/bugarena/skills_merge/pipeline.py
M  tests/e2e/conftest.py
M  tests/e2e/test_tier1_cli_stdio.py
M  tests/regression/test_ecc_019_dotenv.py
M  tests/regression/test_ecc_036_check_api_keys.py
M  tests/regression/test_ecc_040_docs_sync.py
M  tests/regression/test_ecc_041_029_scrub_paths.py
M  tests/regression/test_m2_audit_detectors.py
M  tests/unit/test_browser_layer.py
M  tests/unit/test_m2_skills_merge.py
A  tests/unit/test_redaction.py
M  tests/unit/test_watch_windows.py
```

## How This Report Stays Updated
Run anytime after editing files (runs automatically on `git commit` when `.githooks` is active):
```bash
python scripts/update_project_report.py
```
