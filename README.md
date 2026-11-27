<div align="center">

# BugArena MCP

**Find the defect. Reproduce it. Let competing patches prove themselves.**

A Model Context Protocol server for Python repair tournaments and authorized browser/site audits with traceable evidence.

[Quickstart](#quickstart) · [Features](#features) · [Tools](#mcp-tools) · [Proof](docs/evidence.md) · [Architecture](docs/architecture.md) · [Contributing](CONTRIBUTING.md)

**Python 3.11+ · 26 MCP tools · 4 repair personas · 29 audit & site specialist roles**

</div>

## What it does

Give BugArena a Python traceback and a local repository. It can locate suspect code, synthesize a failing reproduction, evaluate competing unified diffs against tests, and return a ranked report with a champion patch. Supply patches yourself or explicitly enable model generation.

For broader investigation, start an audit: specialist roles produce a persistent finding ledger, deduplicate related findings, run verification probes, and track which repository areas were examined.

The v2 upgrade adds explicit browser permission and scope confirmation, Chromium DevTools inspection, source-map linking, evidence-backed claims, report bundles, and an offline verification pack. These capabilities complement the existing Python repair workflow.

**Package version: 0.1.0; workflow upgrade: v2.** Test outcomes support individual candidates and fixtures; they do not guarantee that arbitrary repositories or websites are bug-free. See [evidence and limits](docs/evidence.md), [upgrade traceability](docs/REQUIREMENTS_TRACE.md), and [known deviations](docs/DEVIATIONS.md).

```mermaid
flowchart LR
    A[Traceback + repository] --> B[Locate suspect code]
    B --> C[Verify failing reproduction]
    C --> D[Competing patch candidates]
    D --> E[Sandbox tests + syntax checks]
    E --> F[Score + champion diff]
    G[Repository audit] --> H[Specialist findings + ledger]
    H --> I[Independent verification]
    I --> D
```

## Choose your workflow

| I want to… | Start here |
| --- | --- |
| Investigate a traceback | `bug_detect`, then `generate_bug_report` |
| Prove a suspected defect | `bug_reproduce` |
| Compare fixes | `agent_fix_tournament` → `evaluate_patches` → `generate_fix_report` |
| Run the combined repair flow | `bugarena_autonomous_repair` |
| Audit without model calls | `audit_start` → `audit_round` with `auto_generate=false` |
| Inspect and verify findings | `audit_status`, `finding_verify`, `audit_report` |
| Evaluate fixes for confirmed findings | `fix_loop_start` |
| Inspect a website with explicit permission | `session_prepare` → `session_confirm` → `site_audit_start` |
| Inspect a browser panel | `browser_cursor_list`, then `inspect_panel` |
| Link site findings to source code | `project_audit_start` |
| Export evidence and independently check it | `report_build` → `verify_pack_build` |
| Review or correct claims | `agent_scoreboard`, `claim_retract` |
| Evaluate an external skill for integration | `merge_both_skills` with its default dry run |

## Features

| Capability | What you get | Inspect the proof |
| --- | --- | --- |
| Traceback-to-code triage | Python stack frames mapped to AST scopes | [Discovery tests](tests/unit/test_discovery.py) |
| Reproduction before repair | A generated pytest reproduction with a checked failing baseline | [Baseline tests](tests/regression/test_ecc_010_red_validator.py) |
| Four repair approaches | Surgical Minimalist, Defensive Guardian, Architectural Fixer, Contract Enforcer | [Personas](src/bugarena/tournament/personas/base.py) |
| Executable patch selection | Reproduction, regressions, syntax, churn and complexity | [End-to-end fixture](tests/integration/test_e2e_autonomous_repair.py) |
| Persistent audit workflow | Finding states, deduplication, independent verification and area coverage | [Audit tests](tests/unit/test_audit_engine.py) |
| Optional model generation | Gemini, OpenAI, DeepSeek, Groq and Ollama dispatch implementations | [Provider tests](tests/regression/test_ecc_039_provider_negative_paths.py) |
| Inspectable outputs | Markdown, JSON and unified diffs, depending on the tool | [Tool reference](docs/tools.md) |
| Explicit browser access | Session questionnaire, IDE browser permission and scoped access policies | [Permission tests](tests/unit/test_browser_permission_ide.py) |
| DevTools inspection | Collectors for console, network, DOM, storage, performance and other panels | [Inspection tests](tests/unit/test_inspect_engine.py) |
| Traceable claims | Evidence vault, hash chain, claim ledger and correction records | [Truth foundation tests](tests/unit/test_truth_foundation.py) |
| Site-to-source investigation | Source-map linking and optional cross-vendor analysis | [Linking and provider tests](tests/unit/test_phase5_6_7_site_linking_grok.py) |
| Portable verification | Report bundle and a generated stdlib-only offline verifier | [Report/verification tests](tests/unit/test_phase8_9_report_verify.py) |
| External skill intake | Quarantine, security checks and namespaced integration | [Skill merge tests](tests/unit/test_phase10_merge_skills.py) |

### Start a browser audit

Run `session_prepare` and answer its questionnaire through your MCP client. Then use `session_confirm` with the requested ownership, scope and browser permissions before calling `site_audit_start`. Browser permission is explicit: there is no predefined browser grant. Consult the [tool reference](docs/tools.md) for the current argument schemas and the [threat model](docs/THREAT_MODEL.md) for execution boundaries.

Browser inspection requires an available Chromium-based browser. PDF generation depends on Chromium. Generated bundles belong in ignored output directories such as `bugarena_reports/`; they are not source files to commit. The historical `bug_report/` and `bug-report ECC/` bundles remain excluded.

### How it differs from other MCP tools

BugArena focuses on **comparing candidate repairs using executable reproduction and regression checks**, alongside an evidence-graded audit ledger. Its local integration fixture accepts a small calculator fix and disqualifies a competing patch that breaks an existing test.

Semgrep's current MCP integration emphasizes security scanning and agent-assisted remediation. Sentry's MCP exposes production errors, performance data and issue triage. These are complementary workflows. No head-to-head benchmark establishes better detection accuracy or repair success for BugArena. [Sourced comparison and reproducible proof →](docs/evidence.md)

## Quickstart

You need Python 3.11+, Git, and an MCP client that can start a local stdio server. Clone this repository using GitHub's **Code → Clone** command, then open a terminal in its root.

<details open>
<summary><strong>Windows / PowerShell</strong></summary>

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\bugarena.exe
```

</details>

<details>
<summary><strong>macOS / Linux</strong></summary>

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e .
.venv/bin/bugarena
```

</details>

The server waits for MCP messages over stdin/stdout; it does not open a web page. `python -m bugarena.server` also works with the installed environment's Python.

<details>
<summary><strong>Connect an MCP client</strong></summary>

For clients accepting `mcpServers`, replace the executable path below with your absolute virtual-environment path. Other clients may use a different configuration envelope; the command and arguments are the same.

```json
{
  "mcpServers": {
    "bugarena": {
      "command": "<absolute-repo-path>/.venv/Scripts/python.exe",
      "args": ["-m", "bugarena.server"]
    }
  }
}
```

On macOS/Linux use `<absolute-repo-path>/.venv/bin/python`. Reload the client's MCP connection and inspect its tool list for the 26 tools below.

</details>

<details>
<summary><strong>API keys and optional generation</strong></summary>

Manual candidate evaluation and offline audit roles require no LLM API key. Generation is opt-in through `auto_generate=true`.

Set the applicable `GEMINI_API_KEY`, `OPENAI_API_KEY`, `DEEPSEEK_API_KEY` or `GROQ_API_KEY` in the server environment. [.env.example](.env.example) lists key names. With an editable installation, the loader also checks the project-root `.env` and `~/.gemini/.env`; it does not load an arbitrary target repository's `.env`.

Provider support means dispatch code exists; it does not certify current model availability, account access or quotas. [Configuration and isolation →](docs/configuration.md)

</details>

### Try an audit

Ask your MCP client:

> Use BugArena to start a read-only audit of my repository. Run one round with auto_generate=false, show confirmed and unverified findings separately, and explain the evidence for each finding.

Or send these calls in sequence, replacing placeholders with your repository path and returned run ID:

```json
{"tool": "audit_start", "arguments": {"repo_path": "<absolute-target-repo>", "mode": "read_only", "max_rounds": 2}}
{"tool": "audit_round", "arguments": {"run_id": "<returned-run-id>", "auto_generate": false}}
{"tool": "audit_status", "arguments": {"run_id": "<returned-run-id>"}}
```

These illustrate tool names and arguments; use your client's MCP interface to send them. Read-only audit mode can execute probes and create audit state. See [execution boundaries](docs/configuration.md#execution-boundaries).

## MCP tools

| Tool | Purpose |
| --- | --- |
| `bug_detect` | Locate suspects from a traceback |
| `bug_reproduce` | Generate and validate a failing reproduction |
| `agent_fix_tournament` | Register supplied or generated patch candidates |
| `evaluate_patches` | Evaluate patches in temporary workspaces |
| `generate_fix_report` | Export leaderboard and champion patch |
| `generate_bug_report` | Save a diagnostic Markdown report |
| `bugarena_autonomous_repair` | Coordinate the repair lifecycle |
| `audit_start` | Create an audit run |
| `audit_round` | Run a specialist sweep and verification round |
| `audit_status` | Inspect finding counts and area coverage |
| `finding_verify` | Reverify one finding independently |
| `audit_report` | Render the audit ledger |
| `fix_loop_start` | Evaluate candidate repairs for confirmed findings |
| `session_prepare` | Detect browsers/API keys and return the pre-start questionnaire |
| `session_confirm` | Validate answers, enforce passive/full access policy, and write `scope_and_authorization.md` |
| `site_audit_start` | Launch authorized multi-browser CDP audit and collect DevTools telemetry |
| `site_audit_round` | Execute another multi-browser verification and honesty-audit round |
| `site_audit_status` | Return claim counts and `EvidenceVault` hash-chain integrity |
| `browser_cursor_list` | List isolated `[mcp_<browser>]` cursors, PIDs, and ports |
| `inspect_panel` | Inspect a targeted DevTools panel on a granted browser |
| `project_audit_start` | Audit local source code and link site findings via source maps |
| `report_build` | Build `REPORT.md`, Chromium `REPORT.pdf`, `report.json`, and finding folders |
| `verify_pack_build` | Generate stdlib-only offline `verify/verify.py` and `VERIFY_PROMPT.md` |
| `claim_retract` | Retract a claim into immutable `corrections_log.md` |
| `agent_scoreboard` | Return per-agent honesty, precision, and Brier calibration scores |
| `merge_both_skills` | Quarantine, scan, compatibility-test, and merge an external skill with BugArena primary |
| `watch_open` | Start and open the authenticated local Watch Mode live dashboard |
| `run_pause` | Pause an active Watch Mode site audit at the next step boundary |
| `run_resume` | Resume a paused Watch Mode site audit into autopilot execution |
| `run_step` | Advance exactly one step in a paused or stepping Watch Mode run |
| `run_stop` | Stop a running Watch Mode site audit cleanly |
| `run_speed` | Adjust Watch Mode slow-motion factor between `1.0x` and `10.0x` |
| `plan_get` | Return planned Watch Mode steps with rationale, dependencies, and suggestions |
| `plan_edit` | Skip, remove, restore, reorder, or narrow Watch Mode plan steps safely |
| `run_mode` | Switch Watch Mode interaction mode between `view_only` and `co_pilot` |
| `run_note` | Record an authenticated user note or observation into the hash-chained run log |
| `window_layout` | Change Watch Mode cursor window tiling layout and persist preference |
| `run_events` | Poll hash-chained Watch Mode run events since sequence number `since` |

[Full signatures, defaults and descriptions →](docs/tools.md)

## Understand the score

A candidate that fails its reproduction or has failing regression checks is disqualified. Evaluation also rejects invalid Python syntax. Eligible patches receive weighted points for reproduction (40), regression tests (30), small diffs (15), complexity (10), and mutation testing (5).

Missing regression tests earn no regression points. Unmeasured mutation testing earns no mutation points; the current evaluator does not run a mutation engine. A score is a ranking heuristic, not a probability of correctness. [Formula and limitations →](docs/architecture.md#scoring)

## Repository guide

| Location | Contents |
| --- | --- |
| [src/bugarena](src/bugarena) | Server and focused Python subsystems |
| [tests](tests) | Unit, regression and end-to-end fixtures |
| [docs](docs/README.md) | Guides, evidence, architecture and tool reference |
| [scripts](scripts) | Developer utilities |
| [.agents/skills](.agents/skills) | Agent workflow instructions |

[Contributor guide](CONTRIBUTING.md) · [Repository review](docs/repository-review.md) · [Evidence and known limits](docs/evidence.md)

## Contributors

- **[ChatGPT by OpenAI](https://chatgpt.com/)** — AI-assisted repository review, documentation, organization, and validation through Codex, under the repository owner's direction.

No license file is currently included; a maintainer needs to choose and add one. The previous unsupported MIT label has been removed.

[Back to top ↑](#bugarena-mcp)
