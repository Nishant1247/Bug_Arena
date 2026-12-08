# BugArena MCP

![BugArena MCP. A mint magnifying glass follows a coral beetle across a dotted notebook page.](docs/bugarena.svg)

**[Quickstart](#quickstart) &nbsp; / &nbsp; [Website QA](#audit-a-website) &nbsp; / &nbsp; [38 MCP tools](#mcp-tools) &nbsp; / &nbsp; [Contributing](CONTRIBUTING.md)**

BugArena is a local Model Context Protocol (MCP) server. Connect it to your client to investigate a Python traceback, compare patches against tests, or check a website you have permission to inspect.

| Start with | Choose a workflow | Get back |
| --- | --- | --- |
| A traceback and candidate patches | [Compare Python fixes](#compare-python-fixes) | A failing test, ranked fixes and a winning diff if a patch qualifies |
| A local repository | [Run a read-only audit](#try-a-repository-audit) | Findings grouped by verification status and a record of areas examined |
| An authorized URL | [Run Chrome precision QA](#read-only-qa-in-chrome) | Reproduction evidence, intermittent findings and a report with coverage limits |
| A browser session you want to follow | [Use Watch Mode](#multi-browser-inspection-and-watch-mode) | A local dashboard with pause, step and plan controls |

## Quickstart

Install **Python 3.11+** and **Git**. Use GitHub's **Code** menu to clone the repository on `main`, then open a terminal in its root. Your MCP client must support local stdio servers. Manual patch evaluation and offline repository audits need no API key.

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

The server waits for MCP messages over stdin/stdout. It does not open a web page. `python -m bugarena.server` also works with the installed environment's Python.

<details>
<summary><strong>Connect an MCP client</strong></summary>

For clients accepting `mcpServers`, replace the executable path below with your absolute virtual-environment path. Other clients may use a different configuration envelope. The command and arguments are the same.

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

On macOS/Linux use `<absolute-repo-path>/.venv/bin/python`. Reload the client's MCP connection and inspect its tool list for the tools below.

For the **TypeScript central MCP gateway** (`packages/mcp-ts/`), build it with `npm install && npm run build` inside `packages/mcp-ts/` and point your MCP client to `node <absolute-repo-path>/packages/mcp-ts/dist/index.js`. It supervises `python -m bugarena.rpc_worker` and automatically routes to compiled `go-runner` / `rust-sec` engines when available.

</details>

<details>
<summary><strong>API keys and optional generation</strong></summary>

Manual candidate evaluation and offline audit roles require no LLM API key. Generation is opt-in through `auto_generate=true`.

Set the applicable `GEMINI_API_KEY`, `OPENAI_API_KEY`, `DEEPSEEK_API_KEY` or `GROQ_API_KEY` in the server environment. [.env.example](.env.example) lists key names. With an editable installation, the loader also checks the project-root `.env` and `~/.gemini/.env`. It does not load an arbitrary target repository's `.env`.

Provider support means dispatch code exists. It does not certify current model availability, account access or quotas. [Configuration and isolation →](docs/configuration.md)

</details>

### Try a repository audit

Try this prompt in your MCP client.

> Use BugArena to start a read-only audit of my repository. Run one round with auto_generate=false, show confirmed and unverified findings separately, and explain the evidence for each finding.

Or send these calls in sequence, replacing placeholders with your repository path and returned run ID.

```jsonl
{"tool": "audit_start", "arguments": {"repo_path": "<absolute-target-repo>", "mode": "read_only", "max_rounds": 2}}
{"tool": "audit_round", "arguments": {"run_id": "<returned-run-id>", "auto_generate": false}}
{"tool": "audit_status", "arguments": {"run_id": "<returned-run-id>"}}
```

These illustrate tool names and arguments. Use your client's MCP interface to send them. Read-only audit mode can execute probes and create audit state. See [execution boundaries](docs/configuration.md#execution-boundaries).

### Read the handbook audit report

The handbook specialist catalog covers authentication and sessions, API and file handling, injection, configuration, and information disclosure. Each catalog entry records its coverage status. [Browse the catalog](src/bugarena/audit/handbook_taxonomy.py).

After an audit round, open `audit_report` to review the evidence and risk assessment for each finding. The category table summarizes the findings in the ledger. It treats dismissed findings as false positives and counts every other state as a positive, including findings still awaiting verification. Use the individual verification records when deciding what to fix. Defects the audit missed are outside the table's recall calculation.

## Compare Python fixes

1. Pass a traceback and a trusted local repository to `bug_detect`. Use `bug_reproduce` to check that the reproduction fails before applying a fix.
2. Submit unified diffs to `agent_fix_tournament`, or enable model generation to propose fixes using four repair personas.
3. Run `evaluate_patches` and use `generate_fix_report` to review the ranking and winning diff. To coordinate these steps in one call, use `bugarena_autonomous_repair`.

Tests execute repository code in temporary workspaces. Review the [execution boundaries](docs/configuration.md#execution-boundaries) before running them. The [end-to-end test](tests/integration/test_e2e_autonomous_repair.py) shows how a regression disqualifies a proposed fix.

### Understand the score

A candidate that fails its reproduction or has failing regression checks is disqualified. Evaluation also rejects invalid Python syntax. Eligible patches receive weighted points for reproduction (40), regression tests (30), small diffs (15), complexity (10), and mutation testing (5).

Missing regression tests earn no regression points. Unmeasured mutation testing earns no mutation points. The current evaluator does not run a mutation engine. A score is a ranking heuristic. [Formula and limitations →](docs/architecture.md#scoring)

## Audit a website

Run `session_prepare`, then `session_confirm` to record the authorized URL, scope and browser permissions. Use the returned run ID and session token for subsequent calls. Keep the token private.

### Read-only QA in Chrome

The [Precision QA skill](.agents/skills/precision-qa-auditor/SKILL.md) checks desktop, tablet and mobile layouts and keeps a local record of the evidence.

| Strict verification result | How to interpret it |
| --- | --- |
| 3 of 3 isolated reproductions plus a separate deterministic check | Confirmed |
| 2 of 3 reproductions plus the same check | Intermittent, reported separately at low severity |

The report requires a completed run, an intact evidence chain and a passing **80% precision gate**. The gate uses `confirmed / (confirmed + retracted)`. It cannot tell you how many defects the audit missed.

Optional model review is off by default. Setting `BUGARENA_PRECISION_BRAIN=1` sends scrubbed candidate summaries to a configured provider for advice. The model cannot confirm findings or control the browser.

Grant access to Chrome. Call `site_audit_start` with the exact URL from the confirmed session. Example tool arguments are shown below.

```json
{
  "url": "<confirmed-site-url>",
  "run_id": "<returned-run-id>",
  "session_token": "<returned-session-token>",
  "precision_profile": "strict",
  "max_iterations": 60
}
```

The first call processes one route. Choose `strict`, `standard` or `minimal` at the start. The profile and iteration cap (1 to 60) stay fixed for the run.

1. Check `site_audit_status`. While `completed` is false, advance with `site_audit_round`.
2. Review `quality_gate.passed` and the evidence for each finding. Completion alone does not establish that the findings met the quality threshold.
3. Use `report_build` with `formats=["md"]` for Markdown and JSON. Include `"pdf"` for a Chromium-rendered PDF.

### Multi-browser inspection and Watch Mode

Omit `precision_profile` on a new session to inspect the granted Chromium-based browsers. Use `inspect_panel` for targeted DevTools evidence and `project_audit_start` to link findings to local source through source maps. For a Watch Mode run, open the local dashboard with `watch_open` to review the plan, pause or step through it.

**Continue a signed-in session.** Each granted browser uses a dedicated profile for the run. Later audit rounds and `inspect_panel` reuse that browser, so you can revisit an authenticated page without signing in for every inspection.

1. If Watch Mode shows `awaiting_user_login`, sign in directly in the open browser window.
2. Call `run_resume` to continue with the same browser session.
3. Call `run_stop` when finished. Session cleanup closes the browser and removes its temporary profile.

The live-session guard specifies how collectors must redact credentials, cookies and tokens before writing evidence, transcripts or reports. [Live-session guard](docs/skills/bugarena-live-session-guard/SKILL.md).

Keep generated bundles in an ignored directory such as `bugarena_reports/`. See the [tool reference](docs/tools.md) and [threat model](docs/THREAT_MODEL.md) for permissions and limits.

## MCP tools

See the [tool reference](docs/tools.md) for arguments and defaults. Expand a group to browse its tools.

<details>
<summary>Python repair</summary>

| Tool | Purpose |
| --- | --- |
| `bug_detect` | Locate suspects from a traceback |
| `bug_reproduce` | Generate and validate a failing reproduction |
| `agent_fix_tournament` | Register supplied or generated patch candidates |
| `evaluate_patches` | Evaluate patches in temporary workspaces |
| `generate_fix_report` | Export leaderboard and champion patch |
| `generate_bug_report` | Save a diagnostic Markdown report |
| `bugarena_autonomous_repair` | Coordinate the repair lifecycle |

</details>

<details>
<summary>Repository audits</summary>

| Tool | Purpose |
| --- | --- |
| `audit_start` | Create an audit run |
| `audit_round` | Run a specialist sweep and verification round |
| `audit_status` | Inspect finding counts and area coverage |
| `finding_verify` | Reverify one finding independently |
| `audit_report` | Render the audit ledger |
| `fix_loop_start` | Evaluate candidate repairs for confirmed findings |

</details>

<details>
<summary>Browser sessions and website QA</summary>

| Tool | Purpose |
| --- | --- |
| `session_prepare` | Detect browsers/API keys and return the pre-start questionnaire |
| `session_confirm` | Validate answers, enforce passive/full access policy, and write `scope_and_authorization.md` |
| `site_audit_start` | Start Chrome precision QA or multi-browser inspection |
| `site_audit_round` | Advance the selected audit workflow |
| `site_audit_status` | Check progress and verification results |
| `browser_cursor_list` | List isolated `[mcp_<browser>]` cursors, PIDs, and ports |
| `inspect_panel` | Inspect a targeted DevTools panel on a granted browser |
| `project_audit_start` | Audit local source code and link site findings via source maps |

</details>

<details>
<summary>Reports, claims and skill integration</summary>

| Tool | Purpose |
| --- | --- |
| `report_build` | Build `REPORT.md`, Chromium `REPORT.pdf`, `report.json`, and finding folders |
| `verify_pack_build` | Generate stdlib-only offline `verify/verify.py` and `VERIFY_PROMPT.md` |
| `claim_retract` | Retract a claim into immutable `corrections_log.md` |
| `agent_scoreboard` | Return per-agent honesty, precision, and Brier calibration scores |
| `merge_both_skills` | Quarantine, scan, compatibility-test, and merge an external skill with BugArena primary |

</details>

<details>
<summary>Watch Mode</summary>

| Tool | Purpose |
| --- | --- |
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

</details>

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

Licensed under the [MIT License](LICENSE).

[Back to top ↑](#bugarena-mcp)
