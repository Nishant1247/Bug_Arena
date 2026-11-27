# Tooling Inventory — BugArena Watch Mode

Generated: 2026-11-27

## 1. ECC (Everything Claude Code) Agents & Skills
- **Available Subagents:** `architect`, `security-reviewer`, `code-reviewer`, `python-reviewer`, `silent-failure-hunter`, `tdd-guide`, `e2e-runner`, `react-reviewer`, `frontend-patterns`, `backend-patterns`, `api-design`, `loop-operator`, `pr-test-analyzer`, `build-error-resolver`.
- **Fallback Plan:** If any ECC subagent hits upstream transport/quota rate limits (`HTTP 429 RESOURCE_EXHAUSTED`), perform the equivalent read-only checklist review directly and log it transparently.

## 2. Superpowers Skills
- **Installed & Inspected:**
  - `superpowers:brainstorming` (`C:\Users\nisha\.gemini\config\plugins\superpowers\skills\brainstorming\SKILL.md`)
  - `superpowers:writing-plans` (`C:\Users\nisha\.gemini\config\plugins\superpowers\skills\writing-plans\SKILL.md`)
  - `superpowers:test-driven-development`
  - `superpowers:systematic-debugging`
  - `superpowers:verification-before-completion`
- **Role in Watch Mode:** Used for Phase W1 design decomposition (`docs/WATCH_PLAN.md`), strict Red -> Green -> Refactor TDD per module, and verification-before-completion gating.

## 3. Ponytail
- **Installed & Inspected:** `ponytail-help` (`C:\Users\nisha\.gemini\config\plugins\ponytail\skills\ponytail-help\SKILL.md`) & `ponytail/rules/AGENTS.md`.
- **Actual Purpose (verified from docs):** Enforces minimal complete diffs ("least new code", reuse existing platform/project helpers, avoid unnecessary abstractions/dependencies, leave one small test per non-trivial branch/parser, mark known-limit shortcuts with `shortcut:`, and explicitly state what was skipped + risks). Does **not** perform security/truth auditing on its own.

## 4. Context-Mode
- **Installed MCP Server & Skill:** `context-mode` (`ctx_execute`, `ctx_search`, `ctx_index`, `ctx_batch`, `ctx_stats`).
- **Role in Watch Mode:** Used only if needed to summarize/index large outputs without bloating context; BugArena's Watch engine stays self-contained in Python without requiring external MCP servers at runtime.

## 5. Runtime Python Dependencies (`.venv`)
- `mcp 2.3.0`, `starlette 1.10.0`, `uvicorn 0.54.0`, `httpx 0.28.1`, `pydantic 2.14.3`, `radon 6.x`, `ruff`, `pytest`, `pytest-asyncio`.
- Watch dashboard uses **`starlette` + `uvicorn`** (or stdlib HTTP fallback where appropriate for unit tests) — zero extra pip dependencies required.
