# Precision QA Auditor Integration Plan (`BugArena MCP`)

## Goal
Merge `precision-qa-auditor` (`strict` profile, local BugArena ledger) into BugArena MCP so all multi-browser site audits share one unified evidence vault, ledger, verification gate, Watch Mode dashboard, and report bundle without duplicating pipelines.

## Architecture
1. **Agents, Dedicated Prompts & Schema ([precision.py](file:///d:/MCP%20server/src/bugarena/inspect/precision.py), [registry.py](file:///d:/MCP%20server/src/bugarena/agents/registry.py)):**
   - Register all 12 `PRECISION_QA_ROLES` — S1–S9 (`keyboard-a11y-analyst`, `network-analyst`, `console-analyst`, `dom-a11y-analyst`, `responsive-analyst`, `content-consistency-analyst`, `interaction-analyst`, `storage-security-analyst`, `performance-memory-analyst`) plus `triage-reasoner`, `severity-calculator`, and `precision-calculator` — each backed by a dedicated prompt file in `src/bugarena/agents/prompts/` enforcing `THINK`, `REASON`, `CALC`, and `SubagentPacket`.
   - Every candidate carries a `SubagentPacket` (`THINK` `hypotheses[]`, `observation`, explicit `calculation` formula/inputs, `REASON` `verdict` `LEAD | DISCARD`, `rationale`, `impact` in one sentence, `root_cause_key`, `route`, `viewport`, `evidence_refs[]`).
2. **S1–S9 Collectors ([collectors.py](file:///d:/MCP%20server/src/bugarena/inspect/collectors.py)):**
   - **S1:** Keyboard Tab traversal, skip link, dialog `role="dialog"`, focus trap, Escape, focus return, `inert` background.
   - **S2/S3/S4:** Failed HTTP/CORS/mixed content failure rates, recurring console errors (excluding ad-blocker/tracker noise L2), AX-tree + DOM defects, exact WCAG contrast `(L1+0.05)/(L2+0.05)`.
   - **S5:** All 3 viewports (`1440x900`, `768x1024`, `390x900`), `scrollWidth - clientWidth` overflow, `< 44px` tap-target checks.
   - **S6/S7:** Price/billing-unit normalization arithmetic; safe read-only control checks (`search`, `tabs`, `FAQ`, `404` probe) with PreToolUse form/POST blocking logged as `not_tested`.
   - **S8:** Security headers & cookies labeled `"configuration gap"` (`Low`), never `"vulnerability"` (Rule R6).
   - **S9:** CLS `sum(impact * distance)`, long tasks `> 50 ms`, asset excess bytes.
3. **Dedupe, Isolated Verifier (`3/3` Strict) & Quality Gate ([site_audit.py](file:///d:/MCP%20server/src/bugarena/inspect/site_audit.py), [claims.py](file:///d:/MCP%20server/src/bugarena/truth/claims.py)):**
   - Merge duplicates by `root_cause_key` aggregating `affected_locations[]`.
   - Strip Finder `THINK`/`REASON` prose before isolated Verifier runs `3/3` clean checks (`2/3` -> `INTERMITTENT` `Low`) plus a second deterministic G1 confirmation.
   - Persist `/learn` patterns (`<pattern> -> <not a bug> -> <how to recognize>`) in `.bugarena/learned_rules.json`.
   - Run `PrecisionQualityGate` (`precision = confirmed / (confirmed + retracted)`) every 5 iterations and before `/report`; trigger re-verification if `< 80%`.
4. **Reports & Skill Packaging ([v2_report.py](file:///d:/MCP%20server/src/bugarena/reporting/v2_report.py), [precision-qa-auditor SKILL.md](file:///d:/MCP%20server/.agents/skills/precision-qa-auditor/SKILL.md), [bugarena-repair SKILL.md](file:///d:/MCP%20server/.agents/skills/bugarena-repair/SKILL.md)):**
   - Expose `precision_profile="strict"` on `site_audit_start` / `site_audit_round` and render priority table, subagent `THINK`/`CALC`, `Intermittent`, `Retracted`, `Coverage and limits`, `"Precision does not measure recall."`, and pasteable `LEARNED_RULES`.
   - Document the complete `strict`-profile, local-ledger-default workflow (Rules R1–R10, L1–L7, C1–C5, S1–S9, loop commands, and 7-section output) in the standalone `.agents/skills/precision-qa-auditor/SKILL.md` skill and the `Precision QA mode` section of `.agents/skills/bugarena-repair/SKILL.md`.
