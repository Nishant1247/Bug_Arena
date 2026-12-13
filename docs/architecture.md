# Architecture

[Documentation index](README.md) · [Project overview](../README.md)

## MCP gateway and worker

The [TypeScript gateway](../packages/mcp-ts/src/index.ts) owns the MCP stdio connection. Its [tool registry](../packages/mcp-ts/src/tools/registry.ts) builds the 38 input schemas once. The same definitions supply the tool list, validate calls and apply defaults before dispatch. Object results include both structured content and a compact JSON text representation.

The [router](../packages/mcp-ts/src/router/engineRouter.ts) starts one client per engine on demand. The [Python worker](../src/bugarena/rpc_worker.py) handles the public tools. Named Go and Rust binaries can handle their specific internal methods. The [worker client](../packages/mcp-ts/src/rpc/workerClient.ts) correlates newline-delimited JSON replies by request ID, ignores late replies after a timeout, and rejects outstanding calls if the worker exits. The next call starts a fresh worker.

The [shared redactor](../src/bugarena/core/redaction.py) resolves the workspace once for each payload. It masks credentials and local paths, then applies header and personal-data rules to evidence. The [tool response policy](../src/bugarena/services/payload_redaction.py) keeps artifact paths, session tokens and boolean flags usable by the client. Keep returned session tokens private.

## Repair pipeline

Supplying candidate diffs exercises the repair flow without model generation.

| Package | Responsibility |
| --- | --- |
| `models` | Pydantic contracts for bugs, reproductions, candidates and results |
| `core` | Shared atomic I/O, pruned repo walking, hashing, scrubbing and HTTP client |
| `services` | Modular tool service handlers (repair, audit, site session, watch) |
| `discovery` | Traceback parsing, file resolution and AST scope lookup |
| `synthesizer` | Reproduction construction and failing-baseline validation |
| `tournament` | Persona prompts, provider dispatch, candidate parsing |
| `sandbox` | Temporary copies, path validation and command execution |
| `evaluation` | Patch application, tests, AST metrics and scoring |
| `reporting` | Markdown formatting and report persistence |
| `agents` | Specialist role registry, prompts and execution |
| `audit` | Rounds, ledger, deduplication, probes and fix evaluation |
| `browser` | Chromium discovery, `[mcp_<browser>]` CDP cursors and access policies |
| `inspect` | DevTools collectors, coverage matrix, precision QA and site audit coordinator |
| `linking` | Source-map stack frame resolution to local repository files |
| `truth` | Immutable evidence vault, claim ledger, transcript and agent scoreboard |
| `verify` | Standalone stdlib verification pack builder |
| `watch` | Authenticated live dashboard, run plan, page shield and screencast |
| `skills_merge` | Quarantined external bug-detection skill scanning and merging |

## State and outputs

The precision website audit uses specialist Chrome collectors for discovery and a fresh browser profile for each verification attempt. The coordinator groups candidates by root cause and checks independent observations against the same cause. A finder cannot set a confirmed verdict. A detector with no supporting independent measurement stays in the coverage limits.

Each MCP round advances one route at desktop, tablet and mobile sizes. The run directory holds the precision ledger, evidence manifest and artifacts. The ledger preserves completed rounds between calls in the same MCP session. The session grant and token are process-local. At report time the server checks the final gate and verifies the vault before exporting evidence links, affected locations and retractions. The optional user API mirrors audit data and learned rules.

The [repair registries](../src/bugarena/services/repair_state.py) are bounded and process-local. Restarting the worker loses those in-memory IDs. [LoopOperator](../src/bugarena/audit/loop.py) persists audit runs. Inspect `audit_status` to see which findings are confirmed.

The [fix loop](../src/bugarena/audit/fix_loop.py) evaluates candidate patches in temporary workspaces. Its result is an evaluation and champion identifier, not automatic application to the user's checkout. Review an exported diff before applying it.

## Scoring

The [scorer](../src/bugarena/evaluation/scorer.py) uses:

```text
score = 40 × reproduction_passed
      + 30 × regression_quality
      + 15 × churn_quality
      + 10 × complexity_quality
      +  5 × mutation_kill_ratio

regression_quality = 1 - failures / total_tests (0 when no tests were checked)
churn_quality      = max(0, 1 - lines_changed / 50)
complexity_quality = max(0, 1 - max(0, cyclomatic_delta) / 10)
mutation component = 0 when unmeasured
```

Reproduction failure or failing regression checks causes disqualification and a zero score. Syntax validation happens before scoring. The regression metric counts failures in the patched suite; it is not a general comparison against every pre-existing baseline failure.

The evaluator currently supplies no measured mutation score. Formula tests do not establish that higher scores predict success on unseen repositories.

## Audit evidence

The [ledger](../src/bugarena/audit/ledger.py) distinguishes states and evidence levels. [Verification](../src/bugarena/audit/verify.py) and [deduplication](../src/bugarena/audit/dedupe.py) support review. With `auto_generate=false`, roles use offline detectors. With generation enabled, role output is schema-validated.

Area coverage means the engine tracked examination of repository areas. It is **not** statement/branch test coverage, a completeness guarantee, or proof that no bugs remain. Offline detectors include project-specific checks; broad performance on other projects remains unbenchmarked.

## BugArena MCP v2 Subsystems

| Package | Responsibility |
| --- | --- |
| `truth` | Append-only SHA-256 hash-chained `EvidenceVault` (`manifest.jsonl`, `redactions.json`), `ClaimLedger`, `CitationChecker`, `CorrectionLog`, `AgentScoreboard` (`.bugarena/agent_scores.json`) |
| `browser` | Chromium discovery (`chrome`, `brave`, `helium`), isolated `--user-data-dir` launcher, stdlib RFC 6455 CDP client, capability-scoped `[mcp_<browser>]` cursors, authorization gate & questionnaire |
| `inspect` | 14 DevTools collectors (`DOM`, `Runtime`/`Log`, `Audits`, `Debugger`/`Profiler`, `Network`, `Performance`, `HeapProfiler`, `Storage`, `Security`, `Overlay`/`LayerTree`, `Emulation`, `Input`, cross-browser diff) + `coverage_matrix.md` |
| `linking` | VLQ source-map parser linking production JS stack frames to local source `file:line` (`site_only` / `project_only` / `linked`) |
| `verify` | Self-contained `verify/` pack (`verify.py` stdlib-only SHA-256, chain, schema, quote & count checker, `claims.json`, `VERIFY_PROMPT.md`) |
| `skills_merge` | Quarantined `merge_both_skills` pipeline: AST security scan, permission manifest, dependency compat dry-run, isolated smoke test, adapter registry preserving BugArena as primary |

### Data Flow & Trust Boundaries
1. **Pre-Start Gate:** `session_prepare` -> questionnaire -> `session_confirm` issues a scoped token and forces passive mode whenever authorization is `neither`.
2. **Isolated Cursors:** Each browser runs in a dedicated temp profile on loopback `127.0.0.1` via CDP only (zero OS mouse/keyboard input).
3. **Truth Gate:** Raw outputs enter `EvidenceVault` -> citations verified against stored artifacts -> independent `verifier` replay + `honesty-auditor` pass -> only `CONFIRMED` findings with intact hashes reach `REPORT.md` / `REPORT.pdf`.

## Polyglot Engine Architecture

BugArena separates protocol orchestration, bug-detection intelligence, concurrent execution, and security scanning across four focused runtimes communicating over persistent NDJSON JSON-RPC 2.0 stdio streams:

| Runtime | Location | Role |
| --- | --- | --- |
| **TypeScript** | `packages/mcp-ts/` | Central MCP gateway (`@modelcontextprotocol/sdk`), Zod schemas for all 38 tools, worker supervision, and engine routing |
| **Python** | `src/bugarena/rpc_worker.py` | Bug detection intelligence (`discovery`, `synthesizer`, `agents`, `audit`, `inspect`, `linking`, `tournament`, `truth`, `reporting`, `watch`) |
| **Go** | `engines/go-runner/` | High-concurrency testing engine (bounded goroutine test runner and rate-limited HTTP route prober) |
| **Rust** | `engines/rust-sec/` | Performance-critical security engine (secret/PII scanner, canonical path confinement, SHA-256 vault chain verifier) |

When compiled `go-runner` or `rust-sec` binaries are not present, the TypeScript `EngineRouter` automatically falls back to the Python intelligence worker so all 38 MCP tools remain operational.
