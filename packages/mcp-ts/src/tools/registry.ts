import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { toJsonSchemaCompat } from "@modelcontextprotocol/sdk/server/zod-json-schema-compat.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  McpError,
  ErrorCode,
  type CallToolResult,
  type Tool,
} from "@modelcontextprotocol/sdk/types.js";
import { z, type ZodRawShape } from "zod";
import type { EngineRouter } from "../router/engineRouter.js";
import { JsonRpcError } from "../rpc/workerClient.js";

export interface BugArenaToolDefinition {
  name: string;
  description: string;
  inputSchema: ZodRawShape;
}

const precisionProfileSchema = z
  .enum(["strict", "standard", "minimal"])
  .nullable()
  .default(null);

export const BUGARENA_TOOLS: readonly BugArenaToolDefinition[] = [
  {
    name: "bug_detect",
    description:
      "Analyze an error log or traceback, map AST scopes, and locate suspect bug positions.",
    inputSchema: {
      repo_path: z.string(),
      error_log: z.string(),
      hint: z.string().default(""),
      max_candidates: z.number().int().default(3),
    },
  },
  {
    name: "bug_reproduce",
    description:
      "Synthesize a minimal pytest reproduction test and verify Red-baseline failure in an isolated sandbox.",
    inputSchema: {
      repo_path: z.string(),
      suspect_file: z.string(),
      bug_description: z.string(),
      function_name: z.string().default(""),
      call_expr: z.string().default(""),
      expected_behavior: z.string().default(""),
    },
  },
  {
    name: "agent_fix_tournament",
    description:
      "Register, validate, or generate competing candidate patches across bug-fixing personas.",
    inputSchema: {
      repo_path: z.string(),
      repro_test_file: z.string(),
      candidate_patches_raw: z.array(z.record(z.unknown())),
      auto_generate: z.boolean().default(false),
    },
  },
  {
    name: "evaluate_patches",
    description:
      "Evaluate tournament candidate patches in isolated sandboxes for Red-to-Green, regressions, AST syntax, and CC delta.",
    inputSchema: {
      repo_path: z.string(),
      tournament_id: z.string(),
      repro_test_file: z.string(),
      repro_code: z.string(),
    },
  },
  {
    name: "generate_fix_report",
    description:
      "Generate a tournament diagnostic report in markdown, json, or diff format and optionally save it inside repo_path.",
    inputSchema: {
      tournament_id: z.string(),
      format: z.string().default("markdown"),
      output_file: z.string().default(""),
    },
  },
  {
    name: "generate_bug_report",
    description:
      "Generate and save a standalone Markdown diagnostic report covering suspects, traces, and reproduction status.",
    inputSchema: {
      repo_path: z.string(),
      error_log: z.string(),
      bug_description: z.string().default(""),
      hint: z.string().default(""),
      output_file: z.string().default(""),
    },
  },
  {
    name: "bugarena_autonomous_repair",
    description:
      "Run the end-to-end autonomous repair lifecycle: detect, reproduce, tournament, evaluate, and report.",
    inputSchema: {
      repo_path: z.string(),
      error_log: z.string(),
      bug_description: z.string(),
      candidate_patches_raw: z.array(z.record(z.unknown())),
      hint: z.string().default(""),
      call_expr: z.string().default(""),
      expected_behavior: z.string().default(""),
      output_report_file: z.string().default(""),
      auto_generate: z.boolean().default(false),
    },
  },
  {
    name: "audit_start",
    description:
      "Initialize a multi-agent read-only or fix audit run and return its run_id.",
    inputSchema: {
      repo_path: z.string(),
      mode: z.string().default("read_only"),
      max_rounds: z.number().int().default(6),
      agents: z.array(z.string()).nullable().default(null),
    },
  },
  {
    name: "audit_round",
    description:
      "Execute one multi-agent sweep, independent verification, dedupe, and coverage round.",
    inputSchema: {
      run_id: z.string(),
      auto_generate: z.boolean().default(false),
    },
  },
  {
    name: "audit_status",
    description:
      "Return ledger counts, coverage percentage, and stop-condition state for an audit run.",
    inputSchema: {
      run_id: z.string(),
    },
  },
  {
    name: "finding_verify",
    description:
      "Force independent second-agent dynamic re-verification of one ledger finding.",
    inputSchema: {
      run_id: z.string(),
      finding_id: z.string(),
    },
  },
  {
    name: "audit_report",
    description:
      "Generate an evidence-graded audit report; output_file is confined by validate_safe_path.",
    inputSchema: {
      run_id: z.string(),
      format: z.string().default("markdown"),
      output_file: z.string().nullable().default(null),
    },
  },
  {
    name: "fix_loop_start",
    description:
      "Execute test-first fix evaluation over confirmed ledger findings (LLM generation gated by auto_generate).",
    inputSchema: {
      run_id: z.string(),
      finding_ids: z.array(z.string()).nullable().default(null),
      auto_generate: z.boolean().default(false),
    },
  },
  {
    name: "session_prepare",
    description:
      "Detect installed Chrome/Brave/Helium browsers, check API key presence, and return the 13-question pre-start gate without launching any browser.",
    inputSchema: {
      user_hint: z.string().nullable().default(null),
    },
  },
  {
    name: "session_confirm",
    description:
      "Validate questionnaire answers, request IDE browser permission when omitted, enforce passive mode when unauthorized, write scope_and_authorization.md, and issue a session token.",
    inputSchema: {
      answers: z.record(z.unknown()),
    },
  },
  {
    name: "site_audit_start",
    description:
      "Start a site audit. Set precision_profile to strict, standard, or minimal for one read-only background Chrome QA iteration.",
    inputSchema: {
      url: z.string(),
      run_id: z.string(),
      session_token: z.string(),
      headless: z.boolean().nullable().default(null),
      panels: z.union([z.string(), z.array(z.string())]).default("all"),
      watch_mode: z.string().nullable().default(null),
      precision_profile: precisionProfileSchema,
      max_iterations: z.number().int().nullable().default(null),
    },
  },
  {
    name: "site_audit_round",
    description:
      "Advance an authorized site audit by one round. Precision runs retain their profile and route queue.",
    inputSchema: {
      run_id: z.string(),
      headless: z.boolean().nullable().default(null),
      panels: z.union([z.string(), z.array(z.string())]).default("all"),
      session_token: z.string().default(""),
      watch_mode: z.string().nullable().default(null),
      precision_profile: precisionProfileSchema,
      max_iterations: z.number().int().nullable().default(null),
    },
  },
  {
    name: "site_audit_status",
    description:
      "Return confirmed/retracted/rejected claim counts, vault integrity, and details for a site_audit run_id.",
    inputSchema: {
      run_id: z.string(),
      session_token: z.string().default(""),
    },
  },
  {
    name: "browser_cursor_list",
    description:
      "List live or registered [mcp_<browser>] cursor workers, PIDs, ports, and states for a run_id.",
    inputSchema: {
      run_id: z.string(),
      session_token: z.string().default(""),
    },
  },
  {
    name: "inspect_panel",
    description:
      "Run targeted DevTools panel inspection (Elements, Console, Network, Application, Performance/Sensors) on one granted browser.",
    inputSchema: {
      run_id: z.string(),
      browser: z.string(),
      panel: z.string(),
      args: z.record(z.unknown()).nullable().default(null),
      session_token: z.string().default(""),
    },
  },
  {
    name: "project_audit_start",
    description:
      "Run a read-only project audit and optionally link site stack frames to local source files via source maps.",
    inputSchema: {
      project_path: z.string(),
      site_run_id: z.string().default(""),
      mode: z.string().default("read_only"),
      session_token: z.string().default(""),
    },
  },
  {
    name: "report_build",
    description:
      "Build Section 1 & 12 REPORT.md, Chromium REPORT.pdf, report.json, per-finding folders, and unverified_leads.md from CONFIRMED claims only.",
    inputSchema: {
      run_id: z.string(),
      formats: z.array(z.string()).nullable().default(null),
      use_llm_analysis: z.boolean().default(false),
      session_token: z.string().default(""),
    },
  },
  {
    name: "verify_pack_build",
    description:
      "Build standalone verification pack (verify/verify.py stdlib-only, VERIFY_PROMPT.md, claims.json, README.txt) for an audit run folder.",
    inputSchema: {
      run_id: z.string(),
      session_token: z.string().default(""),
    },
  },
  {
    name: "claim_retract",
    description:
      "Retract a claim from an audit run; entries are preserved permanently in agents/corrections_log.md and raise self-correction honesty score.",
    inputSchema: {
      run_id: z.string(),
      claim_id: z.string(),
      reason: z.string(),
      agent_name: z.string().default("self"),
      session_token: z.string().default(""),
    },
  },
  {
    name: "agent_scoreboard",
    description:
      "Return agent honesty, precision, Brier calibration, self-correction rate, and quarantine status for a run or cumulative scoreboard.",
    inputSchema: {
      run_id: z.string().nullable().default(null),
      session_token: z.string().default(""),
    },
  },
  {
    name: "merge_both_skills",
    description:
      "Quarantine, security-scan, compatibility-test, and merge an external bug-detecting skill while keeping BugArena as immutable primary MCP.",
    inputSchema: {
      skill_source: z.string(),
      name: z.string().nullable().default(null),
      dry_run: z.boolean().default(true),
      approved: z.boolean().default(false),
      output_root: z.string().default("merged"),
    },
  },
  {
    name: "watch_open",
    description:
      "Start/open the authenticated local Watch Mode live dashboard and return its single-use bootstrap URL.",
    inputSchema: {
      run_id: z.string(),
      open_browser: z.boolean().default(true),
      session_token: z.string().default(""),
    },
  },
  {
    name: "run_pause",
    description: "Pause a running Watch Mode site audit at the next step boundary.",
    inputSchema: {
      run_id: z.string(),
      reason: z.string().default(""),
      session_token: z.string().default(""),
    },
  },
  {
    name: "run_resume",
    description: "Resume a paused Watch Mode site audit into autopilot execution.",
    inputSchema: {
      run_id: z.string(),
      session_token: z.string().default(""),
    },
  },
  {
    name: "run_step",
    description:
      "Execute exactly one planned step when Watch Mode is paused or stepping.",
    inputSchema: {
      run_id: z.string(),
      session_token: z.string().default(""),
    },
  },
  {
    name: "run_stop",
    description:
      "Stop a running Watch Mode site audit cleanly and release active controls.",
    inputSchema: {
      run_id: z.string(),
      reason: z.string().default(""),
      session_token: z.string().default(""),
    },
  },
  {
    name: "run_speed",
    description: "Set Watch Mode slow-motion factor between 1.0x and 10.0x.",
    inputSchema: {
      run_id: z.string(),
      factor: z.number(),
      session_token: z.string().default(""),
    },
  },
  {
    name: "plan_get",
    description:
      "Return planned Watch Mode steps with rationale, estimated time, dependencies, required flags, and optimization suggestions.",
    inputSchema: {
      run_id: z.string(),
      session_token: z.string().default(""),
    },
  },
  {
    name: "plan_edit",
    description:
      "Skip, remove, restore, reorder, or narrow Watch Mode plan steps; locks required steps and rejects scope widening without re-authorization.",
    inputSchema: {
      run_id: z.string(),
      edits: z.union([z.record(z.unknown()), z.array(z.record(z.unknown()))]),
      session_token: z.string().default(""),
    },
  },
  {
    name: "run_mode",
    description:
      "Switch Watch Mode interaction mode between 'view_only' and 'co_pilot'.",
    inputSchema: {
      run_id: z.string(),
      mode: z.string(),
      session_token: z.string().default(""),
    },
  },
  {
    name: "run_note",
    description:
      "Append an authenticated user observation or note to the hash-chained Watch Mode event log.",
    inputSchema: {
      run_id: z.string(),
      text: z.string(),
      session_token: z.string().default(""),
    },
  },
  {
    name: "window_layout",
    description:
      "Change Watch Mode cursor window tiling layout ('tile_primary', 'secondary', or 'cascade') and persist preference.",
    inputSchema: {
      run_id: z.string(),
      layout: z.string(),
      session_token: z.string().default(""),
    },
  },
  {
    name: "run_events",
    description:
      "Poll hash-chained Watch Mode events emitted since event sequence number `since`.",
    inputSchema: {
      run_id: z.string(),
      since: z.number().int().default(0),
      session_token: z.string().default(""),
    },
  },
];

function toolError(message: string): CallToolResult {
  return { isError: true, content: [{ type: "text", text: JSON.stringify({ error: message }) }] };
}

function toolResult(value: unknown): CallToolResult {
  const result: CallToolResult = {
    content: [{ type: "text", text: JSON.stringify(value ?? null) }],
  };
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    result.structuredContent = value as Record<string, unknown>;
  }
  return result;
}

export function registerBugArenaTools(server: McpServer, router: EngineRouter): string[] {
  // Compile each schema once. Listing and dispatch share the same ordered catalog.
  const schemas = new Map<string, z.ZodObject<ZodRawShape>>();
  const tools: Tool[] = [];
  for (const { name, description, inputSchema } of BUGARENA_TOOLS) {
    if (schemas.has(name)) throw new Error(`Duplicate tool: ${name}`);
    const schema = z.object(inputSchema);
    schemas.set(name, schema);
    tools.push({
      name,
      description,
      inputSchema: { ...toJsonSchemaCompat(schema), type: "object" },
      execution: { taskSupport: "forbidden" },
    });
  }

  const protocol = server.server;
  protocol.assertCanSetRequestHandler("tools/list");
  protocol.assertCanSetRequestHandler("tools/call");
  protocol.registerCapabilities({ tools: { listChanged: true } });
  protocol.setRequestHandler(ListToolsRequestSchema, () => ({ tools }));
  protocol.setRequestHandler(CallToolRequestSchema, async ({ params }) => {
    if (params.task) {
      throw new McpError(ErrorCode.InvalidParams, "Background tasks are unsupported");
    }
    const { name } = params;
    const schema = schemas.get(name);
    if (!schema) return toolError("Unknown tool: " + name);

    const args = schema.safeParse(params.arguments ?? {});
    if (!args.success) {
      const field = args.error.issues[0].path.join(".") || "arguments";
      return toolError(`Invalid arguments for tool ${name}: check ${field}`);
    }
    try {
      return toolResult(await router.call(name, args.data));
    } catch (error) {
      // The Python worker scrubs RPC errors. Transport exceptions may contain local paths.
      const detail = error instanceof JsonRpcError ? error.message : "Worker request failed";
      return toolError(`Error executing tool ${name}: ${detail}`);
    }
  });
  return [...schemas.keys()];
}
