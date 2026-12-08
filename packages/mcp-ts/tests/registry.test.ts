import assert from "node:assert/strict";
import test from "node:test";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { EngineRouter } from "../src/router/engineRouter.js";
import { BUGARENA_TOOLS, registerBugArenaTools } from "../src/tools/registry.js";

const EXPECTED_38_TOOLS = [
  "bug_detect",
  "bug_reproduce",
  "agent_fix_tournament",
  "evaluate_patches",
  "generate_fix_report",
  "generate_bug_report",
  "bugarena_autonomous_repair",
  "audit_start",
  "audit_round",
  "audit_status",
  "finding_verify",
  "audit_report",
  "fix_loop_start",
  "session_prepare",
  "session_confirm",
  "site_audit_start",
  "site_audit_round",
  "site_audit_status",
  "browser_cursor_list",
  "inspect_panel",
  "project_audit_start",
  "report_build",
  "verify_pack_build",
  "claim_retract",
  "agent_scoreboard",
  "merge_both_skills",
  "watch_open",
  "run_pause",
  "run_resume",
  "run_step",
  "run_stop",
  "run_speed",
  "plan_get",
  "plan_edit",
  "run_mode",
  "run_note",
  "window_layout",
  "run_events",
];

test("BUGARENA_TOOLS defines all 38 expected BugArena MCP tools", () => {
  assert.equal(BUGARENA_TOOLS.length, 38);
  const actualNames = BUGARENA_TOOLS.map((t) => t.name);
  assert.deepEqual(new Set(actualNames), new Set(EXPECTED_38_TOOLS));
  assert.equal(new Set(actualNames).size, 38);
});

test("registerBugArenaTools registers all 38 tools on McpServer", async () => {
  const server = new McpServer({ name: "bugarena", version: "0.1.0" });
  const router = new EngineRouter({ goRunnerBin: null, rustSecBin: null });
  const registered = registerBugArenaTools(server, router);

  assert.equal(registered.length, 38);
  assert.deepEqual(registered, EXPECTED_38_TOOLS);
  await router.close();
  await server.close();
});
