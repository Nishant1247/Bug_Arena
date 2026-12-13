import assert from "node:assert/strict";
import test from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { CallToolResultSchema } from "@modelcontextprotocol/sdk/types.js";
import { createBugArenaGateway } from "../src/index.js";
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

class RecordingRouter extends EngineRouter {
  calls: Array<{ method: string; params: Record<string, unknown> }> = [];
  reply: unknown = { ok: true };

  override async call<T>(method: string, params: Record<string, unknown> = {}): Promise<T> {
    this.calls.push({ method, params });
    if (this.reply instanceof Error) throw this.reply;
    return this.reply as T;
  }
}

test("MCP dispatch validates arguments, applies defaults and preserves response types", async (t) => {
  const router = new RecordingRouter({ goRunnerBin: null, rustSecBin: null });
  const gateway = createBugArenaGateway(router);
  const client = new Client({ name: "registry-test", version: "1" });
  const [local, remote] = InMemoryTransport.createLinkedPair();
  t.after(async () => {
    await client.close();
    await gateway.shutdown();
  });
  await Promise.all([client.connect(local), gateway.server.connect(remote)]);
  const call = (name: string, args: Record<string, unknown> = {}) =>
    client.request({ method: "tools/call", params: { name, arguments: args } }, CallToolResultSchema);

  const listing = await client.listTools();
  assert.deepEqual(listing.tools.map((tool) => tool.name), EXPECTED_38_TOOLS);
  assert.deepEqual(await client.listTools(), listing);
  for (const tool of listing.tools) {
    assert.deepEqual(tool.execution, { taskSupport: "forbidden" });
  }
  assert.deepEqual(listing.tools[0].inputSchema.required, ["repo_path", "error_log"]);
  for (const name of ["missing", "__proto__", "constructor"]) {
    const unknown = await call(name);
    assert.equal(unknown.isError, true);
    assert.match(JSON.stringify(unknown.content), /Unknown tool/);
  }
  const invalid = await call("bug_detect", { repo_path: "example" });
  assert.equal(invalid.isError, true);
  assert.match(JSON.stringify(invalid.content), /error_log/);
  assert.equal(router.calls.length, 0);

  const valid = await call("agent_scoreboard", { unexpected: "discard" });
  assert.deepEqual(router.calls, [
    { method: "agent_scoreboard", params: { run_id: null, session_token: "" } },
  ]);
  assert.deepEqual(valid.content, [{ type: "text", text: JSON.stringify(router.reply) }]);
  assert.deepEqual(valid.structuredContent, router.reply);
  for (const value of [null, ["one"], "text", false, 0]) {
    router.reply = value;
    const result = await call("agent_scoreboard");
    assert.deepEqual(result.content, [{ type: "text", text: JSON.stringify(value) }]);
    assert.equal(result.structuredContent, undefined);
  }

  router.reply = new Error("Traceback: private worker details");
  const failure = await call("agent_scoreboard");
  assert.equal(failure.isError, true);
  assert.match(JSON.stringify(failure.content), /Error executing tool agent_scoreboard/);
  assert.doesNotMatch(JSON.stringify(failure.content), /private worker details|Traceback/);
});

test("concurrent shutdown waits for the same worker cleanup", async () => {
  const router = new RecordingRouter();
  let finish!: () => void;
  const pending = new Promise<void>((resolve) => { finish = resolve; });
  router.close = () => pending;
  const gateway = createBugArenaGateway(router);
  const first = gateway.shutdown();
  const second = gateway.shutdown();
  finish();
  await Promise.all([first, second]);
  assert.equal(first, second);
});
