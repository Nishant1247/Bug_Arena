import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { EngineRouter, resolveRepoRoot } from "../src/router/engineRouter.js";

test("the linked gateway entrypoint answers an MCP handshake", (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "mcp gateway "));
  const link = path.join(root, "linked #package");
  t.after(() => {
    if (fs.existsSync(link)) fs.unlinkSync(link);
    fs.rmdirSync(root);
  });
  const dist = fileURLToPath(new URL("../src/", import.meta.url));
  fs.symlinkSync(dist, link, process.platform === "win32" ? "junction" : "dir");
  const initialize = {
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: {
      protocolVersion: "2024-11-05",
      capabilities: {},
      clientInfo: { name: "linked-cli-test", version: "1" },
    },
  };
  const response = execFileSync(process.execPath, [path.join(link, "index.js")], {
    input: JSON.stringify(initialize) + "\n",
    encoding: "utf8",
    timeout: 15_000,
    windowsHide: true,
  });
  assert.equal(JSON.parse(response).result.serverInfo.name, "bugarena");
});

test("Integration: Python RPC worker health + session_prepare round-trip", async (t) => {
  const repoRoot = resolveRepoRoot();
  const workerFile = path.join(repoRoot, "src", "bugarena", "rpc_worker.py");
  if (!fs.existsSync(workerFile)) {
    t.skip("src/bugarena/rpc_worker.py not yet present");
    return;
  }

  const venvPython =
    process.platform === "win32"
      ? path.join(repoRoot, ".venv", "Scripts", "python.exe")
      : path.join(repoRoot, ".venv", "bin", "python");

  if (!fs.existsSync(venvPython)) {
    t.skip(`Python venv interpreter not found at ${venvPython}`);
    return;
  }

  const router = new EngineRouter({
    repoRoot,
    pythonCommand: venvPython,
    goRunnerBin: null,
    rustSecBin: null,
  });

  try {
    const health = await router.callEngine<{
      status: string;
      engine: string;
      tools: string[];
    }>("python", "health", {});
    assert.equal(health.status, "ok");
    assert.equal(health.engine, "python");
    assert.ok(Array.isArray(health.tools));
    assert.equal(health.tools.length, 38);

    const prep = await router.call<Record<string, unknown>>(
      "session_prepare",
      {}
    );
    assert.equal(typeof prep, "object");
    assert.ok(prep !== null);
    assert.ok("questions" in prep || "browsers" in prep);
  } finally {
    await router.close();
  }
});
