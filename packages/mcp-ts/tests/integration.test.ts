import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { EngineRouter, resolveRepoRoot } from "../src/router/engineRouter.js";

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
