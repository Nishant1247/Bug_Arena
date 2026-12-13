import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { EngineRouter } from "../src/router/engineRouter.js";
import { WorkerClient, WorkerClientOptions } from "../src/rpc/workerClient.js";

function makeFakeClientFactory(calls: Array<{ engine: string; method: string; params: Record<string, unknown> }>) {
  return (opts: WorkerClientOptions): WorkerClient => {
    const engineName = opts.name ?? "unknown";
    const fake = {
      name: engineName,
      isRunning: () => true,
      getStderr: () => "",
      start: () => {},
      call: async <T>(method: string, params: Record<string, unknown> = {}) => {
        calls.push({ engine: engineName, method, params });
        return { ok: true, engine: engineName, method } as unknown as T;
      },
      close: async () => {},
    };
    return fake as unknown as WorkerClient;
  };
}

test("EngineRouter falls back to Python when Go and Rust binaries are absent", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bugarena-router-empty-"));
  const calls: Array<{ engine: string; method: string; params: Record<string, unknown> }> = [];
  try {
    const router = new EngineRouter({
      repoRoot: tmpDir,
      env: {},
      clientFactory: makeFakeClientFactory(calls),
    });

    assert.equal(router.goRunnerBin, null);
    assert.equal(router.rustSecBin, null);
    assert.equal(router.selectEngine("run_tests_parallel"), "python");
    assert.equal(router.selectEngine("scan_secrets"), "python");
    assert.equal(router.selectEngine("session_prepare"), "python");

    const res = await router.call<{ engine: string }>("run_tests_parallel", { jobs: [] });
    assert.equal(res.engine, "python");
    assert.equal(calls[0]?.engine, "python");
    await router.close();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("EngineRouter discovers Go and Rust binaries in engines/*/bin/* and routes to them", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bugarena-router-bins-"));
  const goBinDir = path.join(tmpDir, "engines", "go-runner", "bin");
  const rustBinDir = path.join(tmpDir, "engines", "rust-sec", "bin");
  fs.mkdirSync(goBinDir, { recursive: true });
  fs.mkdirSync(rustBinDir, { recursive: true });

  const goBin = path.join(
    goBinDir,
    process.platform === "win32" ? "go-runner.exe" : "go-runner"
  );
  const rustBin = path.join(
    rustBinDir,
    process.platform === "win32" ? "rust-sec.exe" : "rust-sec"
  );
  fs.writeFileSync(goBin, "stub");
  fs.writeFileSync(rustBin, "stub");

  const calls: Array<{ engine: string; method: string; params: Record<string, unknown> }> = [];
  try {
    const router = new EngineRouter({
      repoRoot: tmpDir,
      env: {},
      clientFactory: makeFakeClientFactory(calls),
    });

    assert.equal(router.goRunnerBin, goBin);
    assert.equal(router.rustSecBin, rustBin);

    assert.equal(router.selectEngine("run_tests_parallel"), "go-runner");
    assert.equal(router.selectEngine("probe_routes"), "go-runner");
    assert.equal(router.selectEngine("scan_secrets"), "rust-sec");
    assert.equal(router.selectEngine("validate_safe_path"), "rust-sec");
    assert.equal(router.selectEngine("verify_vault_chain"), "rust-sec");
    assert.equal(router.selectEngine("bug_detect"), "python");

    await router.call("probe_routes", { urls: ["http://localhost"] });
    await router.call("scan_secrets", { path: "." });
    await router.call("bug_detect", { repo_path: ".", error_log: "err" });

    assert.deepEqual(
      calls.map((c) => [c.engine, c.method]),
      [
        ["go-runner", "probe_routes"],
        ["rust-sec", "scan_secrets"],
        ["python", "bug_detect"],
      ]
    );
    await router.close();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("EngineRouter honors BUGARENA_GO_RUNNER_BIN and BUGARENA_RUST_SEC_BIN env overrides", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bugarena-router-env-"));
  const customGo = path.join(tmpDir, "custom-go.exe");
  const customRust = path.join(tmpDir, "custom-rust.exe");
  fs.writeFileSync(customGo, "stub");
  fs.writeFileSync(customRust, "stub");

  try {
    const router = new EngineRouter({
      repoRoot: tmpDir,
      env: {
        BUGARENA_GO_RUNNER_BIN: customGo,
        BUGARENA_RUST_SEC_BIN: customRust,
      },
    });
    assert.equal(router.goRunnerBin, customGo);
    assert.equal(router.rustSecBin, customRust);
    await router.close();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("unrelated files in an engine directory never become worker commands", async (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "bugarena-router-stale-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const bin = path.join(root, "engines", "go-runner", "bin");
  fs.mkdirSync(bin, { recursive: true });
  fs.writeFileSync(path.join(bin, ".gitkeep"), "");
  const router = new EngineRouter({ repoRoot: root, env: {} });
  assert.equal(router.goRunnerBin, null);
  assert.equal(router.selectEngine("run_tests_parallel"), "python");
  await router.close();
});

test("the router lazily creates one client per engine and rebuilds it after close", async () => {
  const created: WorkerClientOptions[] = [];
  const router = new EngineRouter({
    goRunnerBin: process.execPath,
    rustSecBin: process.execPath,
    env: { PYTHONPATH: "other" },
    clientFactory: (options) => {
      created.push(options);
      return makeFakeClientFactory([])(options);
    },
  });
  assert.equal(created.length, 0);
  await Promise.all([router.call("health"), router.call("session_prepare"), router.call("health")]);
  await router.callEngine("go-runner", "health");
  await router.callEngine("rust-sec", "health");
  assert.deepEqual(created.map((item) => item.name), ["python", "go-runner", "rust-sec"]);
  assert.equal(created[0].env?.PYTHONPATH, path.join(router.repoRoot, "src") + path.delimiter + "other");
  assert.equal(created[1].env?.PYTHONPATH, "other");
  await router.close();
  await router.call("health");
  assert.equal(created.length, 4);
  await router.close();
});
