import assert from "node:assert/strict";
import test from "node:test";
import { JsonRpcError, WorkerClient } from "../src/rpc/workerClient.js";

const MOCK_WORKER_SCRIPT = `
const readline = require("node:readline");
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  if (!line.trim()) return;
  const req = JSON.parse(line);
  if (req.method === "echo") {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: req.params }) + "\\n");
  } else if (req.method === "delayed") {
    const delay = req.params.delayMs || 50;
    setTimeout(() => {
      process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: { tag: req.params.tag } }) + "\\n");
    }, delay);
  } else if (req.method === "stderr_test") {
    process.stderr.write("diagnostic-line\\n");
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: { ok: true } }) + "\\n");
  } else if (req.method === "fail") {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: req.id, error: { code: -32602, message: "bad params" } }) + "\\n");
  } else if (req.method === "hang") {
    // intentionally never respond
  } else if (req.method === "crash") {
    process.exit(2);
  }
});
`;

function createMockClient(defaultTimeoutMs = 2000): WorkerClient {
  return new WorkerClient({
    name: "mock-worker",
    command: process.execPath,
    args: ["-e", MOCK_WORKER_SCRIPT],
    defaultTimeoutMs,
  });
}

test("WorkerClient correlates concurrent out-of-order JSON-RPC responses", async () => {
  const client = createMockClient();
  try {
    const [slow, fast] = await Promise.all([
      client.call<{ tag: string }>("delayed", { delayMs: 80, tag: "slow" }),
      client.call<{ tag: string }>("delayed", { delayMs: 10, tag: "fast" }),
    ]);
    assert.equal(slow.tag, "slow");
    assert.equal(fast.tag, "fast");
  } finally {
    await client.close();
  }
});

test("WorkerClient captures stderr without polluting stdout RPC", async () => {
  const client = createMockClient();
  try {
    const res = await client.call<{ ok: boolean }>("stderr_test", {});
    assert.equal(res.ok, true);
    assert.match(client.getStderr(), /diagnostic-line/);
  } finally {
    await client.close();
  }
});

test("WorkerClient throws JsonRpcError on JSON-RPC error response", async () => {
  const client = createMockClient();
  try {
    await assert.rejects(
      () => client.call("fail", {}),
      (err: unknown) => {
        assert.ok(err instanceof JsonRpcError);
        assert.equal(err.code, -32602);
        assert.match(err.message, /bad params/);
        return true;
      }
    );
  } finally {
    await client.close();
  }
});

test("WorkerClient enforces request timeouts", async () => {
  const client = createMockClient(100);
  try {
    await assert.rejects(
      () => client.call("hang", {}, 60),
      /timed out after 60ms/
    );
  } finally {
    await client.close();
  }
});

test("WorkerClient rejects pending calls on unexpected exit and cleans up on close", async () => {
  const client = createMockClient();
  await client.call("echo", { hello: "world" });
  assert.equal(client.isRunning(), true);

  await assert.rejects(
    () => client.call("crash", {}),
    /exited unexpectedly/
  );
  assert.equal(client.isRunning(), false);

  await client.close();
  assert.equal(client.isRunning(), false);
});
