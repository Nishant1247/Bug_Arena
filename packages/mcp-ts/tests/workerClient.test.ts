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
  } else if (req.method === "fragmented") {
    const result = "a".repeat(150000) + "✓";
    const response = Buffer.from(JSON.stringify({jsonrpc: "2.0", id: req.id, result}) + "\\r\\n");
    process.stdout.write("non-json private output\\nnull\\n");
    process.stdout.write(response.subarray(0, -6));
    setImmediate(() => process.stdout.write(response.subarray(-6)));
  } else if (req.method === "malformed") {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: req.id, ...req.params }) + "\\n");
  } else if (req.method === "diagnostics") {
    process.stderr.write("0123456789✓✓done");
    setTimeout(() => process.stdout.write(JSON.stringify({jsonrpc: "2.0", id: req.id, result: true}) + "\\n"), 20);
  } else if (req.method === "final_reply") {
    process.stdout.end(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: null }));
    rl.close();
    process.stdin.unref();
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

  assert.deepEqual(await client.call("echo", { fresh: true }), { fresh: true });
  await client.close();
  assert.equal(client.isRunning(), false);
});

test("malformed and fragmented worker lines do not poison subsequent calls", async (t) => {
  const client = createMockClient();
  t.after(() => client.close());
  for (const envelope of [
    {},
    { error: { message: "missing error code" } },
    { jsonrpc: "1.0", result: "wrong version" },
    { result: true, error: { code: -32602, message: "conflicting fields" } },
  ]) {
    await assert.rejects(client.call("malformed", envelope), /invalid.*response/i);
  }
  assert.equal(await client.call<string>("fragmented"), "a".repeat(150000) + "✓");
  assert.doesNotMatch(client.getStderr(), /private output/);
  assert.deepEqual(await client.call("echo", { ok: true }), { ok: true });
});

test("diagnostic retention enforces the byte limit at UTF-8 boundaries", async (t) => {
  const client = new WorkerClient({
    command: process.execPath, args: ["-e", MOCK_WORKER_SCRIPT], maxStderrBytes: 8,
  });
  t.after(() => client.close());
  await client.call("diagnostics");
  await client.close();
  assert.equal(client.getStderr(), "✓done");
});

test("a missing worker rejects the request without crashing the MCP process", async () => {
  const client = new WorkerClient({ command: "bugarena-test-nonexistent-executable" });
  await assert.rejects(client.call("echo"), /process error|not writable/);
  await client.close();
});

test("a late reply after a timeout does not settle the next request", async (t) => {
  const client = createMockClient();
  t.after(() => client.close());
  await client.call("echo");
  await assert.rejects(client.call("delayed", { delayMs: 45, tag: "stale" }, 5), /timed out/);
  const reply = await client.call("delayed", { delayMs: 80, tag: "fresh" });
  assert.deepEqual(reply, { tag: "fresh" });
});

test("the final unterminated response is processed before the child closes", async (t) => {
  const client = createMockClient();
  t.after(() => client.close());
  assert.equal(await client.call("final_reply"), null);
});

test("closing rejects outstanding requests and waits for the process once", async () => {
  const client = createMockClient();
  await client.call("echo");
  const first = assert.rejects(client.call("hang"), /closed/);
  const second = assert.rejects(client.call("hang"), /closed/);
  const closing = client.close();
  assert.equal(client.close(), closing);
  await assert.rejects(client.call("echo"), /closing/);
  await Promise.all([closing, first, second]);
  assert.equal(client.isRunning(), false);
});
