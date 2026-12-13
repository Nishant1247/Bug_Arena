import { type ChildProcessWithoutNullStreams, spawn } from "node:child_process";
import { EventEmitter } from "node:events";
import { createInterface } from "node:readline";

export interface JsonRpcErrorObject {
  code: number;
  message: string;
  data?: unknown;
}

export class JsonRpcError extends Error {
  public readonly code: number;
  public readonly data?: unknown;

  constructor(error: JsonRpcErrorObject) {
    super(`JSON-RPC Error ${error.code}: ${error.message}`);
    this.name = "JsonRpcError";
    this.code = error.code;
    this.data = error.data;
  }
}

export interface WorkerClientOptions {
  command: string;
  args?: string[];
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  defaultTimeoutMs?: number;
  maxStderrBytes?: number;
  name?: string;
  onStderr?: (chunk: string) => void;
}

interface PendingRequest {
  resolve: (value: unknown) => void;
  reject: (reason: Error) => void;
  timer: NodeJS.Timeout;
}

interface JsonRpcResponse {
  jsonrpc?: string;
  id?: number | string | null;
  result?: unknown;
  error?: JsonRpcErrorObject;
}

/** A fixed-size byte ring. Drop an incomplete leading UTF-8 character on read. */
class DiagnosticTail {
  private readonly bytes: Buffer;
  private offset = 0;
  private size = 0;

  constructor(limit: number) {
    this.bytes = Buffer.alloc(limit);
  }

  append(text: string): void {
    const capacity = this.bytes.length;
    if (!capacity) return;
    const data = Buffer.from(text).subarray(-capacity);
    const written = data.copy(this.bytes, this.offset);
    if (written < data.length) data.copy(this.bytes, 0, written);
    this.offset = (this.offset + data.length) % capacity;
    this.size = Math.min(capacity, this.size + data.length);
  }

  toString(): string {
    if (this.size < this.bytes.length) return this.bytes.toString("utf8", 0, this.size);
    const tail = Buffer.concat([
      this.bytes.subarray(this.offset),
      this.bytes.subarray(0, this.offset),
    ]);
    let start = 0;
    while (start < tail.length && (tail[start] & 0xc0) === 0x80) start++;
    return tail.toString("utf8", start);
  }
}

/** Persistent NDJSON JSON-RPC 2.0 stdio client and child-process supervisor. */
export class WorkerClient extends EventEmitter {
  private readonly diagnostics: DiagnosticTail;
  private readonly pending = new Map<number, PendingRequest>();
  private child: ChildProcessWithoutNullStreams | null = null;
  private closing?: Promise<void>;
  private nextId = 1;

  constructor(private readonly options: WorkerClientOptions) {
    super();
    this.diagnostics = new DiagnosticTail(options.maxStderrBytes ?? 64 * 1024);
  }

  public get name(): string {
    return this.options.name ?? this.options.command;
  }

  public isRunning(): boolean {
    return this.child !== null && !this.child.killed && this.child.exitCode === null;
  }

  public getStderr(): string {
    return this.diagnostics.toString();
  }

  public start(): void {
    if (this.closing) throw new Error(`Worker "${this.name}" is closing`);
    if (this.child) return;
    const child = spawn(this.options.command, this.options.args ?? [], {
      cwd: this.options.cwd,
      env: this.options.env ?? process.env,
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });
    this.child = child;

    const onError = (err: Error) => {
      if (this.child !== child) return;
      this.rejectAllPending(new Error(`Worker "${this.name}" process error: ${err.message}`));
      // An unhandled EventEmitter "error" would take down the whole MCP gateway.
      if (this.listenerCount("error")) this.emit("error", err);
    };
    child.on("error", onError);
    child.stdin.on("error", onError);
    child.stderr.on("error", onError);
    const lines = createInterface({ input: child.stdout, crlfDelay: Infinity, terminal: false });
    lines.on("error", onError);
    lines.on("line", (line) => this.handleStdoutLine(line));

    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (chunk: string) => {
      this.diagnostics.append(chunk);
      this.options.onStderr?.(chunk);
      this.emit("stderr", chunk);
    });

    // "close" follows stream drainage, so a final reply can still settle its request.
    child.once("close", (code, signal) => {
      this.child = null;
      const reason = this.closing
        ? `Worker "${this.name}" closed`
        : `Worker "${this.name}" exited unexpectedly (code=${code}, signal=${signal})`;
      this.rejectAllPending(new Error(reason));
      this.emit("exit", { code, signal });
    });
  }

  public async call<TResult = Record<string, unknown>>(
    method: string,
    params: Record<string, unknown> = {},
    timeoutMs = this.options.defaultTimeoutMs ?? 120_000
  ): Promise<TResult> {
    this.start();
    const child = this.child;
    if (!child?.stdin.writable || !this.isRunning()) {
      throw new Error(`Worker "${this.name}" stdin is not writable`);
    }

    const id = this.nextId++;
    const payload = JSON.stringify({ jsonrpc: "2.0", id, method, params });
    return new Promise<TResult>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.takePending(id)?.reject(
          new Error(`Worker "${this.name}" timed out after ${timeoutMs}ms calling "${method}"`)
        );
      }, timeoutMs);

      this.pending.set(id, { resolve: (value) => resolve(value as TResult), reject, timer });
      child.stdin.write(payload + "\n", "utf8", (err) => {
        if (err) {
          this.takePending(id)?.reject(
            new Error(`Failed writing to worker "${this.name}": ${err.message}`)
          );
        }
      });
    });
  }

  public close(): Promise<void> {
    if (this.closing) return this.closing;
    const child = this.child;
    if (!child) return Promise.resolve();

    this.rejectAllPending(new Error(`Worker "${this.name}" closed`));
    this.closing = new Promise<void>((resolve) => {
      const timer = setTimeout(() => child.kill("SIGKILL"), 2000);
      child.once("close", () => {
        clearTimeout(timer);
        this.closing = undefined;
        resolve();
      });
      child.stdin.end();
      child.kill("SIGTERM");
    });
    return this.closing;
  }

  private handleStdoutLine(line: string): void {
    if (!line.trim()) return;
    let parsed: JsonRpcResponse;
    try {
      parsed = JSON.parse(line);
    } catch {
      this.diagnostics.append("[WorkerClient] Ignored non-JSON stdout line\n");
      return;
    }

    if (typeof parsed?.id !== "number") return;
    const entry = this.takePending(parsed.id);
    if (!entry) return; // A timed-out request can still produce a late response.

    const { error, jsonrpc } = parsed;
    const validVersion = jsonrpc === undefined || jsonrpc === "2.0";
    if (validVersion && ("result" in parsed) !== ("error" in parsed)) {
      if ("result" in parsed) return entry.resolve(parsed.result);
      if (error && typeof error.code === "number" && typeof error.message === "string") {
        return entry.reject(new JsonRpcError(error));
      }
    }
    entry.reject(new Error(`Invalid JSON-RPC response from worker "${this.name}"`));
  }

  private takePending(id: number): PendingRequest | undefined {
    const entry = this.pending.get(id);
    if (entry) {
      clearTimeout(entry.timer);
      this.pending.delete(id);
    }
    return entry;
  }

  private rejectAllPending(error: Error): void {
    for (const entry of this.pending.values()) {
      clearTimeout(entry.timer);
      entry.reject(error);
    }
    this.pending.clear();
  }
}
