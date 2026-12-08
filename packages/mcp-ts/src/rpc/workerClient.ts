import { ChildProcessWithoutNullStreams, spawn } from "node:child_process";
import { EventEmitter } from "node:events";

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
  method: string;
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

/**
 * Persistent NDJSON JSON-RPC 2.0 stdio client and child-process supervisor.
 */
export class WorkerClient extends EventEmitter {
  private readonly options: WorkerClientOptions;
  private readonly defaultTimeoutMs: number;
  private readonly maxStderrBytes: number;
  private child: ChildProcessWithoutNullStreams | null = null;
  private nextId = 1;
  private stdoutBuffer = "";
  private stderrChunks: string[] = [];
  private stderrBytes = 0;
  private readonly pending = new Map<number, PendingRequest>();
  private closing = false;

  constructor(options: WorkerClientOptions) {
    super();
    this.options = options;
    this.defaultTimeoutMs = options.defaultTimeoutMs ?? 120_000;
    this.maxStderrBytes = options.maxStderrBytes ?? 64 * 1024;
  }

  public get name(): string {
    return this.options.name ?? this.options.command;
  }

  public isRunning(): boolean {
    return this.child !== null && !this.child.killed && this.child.exitCode === null;
  }

  public getStderr(): string {
    return this.stderrChunks.join("");
  }

  public start(): void {
    if (this.isRunning()) {
      return;
    }

    this.closing = false;
    this.stdoutBuffer = "";

    const child = spawn(this.options.command, this.options.args ?? [], {
      cwd: this.options.cwd,
      env: this.options.env ?? process.env,
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });

    this.child = child;

    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => {
      this.handleStdoutChunk(chunk);
    });

    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (chunk: string) => {
      this.appendStderr(chunk);
      if (this.options.onStderr) {
        this.options.onStderr(chunk);
      }
      this.emit("stderr", chunk);
    });

    child.on("error", (err: Error) => {
      this.rejectAllPending(
        new Error(`Worker "${this.name}" process error: ${err.message}`)
      );
      this.emit("error", err);
    });

    child.on("exit", (code, signal) => {
      const wasClosing = this.closing;
      this.child = null;
      const reason = wasClosing
        ? `Worker "${this.name}" closed`
        : `Worker "${this.name}" exited unexpectedly (code=${code}, signal=${signal})`;
      this.rejectAllPending(new Error(reason));
      this.emit("exit", { code, signal });
    });
  }

  public async call<TResult = Record<string, unknown>>(
    method: string,
    params: Record<string, unknown> = {},
    timeoutMs?: number
  ): Promise<TResult> {
    if (!this.isRunning()) {
      this.start();
    }

    const child = this.child;
    if (!child || !child.stdin.writable) {
      throw new Error(`Worker "${this.name}" stdin is not writable`);
    }

    const id = this.nextId++;
    const effectiveTimeout = timeoutMs ?? this.defaultTimeoutMs;
    const payload = JSON.stringify({
      jsonrpc: "2.0",
      id,
      method,
      params,
    });

    return new Promise<TResult>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(
          new Error(
            `Worker "${this.name}" timed out after ${effectiveTimeout}ms calling "${method}"`
          )
        );
      }, effectiveTimeout);

      this.pending.set(id, {
        method,
        resolve: (value: unknown) => resolve(value as TResult),
        reject,
        timer,
      });

      child.stdin.write(`${payload}\n`, "utf8", (err) => {
        if (err) {
          const entry = this.pending.get(id);
          if (entry) {
            clearTimeout(entry.timer);
            this.pending.delete(id);
            reject(
              new Error(`Failed writing to worker "${this.name}": ${err.message}`)
            );
          }
        }
      });
    });
  }

  public async close(): Promise<void> {
    const child = this.child;
    if (!child) {
      return;
    }

    this.closing = true;
    this.rejectAllPending(new Error(`Worker "${this.name}" closed`));

    await new Promise<void>((resolve) => {
      if (child.exitCode !== null || child.killed) {
        this.child = null;
        resolve();
        return;
      }

      const forceKillTimer = setTimeout(() => {
        try {
          child.kill("SIGKILL");
        } catch {
          // Ignore if already dead
        }
      }, 2000);

      child.once("exit", () => {
        clearTimeout(forceKillTimer);
        this.child = null;
        resolve();
      });

      try {
        child.stdin.end();
      } catch {
        // Ignore
      }

      try {
        child.kill("SIGTERM");
      } catch {
        clearTimeout(forceKillTimer);
        this.child = null;
        resolve();
      }
    });
  }

  private handleStdoutChunk(chunk: string): void {
    this.stdoutBuffer += chunk;
    let newlineIndex = this.stdoutBuffer.indexOf("\n");
    while (newlineIndex !== -1) {
      const line = this.stdoutBuffer.slice(0, newlineIndex).trim();
      this.stdoutBuffer = this.stdoutBuffer.slice(newlineIndex + 1);
      if (line.length > 0) {
        this.handleStdoutLine(line);
      }
      newlineIndex = this.stdoutBuffer.indexOf("\n");
    }
  }

  private handleStdoutLine(line: string): void {
    let parsed: JsonRpcResponse;
    try {
      parsed = JSON.parse(line) as JsonRpcResponse;
    } catch {
      this.appendStderr(`[WorkerClient] Ignored non-JSON stdout line: ${line}\n`);
      return;
    }

    if (typeof parsed.id !== "number") {
      return;
    }

    const entry = this.pending.get(parsed.id);
    if (!entry) {
      return;
    }

    clearTimeout(entry.timer);
    this.pending.delete(parsed.id);

    if (parsed.error) {
      entry.reject(new JsonRpcError(parsed.error));
    } else {
      entry.resolve(parsed.result);
    }
  }

  private appendStderr(chunk: string): void {
    this.stderrChunks.push(chunk);
    this.stderrBytes += Buffer.byteLength(chunk, "utf8");
    while (this.stderrBytes > this.maxStderrBytes && this.stderrChunks.length > 1) {
      const removed = this.stderrChunks.shift()!;
      this.stderrBytes -= Buffer.byteLength(removed, "utf8");
    }
  }

  private rejectAllPending(error: Error): void {
    for (const [id, entry] of this.pending.entries()) {
      clearTimeout(entry.timer);
      entry.reject(error);
      this.pending.delete(id);
    }
  }
}
