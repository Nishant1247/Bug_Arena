import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { WorkerClient, WorkerClientOptions } from "../rpc/workerClient.js";

export type EngineName = "python" | "go-runner" | "rust-sec";

const GO_METHODS = new Set<string>(["run_tests_parallel", "probe_routes"]);
const RUST_METHODS = new Set<string>([
  "scan_secrets",
  "validate_safe_path",
  "verify_vault_chain",
]);

export interface EngineRouterOptions {
  repoRoot?: string;
  pythonCommand?: string;
  pythonArgs?: string[];
  goRunnerBin?: string | null;
  rustSecBin?: string | null;
  env?: NodeJS.ProcessEnv;
  defaultTimeoutMs?: number;
  onStderr?: (engine: EngineName, chunk: string) => void;
  clientFactory?: (options: WorkerClientOptions) => WorkerClient;
}

export interface EngineCapabilities {
  repoRoot: string;
  pythonCommand: string;
  goRunnerBin: string | null;
  rustSecBin: string | null;
}

export function resolveRepoRoot(startDir?: string): string {
  const initial = startDir
    ? path.resolve(startDir)
    : path.dirname(fileURLToPath(import.meta.url));
  let current = initial;

  for (let i = 0; i < 8; i++) {
    if (
      fs.existsSync(path.join(current, "pyproject.toml")) ||
      fs.existsSync(path.join(current, "src", "bugarena"))
    ) {
      return current;
    }
    const parent = path.dirname(current);
    if (parent === current) {
      break;
    }
    current = parent;
  }

  return path.resolve(process.cwd());
}

function isExistingFile(candidate: string | undefined | null): candidate is string {
  if (!candidate) {
    return false;
  }
  try {
    return fs.statSync(candidate).isFile();
  } catch {
    return false;
  }
}

export function discoverBinary(
  envVarValue: string | undefined,
  binDir: string,
  baseNames: string[]
): string | null {
  if (envVarValue && envVarValue.trim().length > 0) {
    const resolved = path.resolve(envVarValue.trim());
    if (isExistingFile(resolved)) {
      return resolved;
    }
  }

  for (const base of baseNames) {
    const candidates =
      process.platform === "win32"
        ? [`${base}.exe`, base]
        : [base, `${base}.exe`];
    for (const filename of candidates) {
      const fullPath = path.join(binDir, filename);
      if (isExistingFile(fullPath)) {
        return fullPath;
      }
    }
  }

  if (fs.existsSync(binDir)) {
    try {
      const entries = fs.readdirSync(binDir, { withFileTypes: true });
      for (const entry of entries) {
        if (entry.isFile() && !entry.name.endsWith(".md") && !entry.name.endsWith(".txt")) {
          return path.join(binDir, entry.name);
        }
      }
    } catch {
      // Ignore unreadable bin directory
    }
  }

  return null;
}

export function resolvePythonCommand(
  repoRoot: string,
  env: NodeJS.ProcessEnv
): string {
  if (env.BUGARENA_PYTHON_BIN && env.BUGARENA_PYTHON_BIN.trim().length > 0) {
    return env.BUGARENA_PYTHON_BIN.trim();
  }

  const venvCandidates =
    process.platform === "win32"
      ? [
          path.join(repoRoot, ".venv", "Scripts", "python.exe"),
          path.join(repoRoot, ".venv", "bin", "python"),
        ]
      : [
          path.join(repoRoot, ".venv", "bin", "python"),
          path.join(repoRoot, ".venv", "Scripts", "python.exe"),
        ];

  for (const candidate of venvCandidates) {
    if (isExistingFile(candidate)) {
      return candidate;
    }
  }

  return "python";
}

/**
 * Discovers optional Go and Rust engine binaries and routes RPC calls to them
 * when available, falling back to the Python RPC worker when absent.
 */
export class EngineRouter {
  public readonly repoRoot: string;
  public readonly pythonCommand: string;
  public readonly pythonArgs: string[];
  public readonly goRunnerBin: string | null;
  public readonly rustSecBin: string | null;

  private readonly env: NodeJS.ProcessEnv;
  private readonly defaultTimeoutMs: number;
  private readonly onStderr?: (engine: EngineName, chunk: string) => void;
  private readonly clientFactory: (options: WorkerClientOptions) => WorkerClient;

  private pythonClient: WorkerClient | null = null;
  private goClient: WorkerClient | null = null;
  private rustClient: WorkerClient | null = null;

  constructor(options: EngineRouterOptions = {}) {
    this.env = options.env ?? process.env;
    this.repoRoot = options.repoRoot
      ? path.resolve(options.repoRoot)
      : resolveRepoRoot();
    this.pythonCommand =
      options.pythonCommand ?? resolvePythonCommand(this.repoRoot, this.env);
    this.pythonArgs = options.pythonArgs ?? ["-m", "bugarena.rpc_worker"];
    this.defaultTimeoutMs = options.defaultTimeoutMs ?? 120_000;
    this.onStderr = options.onStderr;
    this.clientFactory =
      options.clientFactory ?? ((opts) => new WorkerClient(opts));

    this.goRunnerBin =
      options.goRunnerBin !== undefined
        ? isExistingFile(options.goRunnerBin)
          ? options.goRunnerBin
          : null
        : discoverBinary(
            this.env.BUGARENA_GO_RUNNER_BIN,
            path.join(this.repoRoot, "engines", "go-runner", "bin"),
            ["go-runner"]
          );

    this.rustSecBin =
      options.rustSecBin !== undefined
        ? isExistingFile(options.rustSecBin)
          ? options.rustSecBin
          : null
        : discoverBinary(
            this.env.BUGARENA_RUST_SEC_BIN,
            path.join(this.repoRoot, "engines", "rust-sec", "bin"),
            ["rust-sec"]
          );
  }

  public getCapabilities(): EngineCapabilities {
    return {
      repoRoot: this.repoRoot,
      pythonCommand: this.pythonCommand,
      goRunnerBin: this.goRunnerBin,
      rustSecBin: this.rustSecBin,
    };
  }

  public selectEngine(method: string): EngineName {
    if (GO_METHODS.has(method) && this.goRunnerBin) {
      return "go-runner";
    }
    if (RUST_METHODS.has(method) && this.rustSecBin) {
      return "rust-sec";
    }
    return "python";
  }

  public async call<TResult = Record<string, unknown>>(
    method: string,
    params: Record<string, unknown> = {},
    timeoutMs?: number
  ): Promise<TResult> {
    const engine = this.selectEngine(method);
    const client = this.getOrCreateClient(engine);
    return client.call<TResult>(method, params, timeoutMs);
  }

  public async callEngine<TResult = Record<string, unknown>>(
    engine: EngineName,
    method: string,
    params: Record<string, unknown> = {},
    timeoutMs?: number
  ): Promise<TResult> {
    const client = this.getOrCreateClient(engine);
    return client.call<TResult>(method, params, timeoutMs);
  }

  public async health(): Promise<Record<string, unknown>> {
    const pythonHealth = await this.callEngine("python", "health", {});
    return {
      python: pythonHealth,
      goRunner: this.goRunnerBin ? { available: true, bin: this.goRunnerBin } : { available: false },
      rustSec: this.rustSecBin ? { available: true, bin: this.rustSecBin } : { available: false },
    };
  }

  public async close(): Promise<void> {
    const clients = [this.pythonClient, this.goClient, this.rustClient].filter(
      (c): c is WorkerClient => c !== null
    );
    this.pythonClient = null;
    this.goClient = null;
    this.rustClient = null;
    await Promise.all(clients.map((c) => c.close()));
  }

  private getOrCreateClient(engine: EngineName): WorkerClient {
    if (engine === "go-runner") {
      if (!this.goRunnerBin) {
        throw new Error("go-runner binary is not available");
      }
      if (!this.goClient) {
        this.goClient = this.clientFactory({
          name: "go-runner",
          command: this.goRunnerBin,
          args: [],
          cwd: this.repoRoot,
          env: this.env,
          defaultTimeoutMs: this.defaultTimeoutMs,
          onStderr: this.onStderr
            ? (chunk) => this.onStderr!("go-runner", chunk)
            : undefined,
        });
      }
      return this.goClient;
    }

    if (engine === "rust-sec") {
      if (!this.rustSecBin) {
        throw new Error("rust-sec binary is not available");
      }
      if (!this.rustClient) {
        this.rustClient = this.clientFactory({
          name: "rust-sec",
          command: this.rustSecBin,
          args: [],
          cwd: this.repoRoot,
          env: this.env,
          defaultTimeoutMs: this.defaultTimeoutMs,
          onStderr: this.onStderr
            ? (chunk) => this.onStderr!("rust-sec", chunk)
            : undefined,
        });
      }
      return this.rustClient;
    }

    if (!this.pythonClient) {
      const srcPath = path.join(this.repoRoot, "src");
      const existingPyPath = this.env.PYTHONPATH ?? "";
      const pythonPath = existingPyPath
        ? `${srcPath}${path.delimiter}${existingPyPath}`
        : srcPath;

      this.pythonClient = this.clientFactory({
        name: "python",
        command: this.pythonCommand,
        args: this.pythonArgs,
        cwd: this.repoRoot,
        env: {
          ...this.env,
          PYTHONPATH: pythonPath,
          PYTHONUNBUFFERED: "1",
        },
        defaultTimeoutMs: this.defaultTimeoutMs,
        onStderr: this.onStderr
          ? (chunk) => this.onStderr!("python", chunk)
          : undefined,
      });
    }
    return this.pythonClient;
  }
}
