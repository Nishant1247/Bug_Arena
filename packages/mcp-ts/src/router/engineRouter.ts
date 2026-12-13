import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { WorkerClient, type WorkerClientOptions } from "../rpc/workerClient.js";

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

  private readonly clients = new Map<EngineName, WorkerClient>();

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

    this.goRunnerBin = this.resolveBinary(
      "go-runner", options.goRunnerBin, this.env.BUGARENA_GO_RUNNER_BIN
    );
    this.rustSecBin = this.resolveBinary(
      "rust-sec", options.rustSecBin, this.env.BUGARENA_RUST_SEC_BIN
    );
  }

  private resolveBinary(
    name: "go-runner" | "rust-sec",
    override: string | null | undefined,
    configured: string | undefined
  ): string | null {
    if (override !== undefined) return isExistingFile(override) ? override : null;
    return discoverBinary(configured, path.join(this.repoRoot, "engines", name, "bin"), [name]);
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

  public call<TResult = Record<string, unknown>>(
    method: string,
    params: Record<string, unknown> = {},
    timeoutMs?: number
  ): Promise<TResult> {
    return this.callEngine<TResult>(this.selectEngine(method), method, params, timeoutMs);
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
    const clients = [...this.clients.values()];
    this.clients.clear();
    await Promise.all(clients.map((client) => client.close()));
  }

  private getOrCreateClient(engine: EngineName): WorkerClient {
    const existing = this.clients.get(engine);
    if (existing) return existing;

    const commands = {
      python: this.pythonCommand,
      "go-runner": this.goRunnerBin,
      "rust-sec": this.rustSecBin,
    };
    const command = commands[engine];
    if (!command) throw new Error(`${engine} binary is not available`);

    const onStderr = this.onStderr;
    const client = this.clientFactory({
      name: engine,
      command,
      args: engine === "python" ? this.pythonArgs : [],
      cwd: this.repoRoot,
      env: engine === "python" ? this.pythonEnvironment() : this.env,
      defaultTimeoutMs: this.defaultTimeoutMs,
      onStderr: onStderr && ((chunk) => onStderr(engine, chunk)),
    });
    this.clients.set(engine, client);
    return client;
  }

  private pythonEnvironment(): NodeJS.ProcessEnv {
    return {
      ...this.env,
      PYTHONPATH: [path.join(this.repoRoot, "src"), this.env.PYTHONPATH]
        .filter(Boolean)
        .join(path.delimiter),
      PYTHONUNBUFFERED: "1",
    };
  }
}
