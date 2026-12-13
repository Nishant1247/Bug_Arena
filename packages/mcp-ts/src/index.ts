#!/usr/bin/env node
import { existsSync, realpathSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { EngineRouter } from "./router/engineRouter.js";
import { registerBugArenaTools } from "./tools/registry.js";

export interface BugArenaGateway {
  server: McpServer;
  router: EngineRouter;
  registeredTools: string[];
  shutdown: () => Promise<void>;
}

export function createBugArenaGateway(
  router: EngineRouter = new EngineRouter({
    onStderr: (engine, chunk) => {
      process.stderr.write(`[${engine}] ${chunk}`);
    },
  })
): BugArenaGateway {
  const server = new McpServer({
    name: "bugarena",
    version: "0.1.0",
  });

  const registeredTools = registerBugArenaTools(server, router);

  let closing: Promise<void> | undefined;
  const shutdown = (): Promise<void> => {
    closing ??= Promise.allSettled([server.close(), router.close()]).then(() => undefined);
    return closing;
  };

  return { server, router, registeredTools, shutdown };
}

export async function main(): Promise<void> {
  const gateway = createBugArenaGateway();
  const transport = new StdioServerTransport();

  const handleSignal = () => {
    void gateway.shutdown().finally(() => {
      process.exit(0);
    });
  };

  process.once("SIGINT", handleSignal);
  process.once("SIGTERM", handleSignal);
  process.stdin.once("end", () => {
    void gateway.shutdown();
  });

  await gateway.server.connect(transport);
}

// Older Node versions resolve module URLs through links but leave argv unchanged.
const entry = process.argv[1];
const isEntrypoint = import.meta.main ?? (
  entry !== undefined && existsSync(entry) &&
  import.meta.url === pathToFileURL(realpathSync(entry)).href
);

if (isEntrypoint) {
  main().catch((err) => {
    process.stderr.write(
      `[bugarena-mcp] Fatal startup error: ${
        err instanceof Error ? err.stack ?? err.message : String(err)
      }\n`
    );
    process.exit(1);
  });
}
