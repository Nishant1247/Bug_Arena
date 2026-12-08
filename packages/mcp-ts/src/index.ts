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

  let closing = false;
  const shutdown = async (): Promise<void> => {
    if (closing) {
      return;
    }
    closing = true;
    await Promise.allSettled([server.close(), router.close()]);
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

const isEntrypoint =
  process.argv[1] !== undefined &&
  import.meta.url.endsWith(process.argv[1].replace(/\\/g, "/"));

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
