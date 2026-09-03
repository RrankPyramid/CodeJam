import path from "node:path";
import { AgentService } from "./agent-service.js";
import { createApp } from "./app.js";
import { startBulkheadSidecar, type SidecarHandle } from "./bulkhead-sidecar-process.js";
import { loadConfig, writeCodexConfig } from "./config.js";
import { createMiddlewareClient } from "./middleware-client.js";
import { createRunner } from "./runner-factory.js";
import { JsonStore } from "./store.js";
import { WorkspaceManager } from "./workspace.js";

const config = loadConfig();
await writeCodexConfig(config);

let sidecar: SidecarHandle | null = null;
if (process.env.BULKHEAD_AUTOSTART !== "0") {
  sidecar = await startBulkheadSidecar({ url: config.bulkheadSidecarUrl });
}

const store = new JsonStore(path.join(config.dataDirectory, "launchpad.json"));
const workspaces = new WorkspaceManager(config.workspaceRoot, config.seedDemoFixtures);
const runner = createRunner(config);
const middleware = createMiddlewareClient(
  config.bulkheadSidecarUrl,
  config.bulkheadSidecarTimeoutMs,
);
const service = new AgentService(config, store, workspaces, runner, middleware);
await service.initialize();

const app = await createApp(config, service);

const shutdown = async (signal: string) => {
  app.log.info({ signal }, "Shutting down");
  await app.close();
  sidecar?.stop();
  process.exit(0);
};

process.on("SIGTERM", () => void shutdown("SIGTERM"));
process.on("SIGINT", () => void shutdown("SIGINT"));

await app.listen({ host: config.host, port: config.port });
