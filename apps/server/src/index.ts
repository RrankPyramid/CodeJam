import path from "node:path";
import { AgentService } from "./agent-service.js";
import { createApp } from "./app.js";
import { loadConfig, writeCodexConfig } from "./config.js";
import { Redactor } from "./redact.js";
import { createRunner } from "./runner-factory.js";
import { SnapshotManager } from "./snapshot-manager.js";
import { JsonStore } from "./store.js";
import { TraceRecorder } from "./trace-recorder.js";
import { WorkspaceManager } from "./workspace.js";

const config = loadConfig();
await writeCodexConfig(config);

const store = new JsonStore(path.join(config.dataDirectory, "launchpad.json"));
const workspaces = new WorkspaceManager(config.workspaceRoot);
const runner = createRunner(config);
const redactor = new Redactor([config.arkApiKey, config.authToken]);
const traces = new TraceRecorder(store, redactor);
const snapshots = new SnapshotManager(
  path.join(config.dataDirectory, "snapshots"),
  store,
  redactor,
  traces,
);
const service = new AgentService(
  config,
  store,
  workspaces,
  runner,
  snapshots,
  traces,
);
await service.initialize();

const app = await createApp(config, service);

const shutdown = async (signal: string) => {
  app.log.info({ signal }, "Shutting down");
  await app.close();
  process.exit(0);
};

process.on("SIGTERM", () => void shutdown("SIGTERM"));
process.on("SIGINT", () => void shutdown("SIGINT"));

await app.listen({ host: config.host, port: config.port });
