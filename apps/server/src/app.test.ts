import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { AgentService } from "./agent-service.js";
import { createApp } from "./app.js";
import { loadConfig } from "./config.js";
import { Redactor } from "./redact.js";
import { SnapshotManager } from "./snapshot-manager.js";
import { JsonStore } from "./store.js";
import { TraceRecorder } from "./trace-recorder.js";
import { WorkspaceManager } from "./workspace.js";

const service = {
  listAgents: () => [],
  systemInfo: async () => ({}),
} as unknown as AgentService;

const temporaryDirectories: string[] = [];

afterEach(async () => {
  await Promise.all(
    temporaryDirectories
      .splice(0)
      .map((directory) => rm(directory, { recursive: true, force: true })),
  );
});

async function makeTracedApp() {
  const root = await mkdtemp(path.join(tmpdir(), "launchpad-http-"));
  temporaryDirectories.push(root);
  const config = loadConfig({
    NODE_ENV: "test",
    APP_DATA_DIR: path.join(root, "data"),
    AGENT_WORKSPACE_ROOT: path.join(root, "workspaces"),
    CODEX_HOME: path.join(root, "codex"),
    ARK_API_KEY: "http-test-key",
    ARK_MODEL: "ep-test",
  });
  const store = new JsonStore(path.join(root, "data", "db.json"));
  const redactor = new Redactor([config.arkApiKey]);
  const traces = new TraceRecorder(store, redactor);
  const traced = new AgentService(
    config,
    store,
    new WorkspaceManager(path.join(root, "workspaces")),
    {
      run: async () => ({
        output: "done",
        threadId: "thread-http",
        usage: { inputTokens: 7, outputTokens: 3 },
      }),
      cancel: async () => false,
      isAvailable: async () => true,
    },
    new SnapshotManager(path.join(root, "data", "snapshots"), store, redactor, traces),
    traces,
  );
  await traced.initialize();
  return createApp(config, traced);
}

describe("HTTP boundary", () => {
  it("protects API routes with the configured shared token", async () => {
    const app = await createApp(
      loadConfig({ NODE_ENV: "test", APP_AUTH_TOKEN: "a-strong-test-token" }),
      service,
    );
    const denied = await app.inject({ method: "GET", url: "/api/agents" });
    expect(denied.statusCode).toBe(401);

    const allowed = await app.inject({
      method: "GET",
      url: "/api/agents",
      headers: { authorization: "Bearer a-strong-test-token" },
    });
    expect(allowed.statusCode).toBe(200);
    await app.close();
  });

  it("preserves Fastify client error status codes", async () => {
    const app = await createApp(loadConfig({ NODE_ENV: "test" }), service);
    const malformed = await app.inject({
      method: "POST",
      url: "/api/agents",
      headers: { "content-type": "application/json" },
      payload: "{not-json",
    });
    expect(malformed.statusCode).toBe(400);

    const oversized = await app.inject({
      method: "POST",
      url: "/api/agents",
      headers: { "content-type": "application/json" },
      payload: JSON.stringify({ name: "x".repeat(1_100_000) }),
    });
    expect(oversized.statusCode).toBe(413);
    await app.close();
  });

  it("serves correlated run trace evidence over HTTP", async () => {
    const app = await makeTracedApp();
    const created = await app.inject({
      method: "POST",
      url: "/api/agents",
      payload: { name: "Traced over HTTP" },
    });
    const agentId = created.json().agent.id as string;

    const accepted = await app.inject({
      method: "POST",
      url: "/api/agents/" + agentId + "/messages",
      payload: { content: "write a helper" },
    });
    expect(accepted.statusCode).toBe(202);
    const runId = accepted.json().run.id as string;

    await expect
      .poll(async () => (await app.inject({ url: "/api/runs/" + runId })).json().run.status)
      .toBe("completed");

    const response = await app.inject({ url: "/api/runs/" + runId + "/trace" });
    expect(response.statusCode).toBe(200);
    const { trace } = response.json();
    expect(trace.runId).toBe(runId);
    expect(trace.agentId).toBe(agentId);
    expect(trace.spans.length).toBeGreaterThan(0);
    expect(new Set(trace.spans.map((span: { type: string }) => span.type))).toContain(
      "model_call",
    );

    const filtered = await app.inject({
      url: "/api/runs/" + runId + "/trace?status=failed",
    });
    expect(filtered.json().trace.spans).toEqual([]);

    const missing = await app.inject({
      url: "/api/runs/00000000-0000-4000-8000-000000000000/trace",
    });
    expect(missing.statusCode).toBe(404);
    await app.close();
  });
});
