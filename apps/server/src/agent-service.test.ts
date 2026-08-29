import { appendFile, mkdtemp, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { tmpdir } from "node:os";
import { afterEach, describe, expect, it } from "vitest";
import { AgentService } from "./agent-service.js";
import { loadConfig } from "./config.js";
import { SnapshotManager } from "./snapshot-manager.js";
import { JsonStore } from "./store.js";
import type { AgentRunner, RunnerRequest, RunnerResult } from "./types.js";
import { WorkspaceManager } from "./workspace.js";

class FakeRunner implements AgentRunner {
  async run(request: RunnerRequest): Promise<RunnerResult> {
    return {
      output: "Completed: " + request.prompt,
      threadId: request.threadId ?? "fake-thread",
      usage: { inputTokens: 12, outputTokens: 5 },
    };
  }
  async cancel(): Promise<boolean> {
    return false;
  }
  async isAvailable(): Promise<boolean> {
    return true;
  }
}

const temporaryDirectories: string[] = [];

afterEach(async () => {
  const { rm } = await import("node:fs/promises");
  await Promise.all(
    temporaryDirectories.splice(0).map((directory) =>
      rm(directory, { recursive: true, force: true }),
    ),
  );
});

async function makeService(runner: AgentRunner = new FakeRunner()): Promise<AgentService> {
  const root = await mkdtemp(path.join(tmpdir(), "launchpad-test-"));
  temporaryDirectories.push(root);
  const config = loadConfig({
    NODE_ENV: "test",
    APP_DATA_DIR: path.join(root, "data"),
    AGENT_WORKSPACE_ROOT: path.join(root, "workspaces"),
    CODEX_HOME: path.join(root, "codex"),
    ARK_API_KEY: "test-key",
    ARK_MODEL: "ep-test",
  });
  const store = new JsonStore(path.join(root, "data", "db.json"));
  const service = new AgentService(
    config,
    store,
    new WorkspaceManager(path.join(root, "workspaces")),
    runner,
    new SnapshotManager(
      path.join(root, "data", "snapshots"),
      store,
      [config.arkApiKey, config.authToken],
    ),
  );
  await service.initialize();
  return service;
}

describe("Agent lifecycle", () => {
  it("creates, updates, stops, starts and deletes an Agent", async () => {
    const service = await makeService();
    const agent = await service.createAgent({ name: "Builder" });
    expect(service.listAgents()).toHaveLength(1);
    expect((await service.updateAgent(agent.id, { description: "Builds apps" })).description)
      .toBe("Builds apps");
    expect((await service.stopAgent(agent.id)).status).toBe("stopped");
    expect((await service.startAgent(agent.id)).status).toBe("ready");
    await service.deleteAgent(agent.id);
    expect(service.listAgents()).toHaveLength(0);
  });

  it("persists a playground conversation", async () => {
    const service = await makeService();
    const agent = await service.createAgent({ name: "Coder" });
    const { run } = await service.sendMessage(agent.id, "write hello world");
    await expect.poll(() => service.getRun(run.id).status).toBe("completed");
    const messages = service.getMessages(agent.id);
    expect(messages.map((message) => message.role)).toEqual(["user", "assistant"]);
    expect(messages[1]?.content).toContain("write hello world");
    expect(service.getAgent(agent.id).codexThreadId).toBe("fake-thread");
  });

  it("atomically accepts only one concurrent run per Agent", async () => {
    let finish!: (result: RunnerResult) => void;
    const pending = new Promise<RunnerResult>((resolve) => {
      finish = resolve;
    });
    const runner: AgentRunner = {
      run: () => pending,
      cancel: async () => false,
      isAvailable: async () => true,
    };
    const service = await makeService(runner);
    const agent = await service.createAgent({ name: "Concurrent" });
    const attempts = await Promise.allSettled([
      service.sendMessage(agent.id, "first"),
      service.sendMessage(agent.id, "second"),
    ]);

    expect(attempts.filter((attempt) => attempt.status === "fulfilled")).toHaveLength(1);
    const rejected = attempts.find((attempt) => attempt.status === "rejected");
    expect(rejected).toMatchObject({ reason: { statusCode: 409 } });
    expect(service.getMessages(agent.id)).toHaveLength(1);

    finish({ output: "done", threadId: "thread", usage: null });
    const accepted = attempts.find((attempt) => attempt.status === "fulfilled");
    if (accepted?.status === "fulfilled") {
      await expect.poll(() => service.getRun(accepted.value.run.id).status).toBe("completed");
    }
  });

  it("does not let start reset a busy Agent and admit a second run", async () => {
    let finish!: (result: RunnerResult) => void;
    const pending = new Promise<RunnerResult>((resolve) => {
      finish = resolve;
    });
    const service = await makeService({
      run: () => pending,
      cancel: async () => false,
      isAvailable: async () => true,
    });
    const agent = await service.createAgent({ name: "Busy" });
    const { run } = await service.sendMessage(agent.id, "first");

    await expect(service.startAgent(agent.id)).rejects.toMatchObject({ statusCode: 409 });
    await expect(service.sendMessage(agent.id, "second")).rejects.toMatchObject({
      statusCode: 409,
    });

    finish({ output: "done", threadId: "thread", usage: null });
    await expect.poll(() => service.getRun(run.id).status).toBe("completed");
  });

  it("creates pre-run and final snapshots around a run", async () => {
    const service = await makeService({
      run: async (request) => {
        await writeFile(path.join(request.workspacePath, "result.txt"), "done\n");
        return { output: "created result", threadId: "thread-1", usage: null };
      },
      cancel: async () => false,
      isAvailable: async () => true,
    });
    const agent = await service.createAgent({ name: "Snapshots" });
    const { run } = await service.sendMessage(agent.id, "create a result");

    await expect.poll(() => service.getRun(run.id).status).toBe("completed");
    const snapshots = service.getSnapshots(agent.id);
    expect(snapshots.map((snapshot) => snapshot.kind)).toEqual(["pre_run", "final"]);
    expect(snapshots[1]?.diffSummary.changedFiles).toBeGreaterThan(0);
    expect(snapshots[1]?.codexThreadId).toBe("thread-1");
  });

  it("accepts agent-requested mid-run checkpoints through the harness channel", async () => {
    const service = await makeService({
      run: async (request) => {
        await writeFile(path.join(request.workspacePath, "api.ts"), "export const ok = true;\n");
        await appendFile(
          request.checkpointFilePath ?? "",
          JSON.stringify({
            label: "backend complete",
            reason: "API route and service wiring finished",
          }) + "\n",
        );
        await new Promise((resolve) => setTimeout(resolve, 700));
        return { output: "checkpointed", threadId: "thread-2", usage: null };
      },
      cancel: async () => false,
      isAvailable: async () => true,
    });
    const agent = await service.createAgent({ name: "Checkpoint" });
    const { run } = await service.sendMessage(agent.id, "make a checkpoint");

    await expect.poll(() => service.getRun(run.id).status).toBe("completed");
    const snapshots = service.getSnapshots(agent.id);
    expect(snapshots.map((snapshot) => snapshot.kind)).toContain("checkpoint");
    expect(snapshots.find((snapshot) => snapshot.kind === "checkpoint")?.label).toBe(
      "backend complete",
    );
  });

  it("rolls back workspace files and restores the snapshot thread pointer", async () => {
    const service = await makeService({
      run: async (request) => {
        await writeFile(path.join(request.workspacePath, "bad.txt"), "bad change\n");
        return { output: "created bad file", threadId: "thread-after", usage: null };
      },
      cancel: async () => false,
      isAvailable: async () => true,
    });
    const agent = await service.createAgent({ name: "Rollback" });
    const { run } = await service.sendMessage(agent.id, "make a bad change");
    await expect.poll(() => service.getRun(run.id).status).toBe("completed");

    const preRun = service
      .getSnapshots(agent.id)
      .find((snapshot) => snapshot.kind === "pre_run");
    expect(preRun).toBeDefined();
    await service.rollbackToSnapshot(preRun!.id);

    await expect(readFile(path.join(agent.workspacePath, "bad.txt"), "utf8")).rejects.toThrow();
    expect(service.getAgent(agent.id).codexThreadId).toBeNull();
    expect(service.getSnapshots(agent.id).at(-1)?.kind).toBe("rollback");
  });

  it("rejects rollback while an Agent is busy", async () => {
    let finish!: (result: RunnerResult) => void;
    const pending = new Promise<RunnerResult>((resolve) => {
      finish = resolve;
    });
    const service = await makeService({
      run: () => pending,
      cancel: async () => false,
      isAvailable: async () => true,
    });
    const agent = await service.createAgent({ name: "Busy rollback" });
    const { run } = await service.sendMessage(agent.id, "wait");
    await expect.poll(() => service.getSnapshots(agent.id).length).toBeGreaterThan(0);

    const preRun = service.getSnapshots(agent.id)[0];
    await expect(service.rollbackToSnapshot(preRun!.id)).rejects.toMatchObject({
      statusCode: 409,
    });

    finish({ output: "done", threadId: "thread", usage: null });
    await expect.poll(() => service.getRun(run.id).status).toBe("completed");
  });

  it("redacts secrets from checkpoint metadata", async () => {
    const service = await makeService({
      run: async (request) => {
        await appendFile(
          request.checkpointFilePath ?? "",
          JSON.stringify({
            label: "ARK_API_KEY=test-key",
            reason: "Bearer abc123",
          }) + "\n",
        );
        await new Promise((resolve) => setTimeout(resolve, 700));
        return { output: "done", threadId: "thread", usage: null };
      },
      cancel: async () => false,
      isAvailable: async () => true,
    });
    const agent = await service.createAgent({ name: "Redaction" });
    const { run } = await service.sendMessage(agent.id, "redact");
    await expect.poll(() => service.getRun(run.id).status).toBe("completed");

    const checkpoint = service
      .getSnapshots(agent.id)
      .find((snapshot) => snapshot.kind === "checkpoint");
    expect(checkpoint?.label).toBe("ARK_API_KEY=[REDACTED]");
    expect(checkpoint?.reason).toBe("Bearer [REDACTED]");
  });
});
