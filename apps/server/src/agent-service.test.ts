import { appendFile, mkdtemp, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { tmpdir } from "node:os";
import { afterEach, describe, expect, it } from "vitest";
import { AgentService } from "./agent-service.js";
import { loadConfig } from "./config.js";
import { Redactor } from "./redact.js";
import { SnapshotManager } from "./snapshot-manager.js";
import { JsonStore } from "./store.js";
import { TraceRecorder } from "./trace-recorder.js";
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
  const redactor = new Redactor([config.arkApiKey, config.authToken]);
  const traces = new TraceRecorder(store, redactor);
  const service = new AgentService(
    config,
    store,
    new WorkspaceManager(path.join(root, "workspaces")),
    runner,
    new SnapshotManager(
      path.join(root, "data", "snapshots"),
      store,
      redactor,
      traces,
    ),
    traces,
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

describe("Glass Box trace", () => {
  it("correlates a successful run into orchestration, model and file steps", async () => {
    const service = await makeService({
      run: async (request) => {
        await writeFile(path.join(request.workspacePath, "sum.ts"), "export const x = 1;\n");
        return {
          output: "added sum.ts",
          threadId: "thread-trace",
          usage: { inputTokens: 40, outputTokens: 12 },
        };
      },
      cancel: async () => false,
      isAvailable: async () => true,
    });
    const agent = await service.createAgent({ name: "Traced" });
    const { run } = await service.sendMessage(agent.id, "add a sum helper");
    await expect.poll(() => service.getRun(run.id).status).toBe("completed");

    const trace = service.getRunTrace(run.id);
    expect(trace.traceId).toBe(service.getRun(run.id).traceId);
    expect(trace.spans.every((span) => span.runId === run.id)).toBe(true);
    expect(trace.spans.every((span) => span.agentId === agent.id)).toBe(true);
    expect(trace.spans.every((span) => span.traceId === trace.traceId)).toBe(true);

    const types = new Set(trace.spans.map((span) => span.type));
    expect(types).toContain("orchestration");
    expect(types).toContain("model_call");
    expect(types).toContain("file_change");

    const root = trace.spans.find((span) => span.parentSpanId === null);
    expect(root?.name).toBe("Agent run");
    expect(root?.status).toBe("completed");
    expect(root?.durationMs).toBeGreaterThanOrEqual(0);

    const modelCall = trace.spans.find((span) => span.type === "model_call");
    expect(modelCall?.status).toBe("completed");
    expect(modelCall?.usage).toEqual({ inputTokens: 40, outputTokens: 12 });
    expect(modelCall?.parentSpanId).toBe(root?.id);

    const finalSnapshot = trace.spans.find((span) => span.name === "Final snapshot");
    expect(finalSnapshot?.metadata.changedFiles).toBeGreaterThan(0);
  });

  it("identifies the failing step of a failed run", async () => {
    const service = await makeService({
      run: async () => {
        throw new Error("Codex exited with code 1: command not found");
      },
      cancel: async () => false,
      isAvailable: async () => true,
    });
    const agent = await service.createAgent({ name: "Failing" });
    const { run } = await service.sendMessage(agent.id, "run a missing command");
    await expect.poll(() => service.getRun(run.id).status).toBe("failed");

    const trace = service.getRunTrace(run.id);
    const failed = trace.spans.filter((span) => span.status === "failed");
    expect(failed.map((span) => span.type)).toContain("model_call");
    expect(failed.find((span) => span.type === "model_call")?.error).toContain(
      "command not found",
    );
    const root = trace.spans.find((span) => span.parentSpanId === null);
    expect(root?.status).toBe("failed");
    expect(trace.spans.every((span) => span.status !== "running")).toBe(true);
  });

  it("records runtime steps streamed by the runner", async () => {
    const service = await makeService({
      run: async (request) => {
        request.onRuntimeItem?.({
          type: "command_execution",
          status: "completed",
          title: "npm test",
          detail: "2 passing",
          exitCode: 0,
          observedAt: new Date().toISOString(),
        });
        request.onRuntimeItem?.({
          type: "command_execution",
          status: "failed",
          title: "npm run build",
          detail: "tsc error",
          exitCode: 2,
          observedAt: new Date().toISOString(),
        });
        return { output: "ran commands", threadId: "thread-cmd", usage: null };
      },
      cancel: async () => false,
      isAvailable: async () => true,
    });
    const agent = await service.createAgent({ name: "Commands" });
    const { run } = await service.sendMessage(agent.id, "run the test suite");
    await expect.poll(() => service.getRun(run.id).status).toBe("completed");

    const trace = service.getRunTrace(run.id);
    const commands = trace.spans.filter((span) => span.type === "command_execution");
    expect(commands).toHaveLength(2);
    expect(commands[0]?.name).toContain("npm test");
    expect(commands[1]?.status).toBe("failed");
    expect(commands[1]?.error).toContain("code 2");
    const modelCall = trace.spans.find((span) => span.type === "model_call");
    expect(commands.every((span) => span.parentSpanId === modelCall?.id)).toBe(true);
  });

  it("redacts secrets before trace evidence is persisted", async () => {
    const service = await makeService({
      run: async () => {
        throw new Error("request failed with ARK_API_KEY=test-key and Bearer abc123");
      },
      cancel: async () => false,
      isAvailable: async () => true,
    });
    const agent = await service.createAgent({ name: "Secrets" });
    const { run } = await service.sendMessage(agent.id, "leak a secret");
    await expect.poll(() => service.getRun(run.id).status).toBe("failed");

    const serialized = JSON.stringify(service.getRunTrace(run.id));
    expect(serialized).not.toContain("test-key");
    expect(serialized).not.toContain("abc123");
    expect(serialized).toContain("ARK_API_KEY=[REDACTED]");
    expect(serialized).toContain("Bearer [REDACTED]");
  });

  it("shows a rejected checkpoint request as a failed step", async () => {
    const service = await makeService({
      run: async (request) => {
        await appendFile(request.checkpointFilePath ?? "", "not-json\n");
        await new Promise((resolve) => setTimeout(resolve, 700));
        return { output: "done", threadId: "thread", usage: null };
      },
      cancel: async () => false,
      isAvailable: async () => true,
    });
    const agent = await service.createAgent({ name: "Rejected" });
    const { run } = await service.sendMessage(agent.id, "send a bad checkpoint");
    await expect.poll(() => service.getRun(run.id).status).toBe("completed");

    const rejected = service
      .getRunTrace(run.id)
      .spans.find((span) => span.name === "Checkpoint rejected");
    expect(rejected?.status).toBe("failed");
    expect(rejected?.error).toBe("Checkpoint request was not valid JSON");
  });

  it("captures checkpoints written just before the run ends", async () => {
    const service = await makeService({
      run: async (request) => {
        await writeFile(path.join(request.workspacePath, "late.ts"), "export const late = 1;\n");
        await appendFile(
          request.checkpointFilePath ?? "",
          JSON.stringify({ label: "late checkpoint" }) + "\n",
        );
        return { output: "done", threadId: "thread", usage: null };
      },
      cancel: async () => false,
      isAvailable: async () => true,
    });
    const agent = await service.createAgent({ name: "Late" });
    const { run } = await service.sendMessage(agent.id, "checkpoint at the end");
    await expect.poll(() => service.getRun(run.id).status).toBe("completed");

    expect(
      service.getSnapshots(agent.id).find((snapshot) => snapshot.kind === "checkpoint")
        ?.label,
    ).toBe("late checkpoint");
  });
});
