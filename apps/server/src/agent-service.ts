import { randomUUID } from "node:crypto";
import type { AppConfig } from "./config.js";
import { isArkConfigured } from "./config.js";
import { HttpError, RunCancelledError } from "./errors.js";
import { summarizePrompt } from "./snapshot-labels.js";
import { SnapshotManager } from "./snapshot-manager.js";
import { JsonStore } from "./store.js";
import { TraceRecorder } from "./trace-recorder.js";
import type {
  Agent,
  AgentRun,
  AgentRunner,
  AgentSnapshot,
  CreateAgentInput,
  Message,
  RunTrace,
  RuntimeItem,
  SnapshotDiff,
  UpdateAgentInput,
} from "./types.js";
import { WorkspaceManager } from "./workspace.js";

const now = () => new Date().toISOString();

/** Bounds how many runtime steps one run may contribute to its trace. */
const maxRuntimeSpansPerRun = 120;

export class AgentService {
  private readonly activeExecutions = new Map<string, Promise<void>>();
  private readonly cancellationRequests = new Set<string>();

  constructor(
    private readonly config: AppConfig,
    private readonly store: JsonStore,
    private readonly workspaces: WorkspaceManager,
    private readonly runner: AgentRunner,
    private readonly snapshots: SnapshotManager,
    private readonly traces: TraceRecorder,
  ) {}

  async initialize(): Promise<void> {
    await this.store.initialize();
    await this.workspaces.initialize();
    await this.snapshots.initialize();
    await this.store.mutate((database) => {
      for (const run of database.runs) {
        if (run.status === "queued" || run.status === "running") {
          run.status = "cancelled";
          run.error = "Server restarted while this run was active";
          run.completedAt = now();
        }
      }
      for (const agent of database.agents) {
        if (agent.status === "busy") {
          agent.status = "ready";
          agent.updatedAt = now();
        }
      }
    });
  }

  listAgents(): Agent[] {
    return this.store
      .snapshot()
      .agents.sort((left, right) => right.updatedAt.localeCompare(left.updatedAt));
  }

  getAgent(id: string): Agent {
    const agent = this.store.snapshot().agents.find((item) => item.id === id);
    if (!agent) {
      throw new HttpError(404, "Agent not found");
    }
    return agent;
  }

  async createAgent(input: CreateAgentInput): Promise<Agent> {
    const timestamp = now();
    const id = randomUUID();
    const agent: Agent = {
      id,
      name: input.name.trim(),
      description: input.description?.trim() ?? "",
      instructions: input.instructions?.trim() ?? "",
      status: "ready",
      workspacePath: this.workspaces.workspacePath(id),
      codexThreadId: null,
      lastError: null,
      createdAt: timestamp,
      updatedAt: timestamp,
    };
    await this.workspaces.create(agent);
    await this.store.mutate((database) => database.agents.push(agent));
    return agent;
  }

  async updateAgent(id: string, input: UpdateAgentInput): Promise<Agent> {
    const current = this.getAgent(id);
    if (current.status === "busy") {
      throw new HttpError(409, "Stop the active run before editing this Agent");
    }
    const updated = await this.store.mutate((database) => {
      const agent = database.agents.find((item) => item.id === id);
      if (!agent) {
        throw new HttpError(404, "Agent not found");
      }
      if (agent.status === "busy") {
        throw new HttpError(409, "Stop the active run before editing this Agent");
      }
      if (input.name !== undefined) agent.name = input.name.trim();
      if (input.description !== undefined) agent.description = input.description.trim();
      if (input.instructions !== undefined) agent.instructions = input.instructions.trim();
      agent.lastError = null;
      agent.updatedAt = now();
      return structuredClone(agent);
    });
    await this.workspaces.writeInstructions(updated);
    return updated;
  }

  async deleteAgent(id: string): Promise<{ archivedWorkspace: string }> {
    const agent = this.getAgent(id);
    await this.cancelExecution(id);
    const archivedWorkspace = await this.workspaces.archive(agent);
    await this.store.mutate((database) => {
      database.agents = database.agents.filter((item) => item.id !== id);
      database.messages = database.messages.filter((item) => item.agentId !== id);
      database.runs = database.runs.filter((item) => item.agentId !== id);
    });
    return { archivedWorkspace };
  }

  async startAgent(id: string): Promise<Agent> {
    return this.setStatus(id, "ready");
  }

  async stopAgent(id: string): Promise<Agent> {
    this.getAgent(id);
    await this.cancelExecution(id);
    return this.setStatus(id, "stopped");
  }

  getMessages(agentId: string): Message[] {
    this.getAgent(agentId);
    return this.store
      .snapshot()
      .messages.filter((message) => message.agentId === agentId)
      .sort((left, right) => left.createdAt.localeCompare(right.createdAt));
  }

  getRun(runId: string): AgentRun {
    const run = this.store.snapshot().runs.find((item) => item.id === runId);
    if (!run) {
      throw new HttpError(404, "Run not found");
    }
    return run;
  }

  getRuns(agentId: string): AgentRun[] {
    this.getAgent(agentId);
    return this.store
      .snapshot()
      .runs.filter((run) => run.agentId === agentId)
      .sort((left, right) => right.createdAt.localeCompare(left.createdAt));
  }

  getRunTrace(runId: string): RunTrace {
    return this.traces.getRunTrace(runId);
  }

  getSnapshots(agentId: string): AgentSnapshot[] {
    this.getAgent(agentId);
    return this.snapshots.listAgentSnapshots(agentId).map(publicSnapshot);
  }

  async getSnapshotDiff(snapshotId: string): Promise<SnapshotDiff> {
    return this.snapshots.diff(snapshotId);
  }

  async rollbackToSnapshot(snapshotId: string): Promise<{ snapshot: AgentSnapshot }> {
    const target = this.snapshots.getSnapshot(snapshotId);
    const agent = this.getAgent(target.agentId);
    if (agent.status === "busy") {
      throw new HttpError(409, "Stop the active run before rolling back");
    }
    const snapshot = await this.snapshots.rollbackTo(snapshotId, agent);
    await this.store.mutate((database) => {
      const storedAgent = database.agents.find((item) => item.id === agent.id);
      if (!storedAgent) return;
      storedAgent.codexThreadId = snapshot.codexThreadId;
      storedAgent.lastError = null;
      storedAgent.status = "ready";
      storedAgent.updatedAt = now();
    });
    return { snapshot: publicSnapshot(snapshot) };
  }

  async forkFromSnapshot(snapshotId: string): Promise<{ snapshot: AgentSnapshot }> {
    const target = this.snapshots.getSnapshot(snapshotId);
    const agent = this.getAgent(target.agentId);
    if (agent.status === "busy") {
      throw new HttpError(409, "Stop the active run before forking");
    }
    const snapshot = await this.snapshots.forkFrom(snapshotId, agent);
    await this.store.mutate((database) => {
      const storedAgent = database.agents.find((item) => item.id === agent.id);
      if (!storedAgent) return;
      storedAgent.codexThreadId = snapshot.codexThreadId;
      storedAgent.lastError = null;
      storedAgent.status = "ready";
      storedAgent.updatedAt = now();
    });
    return { snapshot: publicSnapshot(snapshot) };
  }

  async sendMessage(
    agentId: string,
    prompt: string,
  ): Promise<{ run: AgentRun; message: Message }> {
    if (!isArkConfigured(this.config)) {
      throw new HttpError(
        503,
        "Ark is not configured. Set ARK_API_KEY and ARK_MODEL, then restart.",
      );
    }
    const timestamp = now();
    const runId = randomUUID();
    const run: AgentRun = {
      id: runId,
      agentId,
      traceId: randomUUID(),
      status: "queued",
      prompt,
      output: null,
      error: null,
      usage: null,
      startedAt: null,
      completedAt: null,
      createdAt: timestamp,
    };
    const message: Message = {
      id: randomUUID(),
      agentId,
      runId,
      role: "user",
      content: prompt,
      createdAt: timestamp,
    };
    const agentAtStart = await this.store.mutate((database) => {
      const storedAgent = database.agents.find((item) => item.id === agentId);
      if (!storedAgent) {
        throw new HttpError(404, "Agent not found");
      }
      if (storedAgent.status === "stopped") {
        throw new HttpError(409, "Start the Agent before sending a message");
      }
      if (storedAgent.status === "busy") {
        throw new HttpError(409, "This Agent is already running");
      }
      database.runs.push(run);
      database.messages.push(message);
      const snapshot = structuredClone(storedAgent);
      storedAgent.status = "busy";
      storedAgent.lastError = null;
      storedAgent.updatedAt = timestamp;
      return snapshot;
    });
    const execution = this.executeRun(agentAtStart, run);
    this.activeExecutions.set(agentId, execution);
    void execution
      .finally(() => {
        if (this.activeExecutions.get(agentId) === execution) {
          this.activeExecutions.delete(agentId);
        }
      })
      .catch(() => undefined);
    return { run, message };
  }

  async systemInfo(): Promise<Record<string, unknown>> {
    return {
      arkConfigured: isArkConfigured(this.config),
      arkBaseUrl: this.config.arkBaseUrl,
      arkModel: this.config.arkModel || null,
      codexAvailable: await this.runner.isAvailable(),
      codexSandboxMode: this.config.codexSandboxMode,
      runtimeProvider: this.config.runtimeProvider,
      containerEngine:
        this.config.runtimeProvider === "container"
          ? this.config.containerEngine
          : null,
      runtime:
        this.config.runtimeProvider === "container"
          ? "Codex CLI in " + this.config.containerEngine + " Runtime"
          : "Codex CLI in application container",
    };
  }

  private async executeRun(agentAtStart: Agent, run: AgentRun): Promise<void> {
    const context = {
      traceId: run.traceId,
      runId: run.id,
      agentId: agentAtStart.id,
    };
    const rootSpan = await this.traces.startSpan({
      ...context,
      parentSpanId: null,
      type: "orchestration",
      name: "Agent run",
      startedAt: run.createdAt,
      metadata: { agentName: agentAtStart.name, prompt: run.prompt },
    });
    await this.traces.recordSpan({
      ...context,
      parentSpanId: rootSpan.id,
      type: "orchestration",
      name: "Queue run",
      startedAt: run.createdAt,
      status: "completed",
    });

    let checkpointWatcher: { stop: () => Promise<void> } | null = null;
    try {
      const startSpan = await this.traces.startSpan({
        ...context,
        parentSpanId: rootSpan.id,
        type: "file_change",
        name: "Pre-run snapshot",
      });
      const checkpointFilePath = await this.snapshots.prepareCheckpointChannel(
        agentAtStart.workspacePath,
      );
      const preRun = await this.snapshots.beginRun({
        agent: agentAtStart,
        runId: run.id,
        prompt: run.prompt,
        traceSpanId: startSpan.id,
      });
      await this.traces.endSpan(startSpan.id, {
        status: "completed",
        metadata: { snapshotId: preRun.id, ...preRun.diffSummary },
      });

      await this.store.mutate((database) => {
        const storedRun = database.runs.find((item) => item.id === run.id);
        if (storedRun) {
          storedRun.status = "running";
          storedRun.startedAt = now();
        }
      });
      checkpointWatcher = this.snapshots.watchCheckpointFile({
        agentId: agentAtStart.id,
        runId: run.id,
        workspacePath: agentAtStart.workspacePath,
        checkpointFilePath,
        codexThreadId: agentAtStart.codexThreadId,
        prompt: run.prompt,
        trace: { ...context, parentSpanId: rootSpan.id },
      });

      if (this.cancellationRequests.has(agentAtStart.id)) {
        throw new RunCancelledError();
      }

      const modelSpan = await this.traces.startSpan({
        ...context,
        parentSpanId: rootSpan.id,
        type: "model_call",
        name: "Codex turn",
        metadata: {
          model: this.config.arkModel,
          resumedThread: Boolean(agentAtStart.codexThreadId),
          runtime: this.config.runtimeProvider,
        },
      });
      const runtimeSpans = this.runtimeSpanCollector(context, modelSpan.id);

      try {
        const result = await this.runner.run({
          agentId: agentAtStart.id,
          workspacePath: agentAtStart.workspacePath,
          prompt: run.prompt,
          threadId: agentAtStart.codexThreadId,
          checkpointFilePath,
          onRuntimeItem: runtimeSpans.record,
        });
        await runtimeSpans.settled();
        await this.traces.endSpan(modelSpan.id, {
          status: "completed",
          usage: result.usage,
          metadata: { threadId: result.threadId },
        });
        await checkpointWatcher.stop();
        checkpointWatcher = null;

        await this.finalizeSnapshot(context, rootSpan.id, {
          agentId: agentAtStart.id,
          runId: run.id,
          workspacePath: agentAtStart.workspacePath,
          label: "Completed: " + summarizePrompt(run.prompt),
          reason: "The Agent finished this task.",
          codexThreadId: result.threadId,
          prompt: run.prompt,
          modelVisibleSummary: result.output,
          usage: result.usage,
        });

        const persistSpan = await this.traces.startSpan({
          ...context,
          parentSpanId: rootSpan.id,
          type: "orchestration",
          name: "Persist result",
        });
        const completedAt = now();
        // Close the trace before the run reaches a terminal status, so anyone
        // who sees "completed" and fetches the trace never finds open spans.
        await this.traces.endSpan(persistSpan.id, { status: "completed", completedAt });
        await this.traces.endSpan(rootSpan.id, {
          status: "completed",
          usage: result.usage,
          completedAt,
        });
        await this.store.mutate((database) => {
          const storedRun = database.runs.find((item) => item.id === run.id);
          const agent = database.agents.find((item) => item.id === agentAtStart.id);
          if (!storedRun || !agent) return;
          storedRun.status = "completed";
          storedRun.output = result.output;
          storedRun.usage = result.usage;
          storedRun.completedAt = completedAt;
          database.messages.push({
            id: randomUUID(),
            agentId: agent.id,
            runId: run.id,
            role: "assistant",
            content: result.output,
            createdAt: completedAt,
          });
          agent.status = "ready";
          agent.codexThreadId = result.threadId;
          agent.lastError = null;
          agent.updatedAt = completedAt;
        });
      } catch (error) {
        await runtimeSpans.settled();
        const message = error instanceof Error ? error.message : String(error);
        await this.traces.endSpan(modelSpan.id, {
          status: error instanceof RunCancelledError ? "cancelled" : "failed",
          error: message,
        });
        throw error;
      }
    } catch (error) {
      const completedAt = now();
      const cancelled = error instanceof RunCancelledError;
      const message = error instanceof Error ? error.message : String(error);
      await checkpointWatcher?.stop().catch(() => undefined);

      await this.finalizeSnapshot(context, rootSpan.id, {
        agentId: agentAtStart.id,
        runId: run.id,
        workspacePath: agentAtStart.workspacePath,
        label:
          (cancelled ? "Cancelled: " : "Failed: ") + summarizePrompt(run.prompt),
        reason: message,
        codexThreadId: agentAtStart.codexThreadId,
        prompt: run.prompt,
        modelVisibleSummary: message,
        usage: null,
      });

      await this.traces.endSpan(rootSpan.id, {
        status: cancelled ? "cancelled" : "failed",
        error: message,
        completedAt,
      });
      await this.store.mutate((database) => {
        const storedRun = database.runs.find((item) => item.id === run.id);
        const agent = database.agents.find((item) => item.id === agentAtStart.id);
        if (storedRun) {
          storedRun.status = cancelled ? "cancelled" : "failed";
          storedRun.error = message;
          storedRun.completedAt = completedAt;
        }
        if (agent) {
          if (agent.status !== "stopped") {
            agent.status = cancelled ? "ready" : "error";
          }
          agent.lastError = cancelled ? null : message;
          agent.updatedAt = completedAt;
        }
      });
    }
  }

  /**
   * Snapshots the finished workspace. A snapshot failure is recorded as a
   * failed span rather than thrown, so a run always reaches a terminal state
   * and the trace shows why the evidence is missing.
   */
  private async finalizeSnapshot(
    context: { traceId: string; runId: string; agentId: string },
    parentSpanId: string,
    input: Parameters<SnapshotManager["finalizeRun"]>[0],
  ): Promise<void> {
    const span = await this.traces.startSpan({
      ...context,
      parentSpanId,
      type: "file_change",
      name: "Final snapshot",
    });
    try {
      const snapshot = await this.snapshots.finalizeRun({
        ...input,
        traceSpanId: span.id,
      });
      await this.traces.endSpan(span.id, {
        status: "completed",
        metadata: { snapshotId: snapshot.id, ...snapshot.diffSummary },
      });
    } catch (error) {
      await this.traces.endSpan(span.id, {
        status: "failed",
        error: error instanceof Error ? error.message : String(error),
      });
    }
  }

  /**
   * Turns streamed Codex items into child spans. Durations are measured
   * between observed events, which is the best resolution the CLI stream
   * gives us.
   */
  private runtimeSpanCollector(
    context: { traceId: string; runId: string; agentId: string },
    parentSpanId: string,
  ): { record: (item: RuntimeItem) => void; settled: () => Promise<void> } {
    const pending: Promise<unknown>[] = [];
    let previousAt = now();
    let recorded = 0;

    return {
      record: (item: RuntimeItem) => {
        if (recorded >= maxRuntimeSpansPerRun) return;
        recorded += 1;
        const startedAt = previousAt;
        previousAt = item.observedAt;
        const failed = item.exitCode !== null && item.exitCode !== 0;
        // Codex reports non-fatal warnings as `error` items. They are notices,
        // not commands, and the authoritative failure signal stays on the
        // model_call span, so they must not masquerade as executed commands.
        const notice = item.type === "error";
        pending.push(
          this.traces
            .recordSpan({
              ...context,
              parentSpanId,
              type: notice
                ? "runtime_notice"
                : item.type === "file_change"
                  ? "file_change"
                  : "command_execution",
              name: notice
                ? "Runtime notice"
                : item.title
                  ? item.type + ": " + item.title
                  : item.type,
              startedAt,
              completedAt: item.observedAt,
              status: failed ? "failed" : "completed",
              ...(failed
                ? { error: "Command exited with code " + item.exitCode }
                : {}),
              metadata: {
                itemType: item.type,
                ...(item.status === null ? {} : { itemStatus: item.status }),
                ...(item.exitCode === null ? {} : { exitCode: item.exitCode }),
                ...(item.detail === null ? {} : { detail: item.detail }),
              },
            })
            .catch(() => undefined),
        );
      },
      settled: async () => {
        await Promise.all(pending);
      },
    };
  }

  private async setStatus(id: string, status: Agent["status"]): Promise<Agent> {
    return this.store.mutate((database) => {
      const agent = database.agents.find((item) => item.id === id);
      if (!agent) {
        throw new HttpError(404, "Agent not found");
      }
      if (status === "ready" && agent.status === "busy") {
        throw new HttpError(409, "Stop the active run before starting this Agent");
      }
      agent.status = status;
      if (status === "ready") agent.lastError = null;
      agent.updatedAt = now();
      return structuredClone(agent);
    });
  }

  private async cancelExecution(agentId: string): Promise<void> {
    this.cancellationRequests.add(agentId);
    try {
      await this.runner.cancel(agentId);
      const execution = this.activeExecutions.get(agentId);
      if (execution) {
        await execution;
      }
    } finally {
      this.cancellationRequests.delete(agentId);
    }
  }
}

function publicSnapshot(snapshot: AgentSnapshot): AgentSnapshot {
  return {
    ...snapshot,
    workspaceRef: "",
  };
}
