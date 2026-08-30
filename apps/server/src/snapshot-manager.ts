import { createHash, randomUUID } from "node:crypto";
import type { Dirent } from "node:fs";
import {
  copyFile,
  mkdir,
  readdir,
  readFile,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import path from "node:path";
import { HttpError } from "./errors.js";
import type { Redactor } from "./redact.js";
import { snapshotPointPhrase, summarizePrompt } from "./snapshot-labels.js";
import { JsonStore } from "./store.js";
import type { SpanContext, TraceRecorder } from "./trace-recorder.js";
import type {
  Agent,
  AgentSnapshot,
  RunUsage,
  SnapshotDiff,
  SnapshotDiffFile,
  SnapshotDiffSummary,
  SnapshotEvent,
  SnapshotKind,
} from "./types.js";

const now = () => new Date().toISOString();
const maxCheckpointLabelLength = 100;
const maxCheckpointReasonLength = 500;
const maxCheckpointsPerRun = 12;

interface FileRecord {
  hash: string;
  content: string;
}

interface SnapshotInput {
  agentId: string;
  runId: string | null;
  workspacePath: string;
  kind: SnapshotKind;
  label: string;
  reason?: string | null;
  codexThreadId: string | null;
  prompt: string | null;
  modelVisibleSummary?: string | null;
  traceSpanId?: string | null;
  usage?: RunUsage | null;
  parentSnapshotId?: string | null;
  branchId?: string | null;
}

interface CheckpointWatcherInput {
  agentId: string;
  runId: string;
  workspacePath: string;
  checkpointFilePath: string;
  codexThreadId: string | null;
  prompt: string;
  trace?: SpanContext & { parentSpanId: string | null };
}

export class SnapshotManager {
  constructor(
    private readonly snapshotRoot: string,
    private readonly store: JsonStore,
    private readonly redactor: Redactor,
    private readonly trace?: TraceRecorder,
  ) {}

  async initialize(): Promise<void> {
    await mkdir(this.snapshotRoot, { recursive: true });
  }

  async prepareCheckpointChannel(workspacePath: string): Promise<string> {
    const harnessDirectory = path.join(workspacePath, ".harness");
    await mkdir(harnessDirectory, { recursive: true });
    const checkpointFilePath = path.join(harnessDirectory, "checkpoints.jsonl");
    await writeFile(checkpointFilePath, "", { encoding: "utf8", mode: 0o600 });
    return checkpointFilePath;
  }

  listAgentSnapshots(agentId: string): AgentSnapshot[] {
    return this.store
      .snapshot()
      .snapshots.filter((snapshot) => snapshot.agentId === agentId)
      .sort((left, right) => left.createdAt.localeCompare(right.createdAt));
  }

  getSnapshot(snapshotId: string): AgentSnapshot {
    const snapshot = this.store
      .snapshot()
      .snapshots.find((item) => item.id === snapshotId);
    if (!snapshot) throw new HttpError(404, "Snapshot not found");
    return snapshot;
  }

  async beginRun(input: {
    agent: Agent;
    runId: string;
    prompt: string;
    traceSpanId?: string | null;
  }): Promise<AgentSnapshot> {
    return this.createSnapshot({
      agentId: input.agent.id,
      runId: input.runId,
      workspacePath: input.agent.workspacePath,
      kind: "pre_run",
      label: "Before: " + summarizePrompt(input.prompt),
      reason: "Workspace as it was before this task started.",
      codexThreadId: input.agent.codexThreadId,
      prompt: input.prompt,
      traceSpanId: input.traceSpanId ?? null,
    });
  }

  async createCheckpoint(input: {
    agentId: string;
    runId: string;
    workspacePath: string;
    label: string;
    reason?: string | null;
    codexThreadId: string | null;
    prompt: string;
    traceSpanId?: string | null;
  }): Promise<AgentSnapshot> {
    const validation = this.validateCheckpoint(input.label, input.reason ?? null);
    if (!validation.valid) {
      await this.recordEvent({
        agentId: input.agentId,
        runId: input.runId,
        snapshotId: null,
        type: "checkpoint_rejected",
        message: validation.message,
      });
      throw new HttpError(400, validation.message);
    }

    const existingForRun = this.store
      .snapshot()
      .snapshots.filter(
        (snapshot) =>
          snapshot.runId === input.runId && snapshot.kind === "checkpoint",
      );
    if (existingForRun.length >= maxCheckpointsPerRun) {
      const message = "Checkpoint limit reached for this run";
      await this.recordEvent({
        agentId: input.agentId,
        runId: input.runId,
        snapshotId: null,
        type: "checkpoint_rejected",
        message,
      });
      throw new HttpError(429, message);
    }

    const snapshot = await this.createSnapshot({
      ...input,
      kind: "checkpoint",
      label: this.redact(input.label.trim()),
      reason: input.reason ? this.redact(input.reason.trim()) : null,
    });
    await this.recordEvent({
      agentId: input.agentId,
      runId: input.runId,
      snapshotId: snapshot.id,
      type: "checkpoint_created",
      message: "Checkpoint created: " + snapshot.label,
    });
    return snapshot;
  }

  async finalizeRun(input: {
    agentId: string;
    runId: string;
    workspacePath: string;
    label: string;
    reason?: string | null;
    codexThreadId: string | null;
    prompt: string;
    modelVisibleSummary?: string | null;
    usage?: RunUsage | null;
    traceSpanId?: string | null;
  }): Promise<AgentSnapshot> {
    return this.createSnapshot({
      ...input,
      kind: "final",
      reason: input.reason ? this.redact(input.reason) : null,
    });
  }

  async rollbackTo(snapshotId: string, agent: Agent): Promise<AgentSnapshot> {
    const target = this.getSnapshot(snapshotId);
    if (target.agentId !== agent.id) {
      throw new HttpError(404, "Snapshot not found for this Agent");
    }
    await this.restoreWorkspace(agent.workspacePath, this.snapshotPath(target));
    const rollback = await this.createSnapshot({
      agentId: agent.id,
      runId: null,
      workspacePath: agent.workspacePath,
      kind: "rollback",
      label: "Rolled back to " + snapshotPointPhrase(target),
      reason: "You restored the workspace to " + snapshotPointPhrase(target) + ".",
      codexThreadId: target.codexThreadId,
      prompt: target.prompt,
      modelVisibleSummary: target.modelVisibleSummary,
      parentSnapshotId: target.id,
      branchId: target.branchId,
    });
    await this.recordEvent({
      agentId: agent.id,
      runId: null,
      snapshotId: rollback.id,
      type: "rollback",
      message: "Rolled back to snapshot " + target.id,
    });
    return rollback;
  }

  async forkFrom(snapshotId: string, agent: Agent): Promise<AgentSnapshot> {
    const target = this.getSnapshot(snapshotId);
    if (target.agentId !== agent.id) {
      throw new HttpError(404, "Snapshot not found for this Agent");
    }
    await this.restoreWorkspace(agent.workspacePath, this.snapshotPath(target));
    const fork = await this.createSnapshot({
      agentId: agent.id,
      runId: null,
      workspacePath: agent.workspacePath,
      kind: "fork",
      label: "Forked from " + snapshotPointPhrase(target),
      reason: "You started a new timeline from " + snapshotPointPhrase(target) + ".",
      codexThreadId: target.codexThreadId,
      prompt: target.prompt,
      modelVisibleSummary: target.modelVisibleSummary,
      parentSnapshotId: target.id,
      branchId: randomUUID(),
    });
    await this.recordEvent({
      agentId: agent.id,
      runId: null,
      snapshotId: fork.id,
      type: "fork",
      message: "Forked from snapshot " + target.id,
    });
    return fork;
  }

  async diff(snapshotId: string): Promise<SnapshotDiff> {
    const snapshot = this.getSnapshot(snapshotId);
    const parent = snapshot.parentSnapshotId
      ? this.getSnapshot(snapshot.parentSnapshotId)
      : null;
    const files = await this.diffDirectories(
      parent ? this.snapshotPath(parent) : null,
      this.snapshotPath(snapshot),
    );
    return {
      fromSnapshotId: parent?.id ?? null,
      toSnapshotId: snapshot.id,
      files,
      summary: summarizeDiff(files),
    };
  }

  watchCheckpointFile(input: CheckpointWatcherInput): { stop: () => Promise<void> } {
    let stopped = false;
    let offset = 0;
    let processing = Promise.resolve();

    const tick = (final = false) => {
      processing = processing
        .then(async () => {
          if (stopped && !final) return;
          let raw = "";
          try {
            raw = await readFile(input.checkpointFilePath, "utf8");
          } catch {
            return;
          }
          if (raw.length <= offset) return;
          const nextChunk = raw.slice(offset);
          offset = raw.length;
          for (const line of nextChunk.split(/\r?\n/)) {
            if (!line.trim()) continue;
            await this.handleCheckpointLine(input, line);
          }
        })
        .catch(() => undefined);
    };

    const interval = setInterval(tick, 500);
    interval.unref();
    tick();

    return {
      stop: async () => {
        stopped = true;
        clearInterval(interval);
        // Final drain: checkpoints written since the last poll would otherwise
        // be lost, because the run ends well inside the polling interval.
        tick(true);
        await processing;
      },
    };
  }

  private async handleCheckpointLine(
    input: CheckpointWatcherInput,
    line: string,
  ): Promise<void> {
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      await this.rejectCheckpoint(input, "Checkpoint request was not valid JSON");
      return;
    }
    if (!parsed || typeof parsed !== "object") {
      await this.rejectCheckpoint(input, "Checkpoint request must be an object");
      return;
    }
    const request = parsed as Record<string, unknown>;
    const span = input.trace
      ? await this.trace?.startSpan({
          ...input.trace,
          type: "file_change",
          name: "Agent checkpoint",
        })
      : undefined;
    try {
      const snapshot = await this.createCheckpoint({
        agentId: input.agentId,
        runId: input.runId,
        workspacePath: input.workspacePath,
        label: typeof request.label === "string" ? request.label : "",
        reason: typeof request.reason === "string" ? request.reason : null,
        codexThreadId: input.codexThreadId,
        prompt: input.prompt,
        traceSpanId: span?.id ?? null,
      });
      if (span) {
        await this.trace?.endSpan(span.id, {
          status: "completed",
          metadata: {
            checkpointLabel: snapshot.label,
            snapshotId: snapshot.id,
            ...snapshot.diffSummary,
          },
        });
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      if (span) {
        await this.trace?.endSpan(span.id, { status: "failed", error: message });
      }
    }
  }

  /**
   * Records a malformed checkpoint request as both audit evidence and a failed
   * span, so the trace UI can show the rejection without a separate log page.
   */
  private async rejectCheckpoint(
    input: CheckpointWatcherInput,
    message: string,
  ): Promise<void> {
    await this.recordEvent({
      agentId: input.agentId,
      runId: input.runId,
      snapshotId: null,
      type: "checkpoint_rejected",
      message,
    });
    if (!input.trace) return;
    await this.trace?.recordSpan({
      ...input.trace,
      type: "file_change",
      name: "Checkpoint rejected",
      status: "failed",
      error: message,
    });
  }

  private async createSnapshot(input: SnapshotInput): Promise<AgentSnapshot> {
    const id = randomUUID();
    const snapshotPath = path.join(this.snapshotRoot, id);
    const latest = input.parentSnapshotId
      ? this.getSnapshot(input.parentSnapshotId)
      : this.latestSnapshot(input.agentId);
    const files = await this.diffDirectories(
      latest ? this.snapshotPath(latest) : null,
      input.workspacePath,
    );
    await copyDirectory(input.workspacePath, snapshotPath);
    const snapshot: AgentSnapshot = {
      id,
      agentId: input.agentId,
      runId: input.runId,
      parentSnapshotId: latest?.id ?? input.parentSnapshotId ?? null,
      branchId: input.branchId ?? latest?.branchId ?? randomUUID(),
      kind: input.kind,
      label: this.redact(input.label),
      reason: input.reason ? this.redact(input.reason) : null,
      workspaceRef: id,
      codexThreadId: input.codexThreadId,
      prompt: input.prompt ? this.redact(input.prompt) : null,
      modelVisibleSummary: input.modelVisibleSummary
        ? this.redact(input.modelVisibleSummary)
        : null,
      traceSpanId: input.traceSpanId ?? null,
      diffSummary: summarizeDiff(files),
      createdAt: now(),
    };
    await this.store.mutate((database) => {
      database.snapshots.push(snapshot);
    });
    return snapshot;
  }

  private latestSnapshot(agentId: string): AgentSnapshot | null {
    return (
      this.store
        .snapshot()
        .snapshots.filter((snapshot) => snapshot.agentId === agentId)
        .sort((left, right) => right.createdAt.localeCompare(left.createdAt))[0] ??
      null
    );
  }

  private snapshotPath(snapshot: AgentSnapshot): string {
    return path.join(this.snapshotRoot, snapshot.workspaceRef);
  }

  private async restoreWorkspace(
    workspacePath: string,
    snapshotPath: string,
  ): Promise<void> {
    await mkdir(workspacePath, { recursive: true });
    for (const entry of await readdir(workspacePath, { withFileTypes: true })) {
      if (shouldExclude(entry.name)) continue;
      await rm(path.join(workspacePath, entry.name), {
        recursive: true,
        force: true,
      });
    }
    await copyDirectory(snapshotPath, workspacePath);
  }

  private async diffDirectories(
    fromPath: string | null,
    toPath: string,
  ): Promise<SnapshotDiffFile[]> {
    const [fromFiles, toFiles] = await Promise.all([
      fromPath ? readFileRecords(fromPath) : Promise.resolve(new Map<string, FileRecord>()),
      readFileRecords(toPath),
    ]);
    const paths = new Set([...fromFiles.keys(), ...toFiles.keys()]);
    const files: SnapshotDiffFile[] = [];
    for (const filePath of [...paths].sort()) {
      const before = fromFiles.get(filePath);
      const after = toFiles.get(filePath);
      if (before?.hash === after?.hash) continue;
      const counts = lineCounts(before?.content ?? "", after?.content ?? "");
      files.push({
        path: filePath,
        status: before ? (after ? "modified" : "deleted") : "added",
        additions: counts.additions,
        deletions: counts.deletions,
      });
    }
    return files;
  }

  private validateCheckpoint(
    label: string,
    reason: string | null,
  ): { valid: true } | { valid: false; message: string } {
    if (!label.trim()) return { valid: false, message: "Checkpoint label is required" };
    if (label.length > maxCheckpointLabelLength) {
      return { valid: false, message: "Checkpoint label is too long" };
    }
    if (reason && reason.length > maxCheckpointReasonLength) {
      return { valid: false, message: "Checkpoint reason is too long" };
    }
    return { valid: true };
  }

  private redact(value: string): string {
    return this.redactor.text(value);
  }

  private async recordEvent(
    input: Omit<SnapshotEvent, "id" | "createdAt">,
  ): Promise<void> {
    const event: SnapshotEvent = {
      ...input,
      message: this.redact(input.message),
      id: randomUUID(),
      createdAt: now(),
    };
    await this.store.mutate((database) => {
      database.snapshotEvents.push(event);
    });
  }
}

async function copyDirectory(source: string, destination: string): Promise<void> {
  await mkdir(destination, { recursive: true });
  for (const entry of await readdir(source, { withFileTypes: true })) {
    if (shouldExclude(entry.name)) continue;
    const sourcePath = path.join(source, entry.name);
    const destinationPath = path.join(destination, entry.name);
    if (entry.isDirectory()) {
      await copyDirectory(sourcePath, destinationPath);
    } else if (entry.isFile()) {
      await mkdir(path.dirname(destinationPath), { recursive: true });
      await copyFile(sourcePath, destinationPath);
    }
  }
}

async function readFileRecords(root: string): Promise<Map<string, FileRecord>> {
  const records = new Map<string, FileRecord>();
  await collectFileRecords(root, root, records);
  return records;
}

async function collectFileRecords(
  root: string,
  current: string,
  records: Map<string, FileRecord>,
): Promise<void> {
  let entries: Dirent[];
  try {
    entries = await readdir(current, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (shouldExclude(entry.name)) continue;
    const fullPath = path.join(current, entry.name);
    if (entry.isDirectory()) {
      await collectFileRecords(root, fullPath, records);
      continue;
    }
    if (!entry.isFile()) continue;
    const info = await stat(fullPath);
    if (info.size > 512_000) continue;
    const content = await readFile(fullPath, "utf8").catch(() => "");
    const relative = path.relative(root, fullPath).replace(/\\/g, "/");
    records.set(relative, {
      content,
      hash: createHash("sha256").update(content).digest("hex"),
    });
  }
}

function summarizeDiff(files: SnapshotDiffFile[]): SnapshotDiffSummary {
  return {
    changedFiles: files.length,
    additions: files.reduce((total, file) => total + file.additions, 0),
    deletions: files.reduce((total, file) => total + file.deletions, 0),
    noFileChanges: files.length === 0,
  };
}

function lineCounts(before: string, after: string): { additions: number; deletions: number } {
  const beforeLines = before ? before.split(/\r?\n/) : [];
  const afterLines = after ? after.split(/\r?\n/) : [];
  if (!before) return { additions: afterLines.filter(Boolean).length, deletions: 0 };
  if (!after) return { additions: 0, deletions: beforeLines.filter(Boolean).length };
  if (before !== after && beforeLines.length === afterLines.length) {
    return { additions: 1, deletions: 1 };
  }
  return {
    additions: Math.max(0, afterLines.length - beforeLines.length),
    deletions: Math.max(0, beforeLines.length - afterLines.length),
  };
}

function shouldExclude(name: string): boolean {
  return (
    name === ".codex" ||
    name === ".git" ||
    name === ".harness" ||
    name === "node_modules" ||
    name === "dist" ||
    name === ".env" ||
    name.endsWith(".log")
  );
}
