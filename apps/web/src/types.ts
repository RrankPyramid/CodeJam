export type AgentStatus = "ready" | "busy" | "stopped" | "error";
export type RunStatus = "queued" | "running" | "completed" | "failed" | "cancelled";
export type SnapshotKind = "pre_run" | "checkpoint" | "final" | "rollback" | "fork";

export interface Agent {
  id: string;
  name: string;
  description: string;
  instructions: string;
  status: AgentStatus;
  workspacePath: string;
  codexThreadId: string | null;
  lastError: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface Message {
  id: string;
  agentId: string;
  runId: string;
  role: "user" | "assistant";
  content: string;
  createdAt: string;
}

export interface AgentRun {
  id: string;
  agentId: string;
  status: RunStatus;
  prompt: string;
  output: string | null;
  error: string | null;
  usage: {
    inputTokens?: number;
    cachedInputTokens?: number;
    outputTokens?: number;
  } | null;
  createdAt: string;
}

export interface SnapshotDiffSummary {
  changedFiles: number;
  additions: number;
  deletions: number;
  noFileChanges: boolean;
}

export interface AgentSnapshot {
  id: string;
  agentId: string;
  runId: string | null;
  parentSnapshotId: string | null;
  branchId: string;
  kind: SnapshotKind;
  label: string;
  reason: string | null;
  codexThreadId: string | null;
  prompt: string | null;
  modelVisibleSummary: string | null;
  traceSpanId: string | null;
  diffSummary: SnapshotDiffSummary;
  createdAt: string;
}

export interface SnapshotDiffFile {
  path: string;
  status: "added" | "modified" | "deleted";
  additions: number;
  deletions: number;
}

export interface SnapshotDiff {
  fromSnapshotId: string | null;
  toSnapshotId: string;
  files: SnapshotDiffFile[];
  summary: SnapshotDiffSummary;
}

export interface SystemInfo {
  arkConfigured: boolean;
  arkBaseUrl: string;
  arkModel: string | null;
  codexAvailable: boolean;
  codexSandboxMode: string;
  runtimeProvider: "local-process" | "container";
  containerEngine: string | null;
  runtime: string;
}
