export type AgentStatus = "ready" | "busy" | "stopped" | "error";
export type RunStatus = "queued" | "running" | "completed" | "failed" | "cancelled";
export type MessageRole = "user" | "assistant";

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
  role: MessageRole;
  content: string;
  createdAt: string;
}

export interface RunUsage {
  inputTokens?: number;
  cachedInputTokens?: number;
  outputTokens?: number;
}

export interface AgentRun {
  id: string;
  agentId: string;
  status: RunStatus;
  prompt: string;
  output: string | null;
  error: string | null;
  usage: RunUsage | null;
  startedAt: string | null;
  completedAt: string | null;
  createdAt: string;
}

export type SnapshotKind = "pre_run" | "checkpoint" | "final" | "rollback" | "fork";

export interface SnapshotDiffSummary {
  changedFiles: number;
  additions: number;
  deletions: number;
  noFileChanges: boolean;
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

export interface AgentSnapshot {
  id: string;
  agentId: string;
  runId: string | null;
  parentSnapshotId: string | null;
  branchId: string;
  kind: SnapshotKind;
  label: string;
  reason: string | null;
  workspaceRef: string;
  codexThreadId: string | null;
  prompt: string | null;
  modelVisibleSummary: string | null;
  traceSpanId: string | null;
  diffSummary: SnapshotDiffSummary;
  createdAt: string;
}

export interface SnapshotEvent {
  id: string;
  agentId: string;
  runId: string | null;
  snapshotId: string | null;
  type: "checkpoint_created" | "checkpoint_rejected" | "rollback" | "fork";
  message: string;
  createdAt: string;
}

export interface Database {
  version: 1;
  agents: Agent[];
  messages: Message[];
  runs: AgentRun[];
  snapshots: AgentSnapshot[];
  snapshotEvents: SnapshotEvent[];
}

export interface CreateAgentInput {
  name: string;
  description?: string | undefined;
  instructions?: string | undefined;
}

export interface UpdateAgentInput {
  name?: string | undefined;
  description?: string | undefined;
  instructions?: string | undefined;
}

export interface RunnerResult {
  output: string;
  threadId: string | null;
  usage: RunUsage | null;
}

export interface RunnerRequest {
  agentId: string;
  workspacePath: string;
  prompt: string;
  threadId: string | null;
  checkpointFilePath?: string | undefined;
}

export interface AgentRunner {
  run(request: RunnerRequest): Promise<RunnerResult>;
  cancel(agentId: string): Promise<boolean>;
  isAvailable(): Promise<boolean>;
}
