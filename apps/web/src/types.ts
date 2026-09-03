export type AgentStatus = "ready" | "busy" | "stopped" | "error";
export type RunStatus = "queued" | "running" | "completed" | "failed" | "cancelled";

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

export type PolicyEffect = "allow" | "deny";
export type PolicySeverity = "info" | "low" | "medium" | "high";

export type PolicyLayer = "pattern" | "semantic" | "runtime";
export type SemanticStatus = "skipped" | "checked" | "unavailable" | "disabled";

export interface PolicyDecision {
  id: string;
  effect: PolicyEffect;
  ruleId: string;
  severity: PolicySeverity;
  reason: string;
  evidence: string[];
  evaluatedAt: string;
  layer: PolicyLayer;
  semanticStatus: SemanticStatus;
  latencyMs?: number;
}

export type OwaspLlmId = "LLM01" | "LLM02" | "LLM05" | "LLM06" | "LLM10";

export interface PolicyRuleSummary {
  id: string;
  effect: PolicyEffect;
  severity: PolicySeverity;
  description: string;
  patternCount: number;
  layer: PolicyLayer;
  owasp?: OwaspLlmId[];
}

export type TraceEventType =
  | "run.queued"
  | "policy.evaluated"
  | "policy.denied"
  | "runner.started"
  | "runner.completed"
  | "runner.failed"
  | "runtime.blocked";

export interface TraceEvent {
  id: string;
  runId: string;
  agentId: string;
  type: TraceEventType;
  message: string;
  metadata: Record<string, string | number | boolean | null>;
  createdAt: string;
}

export interface AuditRecord {
  runId: string;
  agentId: string;
  status: RunStatus;
  prompt: string;
  policyDecision: PolicyDecision | null;
  runtimeActions?: RuntimeAction[];
  traceEvents: TraceEvent[];
}

export interface RuntimeAction {
  id: string;
  command: string;
  decision: "allowed" | "blocked" | "sandbox-declined";
  ruleId: string | null;
  evidence: string | null;
  at: string;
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
  policyDecision: PolicyDecision | null;
  runtimeActions?: RuntimeAction[];
  traceEvents: TraceEvent[];
  createdAt: string;
}

export interface SystemInfo {
  arkConfigured: boolean;
  arkBaseUrl: string;
  arkModel: string | null;
  codexAvailable: boolean;
  codexSandboxMode: string;
  semanticLayerEnabled: boolean;
  policyModel: string | null;
  runtimeProvider: "local-process" | "container";
  containerEngine: string | null;
  runtime: string;
}

export interface AuditEntry {
  seq: number;
  actor: string;
  tool: string;
  resource: string;
  decision: "ALLOW" | "DENY";
  reason: string;
  taint: string[];
  parent: string | null;
  prevDigest: string;
  digest: string;
}
