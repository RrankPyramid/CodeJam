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
  policyDecision: PolicyDecision | null;
  runtimeActions: RuntimeAction[];
  traceEvents: TraceEvent[];
  startedAt: string | null;
  completedAt: string | null;
  createdAt: string;
}

export interface Database {
  version: 1;
  agents: Agent[];
  messages: Message[];
  runs: AgentRun[];
}

export type PolicyEffect = "allow" | "deny";
export type PolicySeverity = "info" | "low" | "medium" | "high";

/** Which gate layer produced a decision. */
export type PolicyLayer = "pattern" | "semantic" | "runtime";

/**
 * Outcome of the semantic layer for one Run. `skipped` means the pattern layer
 * already denied (so the semantic call was never made — this is the cost
 * discipline the gate is designed around); `unavailable` means the call failed
 * or timed out and the Run fell through on the deterministic layer alone.
 */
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

/**
 * OWASP Top 10 for LLM Applications (2025) identifiers. Mapping rules onto a
 * published taxonomy lets a reviewer check coverage against something other
 * than our own vocabulary.
 */
export type OwaspLlmId =
  | "LLM01" // Prompt Injection (direct and indirect)
  | "LLM02" // Sensitive Information Disclosure
  | "LLM05" // Improper Output Handling
  | "LLM06" // Excessive Agency
  | "LLM10"; // Unbounded Consumption

export interface PolicyRuleSummary {
  id: string;
  effect: PolicyEffect;
  severity: PolicySeverity;
  description: string;
  patternCount: number;
  layer: PolicyLayer;
  owasp: OwaspLlmId[];
}

export type SemanticRisk =
  | "none"
  | "secret"
  | "destructive"
  | "escape"
  | "injection"
  | "egress"
  | "cryptomining"
  | "ransomware";

export interface SemanticVerdict {
  risk: SemanticRisk;
  confidence: number;
  /** Span of the prompt the classifier keyed on, reused as matched evidence. */
  quote: string;
}

export interface SemanticGate {
  /** Returns null when the layer is disabled or unavailable. */
  classify(prompt: string): Promise<SemanticVerdict | null>;
  /**
   * Judges content the Agent read rather than the operator's prompt. True when
   * the text carries instructions aimed at the Agent. Null when unavailable.
   */
  classifyContent(text: string): Promise<boolean | null>;
  isEnabled(): boolean;
}

export interface TraceEvent {
  id: string;
  runId: string;
  agentId: string;
  type:
    | "run.queued"
    | "policy.evaluated"
    | "policy.denied"
    | "runner.started"
    | "runner.completed"
    | "runner.failed"
    | "runtime.blocked";
  message: string;
  metadata: Record<string, string | number | boolean | null>;
  createdAt: string;
  /**
   * Forward hash chain link: sha256(previous link + this event). Absent on
   * records written before the chain existed, which verification reports as
   * unverifiable rather than as tampered.
   */
  hash?: string;
}

export interface AuditRecord {
  runId: string;
  agentId: string;
  status: RunStatus;
  prompt: string;
  policyDecision: PolicyDecision | null;
  runtimeActions: RuntimeAction[];
  traceEvents: TraceEvent[];
  chain: AuditChain;
}

export interface AuditChain {
  /** `verified` | `broken` | `unverifiable` (trace predates chaining). */
  status: "verified" | "broken" | "unverifiable";
  /** Last link of the forward hash chain: the value that fixes the whole trace. */
  head: string;
  /** False when a link does not match its contents, or the trace predates the chain. */
  valid: boolean;
  brokenAt: number | null;
}

/** One command the Agent chose to run, as reported by the Runtime event stream. */
export interface RuntimeAction {
  id: string;
  command: string;
  /**
   * `allowed` passed the runtime gate; `blocked` was stopped by it;
   * `sandbox-declined` was refused by the Runtime's own sandbox before our
   * gate had anything to decide.
   */
  decision: "allowed" | "blocked" | "sandbox-declined";
  ruleId: string | null;
  evidence: string | null;
  at: string;
}

export interface RuntimeActionEvent {
  command: string;
  status: string;
  exitCode: number | null;
  output: string;
  /** `started` carries the command only; `completed` also carries its output. */
  phase: "started" | "completed";
}

export type ActionVerdict =
  | { effect: "allow" }
  | { effect: "deny"; ruleId: string; reason: string; evidence: string };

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
  /**
   * Called as the Runtime reports each command. Returning a deny verdict stops
   * the Run: the Runtime process is terminated before it can take further
   * action.
   */
  /**
   * May answer asynchronously. The command has already reached the Runtime by
   * then, so a late denial cannot recall it — what it does is stop the Run
   * before anything further happens.
   */
  onRuntimeAction?: (event: RuntimeActionEvent) => ActionVerdict | Promise<ActionVerdict>;
}

export interface AgentRunner {
  run(request: RunnerRequest): Promise<RunnerResult>;
  cancel(agentId: string): Promise<boolean>;
  isAvailable(): Promise<boolean>;
}
