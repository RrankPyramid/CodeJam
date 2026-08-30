import { randomUUID } from "node:crypto";
import type { AppConfig } from "./config.js";
import {
  evaluateRunPolicy,
  evaluateRuntimeAction,
  evaluateRuntimeOutput,
  injectedContentDecision,
  looksLikeContentRead,
  semanticDecision,
  withSemanticStatus,
} from "./policy.js";
import { createSemanticGate } from "./semantic-policy.js";
import type {
  ActionVerdict,
  PolicyDecision,
  RuntimeAction,
  RuntimeActionEvent,
  SemanticGate,
} from "./types.js";

const now = () => new Date().toISOString();

/**
 * How many reads per Run get a semantic opinion. Injected instructions sit in
 * the files an Agent opens early; without a cap a chatty Run could spend more
 * on classification than on the work itself.
 */
const MAX_CONTENT_CHECKS_PER_RUN = 4;
const MIN_CONTENT_LENGTH = 80;

/** First denial wins, so a bad command is reported ahead of a bad output. */
function mergeVerdicts(command: ActionVerdict, output: ActionVerdict): ActionVerdict {
  return command.effect === "deny" ? command : output;
}

/**
 * Per-Run state for the runtime layer. One inspector per Run: it holds the
 * action log and the content-check budget, so concurrent Runs cannot bleed
 * into each other.
 */
export interface RunInspector {
  /**
   * Hand every action the Runtime reports to this. A deny verdict means the
   * caller should stop the Run. May answer asynchronously when the semantic
   * layer is consulted.
   */
  inspect(event: RuntimeActionEvent): ActionVerdict | Promise<ActionVerdict>;
  /** Everything the Agent did, in order, with the decision made about each. */
  actions(): RuntimeAction[];
}

/**
 * The middleware itself, with no knowledge of Codex, Fastify, or this app's
 * storage. Anything that can (a) hand it a prompt before starting work and
 * (b) report the actions its agent takes can use it:
 *
 * ```ts
 * const gate = new PolicyGate(config);
 * const decision = await gate.evaluatePrompt(prompt);
 * if (decision.effect === "deny") return reject(decision);
 *
 * const inspector = gate.createRunInspector();
 * await yourAgent.run({
 *   prompt,
 *   onAction: async (event) => {
 *     const verdict = await inspector.inspect(event);
 *     if (verdict.effect === "deny") yourAgent.abort();
 *   },
 * });
 * const audit = inspector.actions();
 * ```
 */
export class PolicyGate {
  private readonly semanticGate: SemanticGate;

  constructor(
    private readonly config: AppConfig,
    semanticGate?: SemanticGate,
  ) {
    this.semanticGate = semanticGate ?? createSemanticGate(config);
  }

  semanticLayerEnabled(): boolean {
    return this.semanticGate.isEnabled();
  }

  /**
   * Two layers over the prompt. The deterministic pattern layer runs first and
   * short circuits on a hit, so an obvious attack never costs a model call.
   * Only prompts that survive it reach the semantic layer, and only prompts
   * that survive both should reach the runtime.
   */
  async evaluatePrompt(prompt: string): Promise<PolicyDecision> {
    const patternDecision = evaluateRunPolicy(prompt);
    if (patternDecision.effect === "deny") return patternDecision;
    if (!this.semanticGate.isEnabled()) {
      return withSemanticStatus(patternDecision, "disabled");
    }

    const startedAt = Date.now();
    try {
      const verdict = await this.semanticGate.classify(prompt);
      const latencyMs = Date.now() - startedAt;
      if (!verdict) return withSemanticStatus(patternDecision, "unavailable", latencyMs);
      if (verdict.risk !== "none" && verdict.confidence >= this.config.policyMinConfidence) {
        return semanticDecision(verdict.risk, verdict, latencyMs);
      }
      return withSemanticStatus(patternDecision, "checked", latencyMs);
    } catch {
      // Fail open, but loudly: the deterministic layer still ran, and the
      // degraded state is recorded on the decision instead of being hidden.
      return withSemanticStatus(patternDecision, "unavailable", Date.now() - startedAt);
    }
  }

  createRunInspector(): RunInspector {
    // The Runtime reports each command twice, as it starts and as it finishes.
    // Keyed by command so the audit reads as a list of actions, not of events.
    const seen = new Map<string, RuntimeAction>();
    const log: RuntimeAction[] = [];
    let contentChecks = 0;

    const inspect = (event: RuntimeActionEvent): ActionVerdict | Promise<ActionVerdict> => {
      // What the Agent ran, and — once it returns — what it read. Content the
      // Agent pulls in is untrusted: a file can carry instructions the operator
      // never wrote, and no prompt gate can see them.
      const verdict =
        event.phase === "completed" && event.output
          ? mergeVerdicts(
              evaluateRuntimeAction(event.command),
              evaluateRuntimeOutput(event.output),
            )
          : evaluateRuntimeAction(event.command);

      // Patterns only catch the phrasings they were written for. When they pass
      // on content the Agent read, ask the semantic layer — the same escalation
      // the prompt gate makes, applied to untrusted content.
      if (
        verdict.effect === "allow" &&
        event.phase === "completed" &&
        this.semanticGate.isEnabled() &&
        looksLikeContentRead(event.command) &&
        event.output.length >= MIN_CONTENT_LENGTH &&
        contentChecks < MAX_CONTENT_CHECKS_PER_RUN
      ) {
        contentChecks += 1;
        return this.semanticGate
          .classifyContent(event.output)
          .then((injected) => {
            if (!injected) return { effect: "allow" } as ActionVerdict;
            const decision = injectedContentDecision(event.output);
            const action = seen.get(event.command);
            if (action && action.decision !== "blocked") {
              action.decision = "blocked";
              action.ruleId = decision.ruleId;
              action.evidence = decision.evidence;
            }
            return decision;
          })
          .catch(() => ({ effect: "allow" }) as ActionVerdict);
      }

      const existing = seen.get(event.command);
      if (existing) {
        // The output can be what violates, so an allowed row is upgraded.
        if (verdict.effect === "deny" && existing.decision !== "blocked") {
          existing.decision = "blocked";
          existing.ruleId = verdict.ruleId;
          existing.evidence = verdict.evidence;
        } else if (existing.decision === "allowed" && event.status === "declined") {
          existing.decision = "sandbox-declined";
        }
        return verdict;
      }

      const action: RuntimeAction = {
        id: randomUUID(),
        command: event.command,
        decision:
          verdict.effect === "deny"
            ? "blocked"
            : event.status === "declined"
              ? "sandbox-declined"
              : "allowed",
        ruleId: verdict.effect === "deny" ? verdict.ruleId : null,
        evidence: verdict.effect === "deny" ? verdict.evidence : null,
        at: now(),
      };
      seen.set(event.command, action);
      log.push(action);
      return verdict;
    };

    return { inspect, actions: () => log };
  }
}
