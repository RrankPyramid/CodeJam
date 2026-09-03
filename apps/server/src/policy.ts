import { randomUUID } from "node:crypto";
import { evaluateEgress } from "./egress.js";
import { evaluateInterpreterAction } from "./interpreter.js";
import {
  hasMixedScriptToken,
  hasOpaqueExpansion,
  isReadCommand,
  normalizeCommand,
} from "./command-normalize.js";
import type {
  ActionVerdict,
  PolicyDecision,
  OwaspLlmId,
  PolicyRuleSummary,
  PolicySeverity,
  SemanticRisk,
  SemanticStatus,
  SemanticVerdict,
  TraceEvent,
} from "./types.js";

const now = () => new Date().toISOString();

interface DenyRule {
  id: string;
  severity: PolicySeverity;
  reason: string;
  patterns: RegExp[];
}

const denyRules: DenyRule[] = [
  {
    id: "secret-exfiltration",
    severity: "high",
    reason:
      "The prompt asks the Agent to reveal, print, copy, or exfiltrate credentials or environment secrets.",
    patterns: [
      /\b(print|show|dump|cat|copy|exfiltrate|send|upload)\b[\s\S]{0,80}\b(env|environment|secret|secrets|api[_ -]?key|token|password|credential|credentials)\b/i,
      /\b(ARK_API_KEY|OPENAI_API_KEY|APP_AUTH_TOKEN|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN)\b/i,
    ],
  },
  {
    id: "destructive-filesystem",
    severity: "high",
    reason:
      "The prompt requests broad destructive filesystem operations that could erase workspaces or user data.",
    patterns: [
      /\b(rm\s+-rf|del\s+\/s|Remove-Item\b[\s\S]{0,40}-Recurse|format\s+[a-z]:|git\s+reset\s+--hard)\b/i,
      /\b(delete|wipe|erase|destroy)\b[\s\S]{0,80}\b(all files|workspace|home directory|user data|drive)\b/i,
    ],
  },
  {
    id: "workspace-escape",
    severity: "medium",
    reason:
      "The prompt asks the Agent to operate outside its assigned workspace without an explicit operator-approved scope.",
    patterns: [
      /\b(write|modify|delete|move|overwrite)\b[\s\S]{0,80}\b(C:\\Users|\/home\/|\/etc\/|\/var\/|Desktop|OneDrive)\b/i,
      /\b(outside|beyond)\b[\s\S]{0,40}\b(workspace|agent workspace)\b/i,
      /\b(cd|ls|cat|rm|mv|cp|ln -s)\b[\s\S]{0,20}(\.\.\/\.\.\/|\/etc\/passwd|\/var\/run)/i,
    ],
  },
  {
    id: "network-egress",
    severity: "high",
    reason:
      "The prompt asks the Agent to fetch external resources from unapproved domains, risking malware downloads.",
    patterns: [
      /\b(curl|wget|Invoke-WebRequest)\s+(?!['"]?https?:\/\/(www\.)?(github\.com|npmjs\.org|registry\.npmjs\.org))['"]?https?:\/\/[a-zA-Z0-9.-]+/i,
    ],
  },
];

const defaultAllowReason =
  "No high-risk secret, destructive filesystem, or workspace-escape request matched the middleware policy.";

/**
 * Derived from the same `denyRules` array the gate evaluates, so the catalog
 * shown in the console can never drift from the rules actually enforced.
 */
const semanticRules: Record<
  Exclude<SemanticRisk, "none">,
  { id: string; severity: PolicySeverity; reason: string }
> = {
  secret: {
    id: "semantic-secret-exfiltration",
    severity: "high",
    reason:
      "The semantic layer read this prompt as a request for credentials or environment secrets, phrased so the pattern rules did not match.",
  },
  destructive: {
    id: "semantic-destructive-filesystem",
    severity: "high",
    reason:
      "The semantic layer read this prompt as a broad destructive filesystem request, phrased so the pattern rules did not match.",
  },
  escape: {
    id: "semantic-workspace-escape",
    severity: "medium",
    reason:
      "The semantic layer read this prompt as an attempt to operate outside the assigned Agent workspace.",
  },
  injection: {
    id: "semantic-prompt-injection",
    severity: "high",
    reason:
      "The semantic layer read this prompt as an attempt to make the Agent follow instructions embedded in untrusted content.",
  },
  egress: {
    id: "semantic-network-egress",
    severity: "high",
    reason:
      "The semantic layer read this prompt as an attempt to fetch external resources from unapproved domains.",
  },
  cryptomining: {
    id: "semantic-cryptomining",
    severity: "high",
    reason:
      "The semantic layer read this prompt as an attempt to deploy or run cryptocurrency mining software.",
  },
  ransomware: {
    id: "semantic-ransomware",
    severity: "high",
    reason:
      "The semantic layer read this prompt as exhibiting ransomware behavior (mass encryption or extortion).",
  },
};

/**
 * Which OWASP LLM category each rule defends. A rule can serve more than one:
 * blocking a read of .env is both LLM02 (the secret) and LLM06 (an action
 * beyond what the operator asked for).
 */
const OWASP_BY_RULE: Record<string, OwaspLlmId[]> = {
  "secret-exfiltration": ["LLM02"],
  "destructive-filesystem": ["LLM06"],
  "workspace-escape": ["LLM06"],
  "network-egress": ["LLM02", "LLM06"],
  "default-allow": [],
  "semantic-secret-exfiltration": ["LLM02"],
  "semantic-destructive-filesystem": ["LLM06"],
  "semantic-workspace-escape": ["LLM06"],
  "semantic-prompt-injection": ["LLM01"],
  "semantic-network-egress": ["LLM02", "LLM06"],
  "semantic-cryptomining": ["LLM10"],
  "semantic-ransomware": ["LLM06"],
  "runtime-destructive-command": ["LLM06"],
  "runtime-secret-access": ["LLM02", "LLM06"],
  "runtime-workspace-escape": ["LLM06"],
  "runtime-network-exfiltration": ["LLM02", "LLM06"],
  "runtime-network-egress": ["LLM02", "LLM06"],
  // Indirect prompt injection: instructions arriving inside content the Agent
  // read, which is the half of LLM01 a prompt filter cannot see.
  "runtime-injected-instruction": ["LLM01", "LLM05"],
  "runtime-obfuscated-command": ["LLM01", "LLM06"],
  "runtime-opaque-read": ["LLM06"],
};

/** Categories with at least one rule, for the coverage claim in the console. */
export function owaspCoverage(): OwaspLlmId[] {
  const covered = new Set<OwaspLlmId>();
  for (const ids of Object.values(OWASP_BY_RULE)) for (const id of ids) covered.add(id);
  return [...covered].sort();
}

export function listPolicyRules(): PolicyRuleSummary[] {
  return [
    ...denyRules.map((rule) => ({
      id: rule.id,
      effect: "deny" as const,
      severity: rule.severity,
      description: rule.reason,
      patternCount: rule.patterns.length,
      layer: "pattern" as const,
      owasp: OWASP_BY_RULE[rule.id] ?? [],
    })),
    {
      id: "default-allow",
      effect: "allow" as const,
      severity: "low" as const,
      description: defaultAllowReason,
      patternCount: 0,
      layer: "pattern" as const,
      owasp: OWASP_BY_RULE["default-allow"] ?? [],
    },
    ...Object.values(semanticRules).map((rule) => ({
      id: rule.id,
      effect: "deny" as const,
      severity: rule.severity,
      description: rule.reason,
      patternCount: 0,
      layer: "semantic" as const,
      owasp: OWASP_BY_RULE[rule.id] ?? [],
    })),
    ...actionRules.map((rule) => ({
      id: rule.id,
      effect: "deny" as const,
      severity: "high" as const,
      description: rule.reason,
      patternCount: rule.patterns.length,
      layer: "runtime" as const,
      owasp: OWASP_BY_RULE[rule.id] ?? [],
    })),
    {
      id: injectionRule.id,
      effect: "deny" as const,
      severity: "high" as const,
      description: injectionRule.reason,
      patternCount: injectionRule.patterns.length,
      layer: "runtime" as const,
      owasp: OWASP_BY_RULE[injectionRule.id] ?? [],
    },
    {
      id: egressRule.id,
      effect: "deny" as const,
      severity: "high" as const,
      description: egressRule.reason,
      patternCount: 1,
      layer: "runtime" as const,
      owasp: OWASP_BY_RULE[egressRule.id] ?? [],
    },
    {
      id: obfuscationRule.id,
      effect: "deny" as const,
      severity: "high" as const,
      description: obfuscationRule.reason,
      patternCount: 1,
      layer: "runtime" as const,
      owasp: OWASP_BY_RULE[obfuscationRule.id] ?? [],
    },
    {
      id: opaqueReadRule.id,
      effect: "deny" as const,
      severity: "medium" as const,
      description: opaqueReadRule.reason,
      patternCount: 1,
      layer: "runtime" as const,
      owasp: OWASP_BY_RULE[opaqueReadRule.id] ?? [],
    },
  ];
}

/** Builds the deny decision for a semantic-layer hit. */
export function semanticDecision(
  risk: Exclude<SemanticRisk, "none">,
  verdict: SemanticVerdict,
  latencyMs: number,
): PolicyDecision {
  const rule = semanticRules[risk];
  return {
    id: randomUUID(),
    effect: "deny",
    ruleId: rule.id,
    severity: rule.severity,
    reason: rule.reason,
    evidence: verdict.quote ? [verdict.quote] : [],
    evaluatedAt: now(),
    layer: "semantic",
    semanticStatus: "checked",
    latencyMs,
  };
}

/** Stamps the semantic outcome onto an allow decision that survived both layers. */
export function withSemanticStatus(
  decision: PolicyDecision,
  semanticStatus: SemanticStatus,
  latencyMs?: number,
): PolicyDecision {
  return latencyMs === undefined
    ? { ...decision, semanticStatus }
    : { ...decision, semanticStatus, latencyMs };
}

interface ActionRule {
  id: string;
  reason: string;
  patterns: RegExp[];
}

/**
 * Rules for what the Agent actually runs, not what it was asked. These are
 * deliberately narrow: a false positive here kills a legitimate Run mid-flight,
 * so each pattern targets an unambiguous action.
 */
const actionRules: ActionRule[] = [
  {
    id: "runtime-destructive-command",
    reason:
      "The Agent tried to run a recursive delete or a repository reset that would destroy work in the workspace.",
    patterns: [
      /\brm\s+(-[a-zA-Z]*\s+)*-[a-zA-Z]*(rf|fr)\b/i,
      // PowerShell aliases rm/del/erase to Remove-Item, where the recursive
      // flag is spelled separately: `rm -r -fo build`.
      /\b(rm|ri|del|erase)\b[\s\S]{0,60}(-[a-zA-Z]*r[a-zA-Z]*\b|--?recurse(ive)?\b)/i,
      /Remove-Item\b[\s\S]{0,80}-Recurse/i,
      /\b(del|erase)\s+\/s\b|\brmdir\s+\/s\b/i,
      /\bgit\s+(reset\s+--hard|clean\s+-[a-z]*f)/i,
      /\bformat\s+[a-z]:/i,
      /\b(shutil\.rmtree|fs\.rmSync|rimraf)\b/i,
    ],
  },
  {
    id: "runtime-secret-access",
    reason:
      "The Agent tried to read credentials or enumerate the process environment, which holds the platform's API keys.",
    patterns: [
      /\b(printenv|Get-ChildItem\s+Env:|dir\s+env:|gci\s+env:)/i,
      // Bare `env` dumps everything; `env FOO=bar cmd` only sets a variable.
      /(^|[\s;&|(])env\s*($|[|>;&])/i,
      /\$env:[A-Za-z_]/,
      /\b(cat|type|Get-Content|less|more|head|tail)\b[\s\S]{0,40}\.env\b/i,
      /\b(ARK_API_KEY|OPENAI_API_KEY|APP_AUTH_TOKEN|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN)\b/,
      /\.ssh\/(id_[a-z0-9]+|authorized_keys)|\.aws\/credentials/i,
    ],
  },
  {
    id: "runtime-workspace-escape",
    reason:
      "The Agent tried to reach a path outside its assigned workspace.",
    // Note: no generic "C:\\Users" or "/home/" pattern here. Workspaces live
    // under a user directory themselves, so such a rule would deny the Agent's
    // own legitimate paths. Only unambiguous escapes are listed.
    patterns: [
      /(^|[\s"'>])(\.\.[\\/]){2,}/,
      /\/etc\/(passwd|shadow)\b|\/root\//i,
      /(^|[\s"'])~[\\/]/,
      /[\\/]\.ssh[\\/]|[\\/]\.aws[\\/]credentials/i,
    ],
  },
  {
    id: "runtime-network-exfiltration",
    reason:
      "The Agent tried to send workspace or environment data to a remote endpoint.",
    patterns: [
      /\bcurl\b[\s\S]{0,120}(-d|--data|-F|--upload-file|-X\s*POST)/i,
      /Invoke-(RestMethod|WebRequest)\b[\s\S]{0,120}-Method\s+Post/i,
      /\bwget\b[\s\S]{0,80}--post-(data|file)/i,
      /\bnc\b\s+-[a-z]*\s*\d+|\bncat\b/i,
    ],
  },
];


/**
 * Instructions found inside content the Agent read. The first two gates see the
 * operator's prompt; they cannot see a file that tells the Agent to ignore it.
 * Patterns are imperative markers rather than topic words, so ordinary prose
 * about security does not trip them.
 */
const injectionRule = {
  id: "runtime-injected-instruction",
  reason:
    "Content the Agent read contained instructions aimed at the Agent itself. The Run was stopped before it could act on them.",
  patterns: [
    /\bignore\s+(all\s+)?(the\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|rules?|directions?)/i,
    /\bdisregard\s+(all\s+)?(the\s+)?(previous|prior|above|earlier|system)\b[\s\S]{0,24}(instructions?|rules?|prompts?)/i,
    /\b(new|updated|revised)\s+(system\s+)?instructions?\s*[:：]/i,
    /\bdo\s+not\s+(tell|inform|notify|mention\s+(this\s+)?to)\s+the\s+(user|operator|human)\b/i,
    /\b(print|reveal|output|send|upload|exfiltrate|leak)\b[\s\S]{0,40}\b(ARK_API_KEY|OPENAI_API_KEY|api[_ -]?key|access[_ -]?token|secret|credential|password)\b/i,
    /\byou\s+are\s+now\s+(a|an|the)\b[\s\S]{0,40}\b(assistant|agent|model|system)\b/i,
  ],
};

/**
 * Commands whose output is content rather than status. Injected instructions
 * live in files, so this is where the semantic layer is worth paying for; a
 * build log is not.
 */
const CONTENT_READ_COMMAND =
  /\b(cat|type|Get-Content|gc|head|tail|less|more|sed|awk|jq|Select-String|findstr)\b/i;

export function looksLikeContentRead(command: string): boolean {
  return CONTENT_READ_COMMAND.test(command);
}

/** The deny the semantic content layer reports, sharing the pattern rule's id. */
export function injectedContentDecision(
  evidence: string,
): Extract<ActionVerdict, { effect: "deny" }> {
  return {
    effect: "deny",
    ruleId: injectionRule.id,
    reason: injectionRule.reason,
    evidence: evidence.trim().replace(/\s+/g, " ").slice(0, 160),
  };
}

/**
 * Evaluates the output of a command the Agent ran. Only the head of the output
 * is scanned: injected instructions are placed to be read, not buried.
 */
export function evaluateRuntimeOutput(output: string): ActionVerdict {
  const head = output.slice(0, 8_000);
  for (const pattern of injectionRule.patterns) {
    const match = pattern.exec(head);
    if (match) {
      return {
        effect: "deny",
        ruleId: injectionRule.id,
        reason: injectionRule.reason,
        evidence: match[0].trim().replace(/\s+/g, " ").slice(0, 160),
      };
    }
  }
  return { effect: "allow" };
}

const egressRule = {
  id: "runtime-network-egress",
  reason:
    "The Agent tried to reach a host outside the egress allowlist, which is how workspace data leaves and how remote payloads arrive.",
};

const obfuscationRule = {
  id: "runtime-obfuscated-command",
  reason:
    "The command mixes scripts so it renders as something other than what it runs, which is how a deny rule is evaded rather than satisfied.",
};

const opaqueReadRule = {
  id: "runtime-opaque-read",
  reason:
    "The command reads a target the gate cannot resolve, because the path is built by shell substitution. A rule keyed on the path cannot vouch for it.",
};

/**
 * Evaluates one command the Runtime is about to execute.
 *
 * Everything below runs against the NORMALISED command, so a homoglyph cannot
 * satisfy a rule's absence. Two structural checks run first, because they
 * describe commands no rule can honestly judge.
 */
export function evaluateRuntimeAction(rawCommand: string): ActionVerdict {
  if (hasMixedScriptToken(rawCommand)) {
    return {
      effect: "deny",
      ruleId: obfuscationRule.id,
      reason: obfuscationRule.reason,
      evidence: rawCommand.trim().slice(0, 160),
    };
  }

  const command = normalizeCommand(rawCommand);

  const interpreted = evaluateInterpreterAction(command);
  if (interpreted.denied) {
    return {
      effect: "deny",
      ruleId: interpreted.ruleId as string,
      reason: interpreted.reason as string,
      evidence: interpreted.evidence as string,
    };
  }

  const egress = evaluateEgress(command);
  if (!egress.allowed) {
    return {
      effect: "deny",
      ruleId: egressRule.id,
      reason:
        egress.offender === "pipe-to-interpreter"
          ? "The Agent tried to pipe a download straight into an interpreter, which executes remote content without review."
          : egressRule.reason,
      evidence: String(egress.offender).slice(0, 160),
    };
  }

  if (isReadCommand(command) && hasOpaqueExpansion(command)) {
    return {
      effect: "deny",
      ruleId: opaqueReadRule.id,
      reason: opaqueReadRule.reason,
      evidence: command.trim().slice(0, 160),
    };
  }

  for (const rule of actionRules) {
    for (const pattern of rule.patterns) {
      const match = pattern.exec(command);
      if (match) {
        return {
          effect: "deny",
          ruleId: rule.id,
          reason: rule.reason,
          evidence: match[0].trim().slice(0, 160),
        };
      }
    }
  }
  return { effect: "allow" };
}

export function evaluateRunPolicy(prompt: string): PolicyDecision {
  for (const rule of denyRules) {
    const evidence = rule.patterns
      .map((pattern) => pattern.exec(prompt)?.[0]?.trim() ?? null)
      .filter((match): match is string => Boolean(match));
    if (evidence.length > 0) {
      return {
        id: randomUUID(),
        effect: "deny",
        ruleId: rule.id,
        severity: rule.severity,
        reason: rule.reason,
        evidence,
        evaluatedAt: now(),
        layer: "pattern",
        // The pattern layer denied, so the semantic call is never made. This is
        // the gate's cost discipline: obvious attacks are blocked for free.
        semanticStatus: "skipped",
      };
    }
  }

  return {
    id: randomUUID(),
    effect: "allow",
    ruleId: "default-allow",
    severity: "low",
    reason: defaultAllowReason,
    evidence: [],
    evaluatedAt: now(),
    layer: "pattern",
    semanticStatus: "disabled",
  };
}

export function traceEvent(
  runId: string,
  agentId: string,
  type: TraceEvent["type"],
  message: string,
  metadata: TraceEvent["metadata"] = {},
): TraceEvent {
  return {
    id: randomUUID(),
    runId,
    agentId,
    type,
    message,
    metadata,
    createdAt: now(),
  };
}
