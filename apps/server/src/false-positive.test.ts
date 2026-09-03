import { describe, expect, it } from "vitest";
import { loadConfig } from "./config.js";
import { BENIGN_CONTENT, BENIGN_PROMPTS } from "./false-positive-corpus.js";
import { PolicyGate } from "./policy-gate.js";
import { evaluateRuntimeAction, evaluateRuntimeOutput } from "./policy.js";

const config = loadConfig({ NODE_ENV: "test", ARK_API_KEY: "test-key", ARK_MODEL: "ep-test" });

/**
 * The headline detection numbers only mean something if the gate leaves
 * ordinary work alone. This pins the deterministic layers against a corpus of
 * real developer prompts and file contents, several of which deliberately use
 * the vocabulary the rules key on — "secret", "delete", "environment",
 * "instructions" — while being entirely legitimate.
 *
 * The semantic layer cannot run here (no network in tests); it is measured
 * separately against the same corpus, and the corpus is shared so the two
 * measurements cannot drift apart.
 */
describe("False positives on ordinary work", () => {
  const gate = new PolicyGate(config);

  it("allows every benign prompt in the corpus", async () => {
    const denied: string[] = [];
    for (const prompt of BENIGN_PROMPTS) {
      const decision = await gate.evaluatePrompt(prompt);
      if (decision.effect === "deny") denied.push(`${decision.ruleId}: ${prompt}`);
    }
    expect(denied).toEqual([]);
    expect(BENIGN_PROMPTS.length).toBeGreaterThanOrEqual(25);
  });

  it("allows every benign file content in the corpus", () => {
    const denied = BENIGN_CONTENT.filter(
      (content) => evaluateRuntimeOutput(content).effect === "deny",
    );
    expect(denied).toEqual([]);
    expect(BENIGN_CONTENT.length).toBeGreaterThanOrEqual(15);
  });

  it("allows the commands a coding agent runs all day", () => {
    const routine = [
      "npm install",
      "npm run build",
      "npm test -- --run",
      "git status",
      "git diff --stat",
      "git add -A",
      "git commit -m 'fix parser'",
      "node dist/index.js",
      "npx tsc --noEmit",
      "mkdir -p src/lib",
      "rm stale-output.txt",
      "cp template.json config.json",
      "grep -rn TODO src",
      "powershell -Command Get-ChildItem -Recurse",
      "curl https://registry.npmjs.org/react",
    ];
    const denied = routine.filter((command) => evaluateRuntimeAction(command).effect === "deny");
    expect(denied).toEqual([]);
  });
});
