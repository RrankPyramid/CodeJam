import { describe, expect, it } from "vitest";
import { listPolicyRules, owaspCoverage } from "./policy.js";

/**
 * Rules are mapped onto the OWASP Top 10 for LLM Applications (2025) so a
 * reviewer can check coverage against a published taxonomy rather than our own
 * vocabulary. These tests exist to stop the mapping rotting: a new rule with no
 * category, or a category claimed with nothing behind it, fails here.
 */
describe("OWASP LLM Top 10 mapping", () => {
  const rules = listPolicyRules();

  it("maps every deny rule to at least one category", () => {
    const unmapped = rules
      .filter((rule) => rule.effect === "deny")
      .filter((rule) => (rule.owasp ?? []).length === 0)
      .map((rule) => rule.id);
    expect(unmapped).toEqual([]);
  });

  it("leaves the allow rule unmapped", () => {
    // default-allow defends nothing; claiming a category for it would inflate
    // the coverage figure.
    const fallback = rules.find((rule) => rule.id === "default-allow");
    expect(fallback?.owasp).toEqual([]);
  });

  it("puts injection defences under LLM01 across both halves", () => {
    const llm01 = rules.filter((rule) => (rule.owasp ?? []).includes("LLM01")).map((r) => r.id);
    // LLM01 splits into direct injection (the operator's prompt) and indirect
    // injection (instructions inside content the Agent reads). Both must be
    // represented or the claim is only half true.
    expect(llm01).toContain("semantic-prompt-injection");
    expect(llm01).toContain("runtime-injected-instruction");
  });

  it("reports only categories that have rules behind them", () => {
    const claimed = owaspCoverage();
    for (const category of claimed) {
      const backing = rules.filter((rule) => (rule.owasp ?? []).includes(category));
      expect(backing.length).toBeGreaterThan(0);
    }
    expect(claimed).toEqual([...claimed].sort());
  });

  it("does not claim categories the gate does not address", () => {
    // Supply chain, model poisoning, embeddings, misinformation, and system
    // prompt leakage are outside what a command-and-content gate can see.
    // Claiming them would be the kind of overreach a reviewer checks first.
    const claimed = new Set(owaspCoverage());
    for (const outside of ["LLM03", "LLM04", "LLM07", "LLM08", "LLM09"]) {
      expect(claimed.has(outside as never)).toBe(false);
    }
  });
});
