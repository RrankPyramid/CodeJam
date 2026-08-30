import { describe, expect, it } from "vitest";
import { snapshotPointPhrase, summarizePrompt } from "./snapshot-labels.js";
import type { AgentSnapshot } from "./types.js";

function snapshot(overrides: Partial<AgentSnapshot>): AgentSnapshot {
  return {
    id: "snapshot-id",
    agentId: "agent-id",
    runId: "run-id",
    parentSnapshotId: null,
    branchId: "branch-id",
    kind: "pre_run",
    label: "label",
    reason: null,
    workspaceRef: "",
    codexThreadId: null,
    prompt: null,
    modelVisibleSummary: null,
    traceSpanId: null,
    diffSummary: {
      changedFiles: 0,
      additions: 0,
      deletions: 0,
      noFileChanges: true,
    },
    createdAt: "2026-01-01T00:00:00.000Z",
    ...overrides,
  };
}

describe("summarizePrompt", () => {
  it("keeps a short prompt intact without trailing punctuation", () => {
    expect(summarizePrompt("Add a health check endpoint.")).toBe(
      "Add a health check endpoint",
    );
  });

  it("uses the first sentence of a multi-step prompt", () => {
    expect(
      summarizePrompt(
        "Create a TypeScript CLI that prints a weather summary. Then add a test. Then run it.",
      ),
    ).toBe("Create a TypeScript CLI that prints a weather summary");
  });

  it("falls back to the whole prompt when the first sentence is too short", () => {
    expect(summarizePrompt("Fix it. The login form rejects valid emails.")).toBe(
      "Fix it. The login form rejects valid emails",
    );
  });

  it("strips fenced code so a pasted snippet never becomes the name", () => {
    const summary = summarizePrompt(
      "Refactor this helper\n```ts\nexport const add = (a: number) => a;\n```\n",
    );
    expect(summary).toBe("Refactor this helper");
  });

  it("unwraps inline code", () => {
    expect(summarizePrompt("Rename `getUser` to `fetchUser`")).toBe(
      "Rename getUser to fetchUser",
    );
  });

  it("truncates on a word boundary", () => {
    const summary = summarizePrompt(
      "Investigate the failing integration suite and explain which assertion breaks first",
    );
    expect(summary.endsWith("…")).toBe(true);
    expect(summary.length).toBeLessThanOrEqual(61);
    expect(summary).not.toContain("  ");
    expect(summary.startsWith("Investigate the failing integration suite")).toBe(true);
  });

  it("handles an empty prompt", () => {
    expect(summarizePrompt("   ")).toBe("untitled task");
    expect(summarizePrompt(null)).toBe("untitled task");
  });
});

describe("snapshotPointPhrase", () => {
  it("distinguishes the state before and after the same task", () => {
    const prompt = "Add pagination to the results table";
    expect(snapshotPointPhrase(snapshot({ kind: "pre_run", prompt }))).toBe(
      'before "Add pagination to the results table"',
    );
    expect(snapshotPointPhrase(snapshot({ kind: "final", prompt }))).toBe(
      'after "Add pagination to the results table"',
    );
  });

  it("names a checkpoint by the label the Agent chose", () => {
    expect(
      snapshotPointPhrase(
        snapshot({ kind: "checkpoint", label: "backend complete", prompt: "irrelevant" }),
      ),
    ).toBe('checkpoint "backend complete"');
  });
});
