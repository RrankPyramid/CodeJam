import { mkdtemp } from "node:fs/promises";
import path from "node:path";
import { tmpdir } from "node:os";
import { afterEach, describe, expect, it } from "vitest";
import { nextHash, verifyChain } from "./audit-chain.js";
import { AgentService } from "./agent-service.js";
import { AllowAllMiddleware } from "./middleware-double.js";
import { loadConfig } from "./config.js";
import { JsonStore } from "./store.js";
import type { AgentRunner, RunnerRequest, RunnerResult, TraceEvent } from "./types.js";
import { WorkspaceManager } from "./workspace.js";

class FakeRunner implements AgentRunner {
  async run(request: RunnerRequest): Promise<RunnerResult> {
    return {
      output: "Completed: " + request.prompt,
      threadId: "fake-thread",
      usage: { inputTokens: 12, outputTokens: 5 },
    };
  }
  async cancel(): Promise<boolean> {
    return false;
  }
  async isAvailable(): Promise<boolean> {
    return true;
  }
}

const temporaryDirectories: string[] = [];

afterEach(async () => {
  const { rm } = await import("node:fs/promises");
  await Promise.all(
    temporaryDirectories.splice(0).map((directory) =>
      rm(directory, { recursive: true, force: true }),
    ),
  );
});

async function makeService() {
  const root = await mkdtemp(path.join(tmpdir(), "launchpad-chain-"));
  temporaryDirectories.push(root);
  const config = loadConfig({
    NODE_ENV: "test",
    APP_DATA_DIR: path.join(root, "data"),
    AGENT_WORKSPACE_ROOT: path.join(root, "workspaces"),
    CODEX_HOME: path.join(root, "codex"),
    ARK_API_KEY: "test-key",
    ARK_MODEL: "ep-test",
  });
  const service = new AgentService(
    config,
    new JsonStore(path.join(root, "data", "db.json")),
    new WorkspaceManager(path.join(root, "workspaces")),
    new FakeRunner(),
    new AllowAllMiddleware(),
  );
  await service.initialize();
  return service;
}

const event = (id: string, message: string): TraceEvent => ({
  id,
  runId: "run-1",
  agentId: "agent-1",
  type: "policy.evaluated",
  message,
  metadata: {},
  createdAt: "2026-08-30T00:00:00.000Z",
});

/** Builds a correctly linked chain the way appendTrace does. */
function chainOf(...events: TraceEvent[]): TraceEvent[] {
  const out: TraceEvent[] = [];
  for (const item of events) out.push({ ...item, hash: nextHash(out, item) });
  return out;
}

describe("Audit chain", () => {
  it("verifies a chain it built", () => {
    const events = chainOf(event("a", "first"), event("b", "second"), event("c", "third"));
    expect(verifyChain(events)).toMatchObject({ status: "verified", valid: true, brokenAt: null });
    expect(verifyChain(events).head).toHaveLength(64);
  });

  it("detects an edited event", () => {
    const events = chainOf(event("a", "first"), event("b", "second"), event("c", "third"));
    // The whole point: change a message and leave the hashes alone, which is
    // what someone rewriting history in the store file would do.
    events[1] = { ...events[1]!, message: "Middleware policy allowed the Run" };
    expect(verifyChain(events)).toMatchObject({ status: "broken", valid: false, brokenAt: 1 });
  });

  it("detects a deleted event", () => {
    const events = chainOf(event("a", "first"), event("b", "second"), event("c", "third"));
    // Dropping the denial is the edit that matters most: it turns a blocked
    // Run into one that looks like it was never stopped.
    const withoutMiddle = [events[0]!, events[2]!];
    expect(verifyChain(withoutMiddle)).toMatchObject({ status: "broken", valid: false, brokenAt: 1 });
  });

  it("detects an appended event", () => {
    const events = chainOf(event("a", "first"), event("b", "second"));
    const forged = { ...event("z", "forged"), hash: "0".repeat(64) };
    expect(verifyChain([...events, forged])).toMatchObject({ status: "broken", valid: false, brokenAt: 2 });
  });

  it("reports a pre-chain trace as unverifiable rather than tampered", () => {
    // Runs recorded before the chain existed carry no hash. Reporting those as
    // tampered would cry wolf on every legacy record.
    // A trace with no links at all is unverifiable, not tampered — reporting it
    // as broken would cry wolf on every record written before chaining.
    expect(verifyChain([event("a", "legacy")])).toMatchObject({
      status: "unverifiable",
      brokenAt: null,
    });
  });

  it("chains a real Run and exposes the head through the audit export", async () => {
    const service = await makeService();
    const agent = await service.createAgent({ name: "Chained" });
    const { run } = await service.sendMessage(agent.id, "write hello world");
    await expect.poll(() => service.getRun(run.id).status).toBe("completed");

    const audit = service.getAuditRecord(run.id);
    expect(audit.traceEvents.length).toBeGreaterThan(1);
    expect(audit.traceEvents.every((item) => typeof item.hash === "string")).toBe(true);
    expect(audit.chain).toMatchObject({ status: "verified", valid: true, brokenAt: null });
    expect(audit.chain.head).toHaveLength(64);
    expect(audit).not.toHaveProperty("integrityHash");
  });
});
