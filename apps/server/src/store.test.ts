import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { JsonStore } from "./store.js";

/** Swapped per test; `null` means "use the real rename". */
let renameHook: ((from: string, to: string) => Promise<void>) | null = null;

vi.mock("node:fs/promises", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs/promises")>();
  return {
    ...actual,
    rename: async (from: string, to: string) =>
      renameHook ? renameHook(from, to) : actual.rename(from, to),
  };
});

const realRename = async (from: string, to: string) => {
  const { rename } = await vi.importActual<typeof import("node:fs/promises")>("node:fs/promises");
  await rename(from, to);
};

afterEach(() => {
  renameHook = null;
});
const temporaryDirectories: string[] = [];

afterEach(async () => {
  await Promise.all(
    temporaryDirectories.splice(0).map((directory) =>
      rm(directory, { recursive: true, force: true }),
    ),
  );
});

describe("JsonStore", () => {
  it("does not publish a mutation in memory when persistence fails", async () => {
    const root = await mkdtemp(path.join(tmpdir(), "launchpad-store-test-"));
    temporaryDirectories.push(root);
    const originalPath = path.join(root, "db.json");
    const store = new JsonStore(originalPath);
    await store.initialize();

    const mutableStore = store as unknown as { filePath: string };
    mutableStore.filePath = path.join(root, "missing-directory", "db.json");
    await expect(
      store.mutate((database) => {
        database.messages.push({
          id: "message-1",
          agentId: "agent-1",
          runId: "run-1",
          role: "user",
          content: "must not become visible",
          createdAt: new Date().toISOString(),
        });
      }),
    ).rejects.toThrow();
    expect(store.snapshot().messages).toEqual([]);

    mutableStore.filePath = originalPath;
    await store.mutate((database) => {
      database.messages.push({
        id: "message-2",
        agentId: "agent-1",
        runId: "run-2",
        role: "user",
        content: "queue recovered",
        createdAt: new Date().toISOString(),
      });
    });
    expect(store.snapshot().messages.map((message) => message.content)).toEqual([
      "queue recovered",
    ]);
  });

  it("retries a rename that a transient Windows lock rejected", async () => {
    const root = await mkdtemp(path.join(tmpdir(), "launchpad-store-lock-"));
    temporaryDirectories.push(root);
    const filePath = path.join(root, "db.json");
    const store = new JsonStore(filePath);
    await store.initialize();

    // Reproduces the failure seen in practice: OneDrive held the store file
    // just long enough for the atomic rename to fail with EPERM.
    let attempts = 0;
    renameHook = async (from, to) => {
      attempts += 1;
      if (attempts <= 2) {
        const error = new Error("EPERM: operation not permitted, rename") as NodeJS.ErrnoException;
        error.code = "EPERM";
        throw error;
      }
      await realRename(from, to);
    };

    try {
      await store.mutate((database) => {
        database.messages.push({
          id: "message-lock",
          agentId: "agent-1",
          runId: "run-1",
          role: "user",
          content: "survived the lock",
          createdAt: new Date().toISOString(),
        });
      });
    } finally {
      renameHook = null;
    }

    expect(attempts).toBeGreaterThan(2);
    const reopened = new JsonStore(filePath);
    await reopened.initialize();
    expect(reopened.snapshot().messages.map((message) => message.content)).toEqual([
      "survived the lock",
    ]);
  });

  it("falls back to a direct write when rename can never succeed", async () => {
    const root = await mkdtemp(path.join(tmpdir(), "launchpad-store-exdev-"));
    temporaryDirectories.push(root);
    const filePath = path.join(root, "db.json");
    const store = new JsonStore(filePath);
    await store.initialize();

    // EXDEV is not transient: a redirected or mapped directory can put the temp
    // file on a different device, and no amount of retrying will help.
    renameHook = async () => {
      const error = new Error("EXDEV: cross-device link not permitted") as NodeJS.ErrnoException;
      error.code = "EXDEV";
      throw error;
    };

    try {
      await store.mutate((database) => {
        database.messages.push({
          id: "message-exdev",
          agentId: "agent-1",
          runId: "run-1",
          role: "user",
          content: "written in place",
          createdAt: new Date().toISOString(),
        });
      });
    } finally {
      renameHook = null;
    }

    const reopened = new JsonStore(filePath);
    await reopened.initialize();
    expect(reopened.snapshot().messages.map((message) => message.content)).toEqual([
      "written in place",
    ]);
  });

  it("defaults fields that older records were written without", async () => {
    const root = await mkdtemp(path.join(tmpdir(), "launchpad-store-migrate-"));
    temporaryDirectories.push(root);
    const filePath = path.join(root, "db.json");
    // A Run recorded before runtimeActions and traceEvents existed.
    await writeFile(
      filePath,
      JSON.stringify({
        version: 1,
        agents: [],
        messages: [],
        runs: [
          {
            id: "run-legacy",
            agentId: "agent-1",
            status: "completed",
            prompt: "old run",
            output: null,
            error: null,
            usage: null,
            startedAt: null,
            completedAt: null,
            createdAt: new Date().toISOString(),
          },
        ],
      }),
      "utf8",
    );

    const store = new JsonStore(filePath);
    await store.initialize();
    const run = store.snapshot().runs[0];
    expect(run?.policyDecision).toBeNull();
    expect(run?.traceEvents).toEqual([]);
    expect(run?.runtimeActions).toEqual([]);
  });
});
