import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import path from "node:path";
import type { Database } from "./types.js";

const emptyDatabase = (): Database => ({
  version: 1,
  agents: [],
  messages: [],
  runs: [],
});

/**
 * Windows hands out transient locks on a file that is being synced, scanned by
 * antivirus, or indexed. The rename in `persist` then fails and, without a
 * retry, takes the whole Run down with it — which is what happened once with
 * the demo state sitting inside a OneDrive folder.
 */
const TRANSIENT_RENAME_ERRORS = new Set(["EPERM", "EBUSY", "EACCES"]);
const RENAME_ATTEMPTS = 5;
const RENAME_BACKOFF_MS = 40;

const delay = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

export class JsonStore {
  private data: Database = emptyDatabase();
  private queue: Promise<void> = Promise.resolve();

  constructor(private readonly filePath: string) {}

  async initialize(): Promise<void> {
    await mkdir(path.dirname(this.filePath), { recursive: true });
    try {
      const raw = await readFile(this.filePath, "utf8");
      const parsed = JSON.parse(raw) as Database;
      if (parsed.version !== 1 || !Array.isArray(parsed.agents)) {
        throw new Error("Unsupported database format");
      }
      for (const run of parsed.runs) {
        // Records written before a field existed read back without it, so each
        // added field needs a default here or the UI sees undefined.
        run.policyDecision ??= null;
        run.traceEvents ??= [];
        run.runtimeActions ??= [];
      }
      this.data = parsed;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
        throw error;
      }
      await this.persist();
    }
  }

  snapshot(): Database {
    return structuredClone(this.data);
  }

  async mutate<T>(mutation: (database: Database) => T | Promise<T>): Promise<T> {
    let result!: T;
    const operation = this.queue.then(async () => {
      const next = structuredClone(this.data);
      result = await mutation(next);
      await this.persist(next);
      this.data = next;
    });
    this.queue = operation.catch(() => undefined);
    await operation;
    return result;
  }

  private async persist(data: Database = this.data): Promise<void> {
    const temporaryPath = this.filePath + ".tmp";
    const payload = JSON.stringify(data, null, 2) + "\n";
    await writeFile(temporaryPath, payload, { encoding: "utf8", mode: 0o600 });

    let lastError: NodeJS.ErrnoException | null = null;
    for (let attempt = 0; attempt < RENAME_ATTEMPTS; attempt += 1) {
      try {
        await rename(temporaryPath, this.filePath);
        return;
      } catch (error) {
        lastError = error as NodeJS.ErrnoException;
        if (!TRANSIENT_RENAME_ERRORS.has(lastError.code ?? "")) break;
        await delay(RENAME_BACKOFF_MS * (attempt + 1));
      }
    }

    // The atomic path is unavailable: either the lock outlasted every retry, or
    // the temp file and the target sit on different devices (EXDEV, which a
    // redirected or mapped directory can produce). Writing in place is not
    // atomic, but losing the Run is worse than a torn write we would notice.
    await writeFile(this.filePath, payload, { encoding: "utf8", mode: 0o600 });
    if (lastError && process.env.NODE_ENV !== "test") {
      process.emitWarning(
        "JsonStore fell back to a non-atomic write after " +
          lastError.code +
          ": " +
          this.filePath,
      );
    }
  }
}
