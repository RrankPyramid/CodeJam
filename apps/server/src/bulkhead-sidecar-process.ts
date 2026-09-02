import { randomBytes } from "node:crypto";
import { type ChildProcess, spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

export interface SidecarHandle {
  child: ChildProcess;
  stop: () => void;
}

/**
 * Spawns the Bulkhead sidecar (middleware/bulkhead/sidecar.py) as a local
 * child process and waits until it answers /health, so `npm run dev` /
 * `npm start` is still a one-command startup -- no separate terminal, no
 * manual step the reviewer has to remember. Requires python3 3.10+ on PATH;
 * this is a documented prerequisite (see docs/BULKHEAD.md), not a silent
 * dependency.
 */
export async function startBulkheadSidecar(options: {
  url: string;
  pythonBin?: string;
  secret?: string;
}): Promise<SidecarHandle> {
  const { hostname, port } = new URL(options.url);
  const sidecarPath = fileURLToPath(
    new URL("../../../middleware/bulkhead/sidecar.py", import.meta.url),
  );
  const secret = options.secret ?? randomBytes(32).toString("hex");
  const child = spawn(options.pythonBin ?? "python3", [sidecarPath], {
    env: {
      ...process.env,
      BULKHEAD_HOST: hostname,
      BULKHEAD_PORT: port || "8787",
      BULKHEAD_SECRET: secret,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout?.on("data", (chunk: Buffer) => process.stdout.write("[bulkhead] " + chunk));
  child.stderr?.on("data", (chunk: Buffer) => process.stderr.write("[bulkhead] " + chunk));

  await waitForHealth(options.url, 10_000);

  return {
    child,
    stop: () => {
      child.kill("SIGTERM");
    },
  };
}

async function waitForHealth(baseUrl: string, timeoutMs: number): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  let lastError: unknown;
  while (Date.now() < deadline) {
    try {
      const response = await fetch(baseUrl + "/health");
      if (response.ok) return;
    } catch (error) {
      lastError = error;
    }
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
  throw new Error(
    "Bulkhead sidecar did not become healthy at " + baseUrl + ": " + String(lastError),
  );
}
