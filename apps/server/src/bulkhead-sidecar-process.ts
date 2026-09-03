import { randomBytes } from "node:crypto";
import { type ChildProcess, spawn, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

export interface SidecarHandle {
  child: ChildProcess;
  stop: () => void;
}

/**
 * Spawns the Bulkhead sidecar (middleware/bulkhead/sidecar.py) as a local
 * child process and waits until it answers /health, so `npm run dev` /
 * `npm start` is still a one-command startup -- no separate terminal, no
 * manual step the reviewer has to remember. Requires Python 3.10+ on PATH;
 * this is a documented prerequisite (see docs/BULKHEAD.md), not a silent
 * dependency.
 *
 * The interpreter is looked up as `python3` first and `python` second. On
 * Windows the former resolves to a Microsoft Store stub that prints an advert
 * and exits, so without the fallback the sidecar never becomes healthy and the
 * failure says nothing about what actually went wrong.
 */
/**
 * First interpreter on PATH that reports a version. Falls back to "python3" so
 * the caller still gets the familiar error when neither name works.
 */
function resolvePython(): string {
  for (const candidate of ["python3", "python"]) {
    const probe = spawnSync(candidate, ["--version"], { stdio: "ignore" });
    if (probe.status === 0) return candidate;
  }
  return "python3";
}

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
  const python = options.pythonBin ?? resolvePython();
  const child = spawn(python, [sidecarPath], {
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
