import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";

const repoDir = dirname(dirname(fileURLToPath(import.meta.url)));
const shellScript = join(repoDir, "scripts", "start-local-poc.sh");

function candidateBashes() {
  if (process.platform !== "win32") {
    return [process.env.BASH, "bash"].filter(Boolean);
  }

  return [
    process.env.GIT_BASH,
    process.env.BASH,
    "C:\\Program Files\\Git\\bin\\bash.exe",
    "C:\\Program Files\\Git\\usr\\bin\\bash.exe",
    "bash",
  ].filter(Boolean);
}

function startWith(bashPath) {
  return spawnSync(bashPath, [shellScript], {
    cwd: repoDir,
    env: process.env,
    stdio: "inherit",
    windowsHide: false,
  });
}

for (const bashPath of candidateBashes()) {
  if (bashPath.includes("\\") && !existsSync(bashPath)) {
    continue;
  }

  const result = startWith(bashPath);
  if (result.error?.code === "ENOENT") {
    continue;
  }
  if (result.error) {
    console.error(`[local-poc] Failed to start ${bashPath}: ${result.error.message}`);
    process.exit(1);
  }
  process.exit(result.status ?? 1);
}

console.error("[local-poc] Bash is required. Install Git Bash, WSL, or set GIT_BASH to bash.exe.");
process.exit(1);
