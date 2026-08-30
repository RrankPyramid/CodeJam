import { rm } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, "..");

const directoriesToClean = [
  "data",
  "workspaces",
  "codex-home",
  ".data",
];

async function clean() {
  console.log("🧹 Cleaning local workspace and data directories...");
  let count = 0;
  for (const dir of directoriesToClean) {
    const target = path.join(root, dir);
    try {
      await rm(target, { recursive: true, force: true });
      count++;
      console.log(`   Deleted: ${dir}/`);
    } catch (e) {
      // ignore
    }
  }
  console.log(`✨ Cleaned ${count} directories. Workspace is ready for a fresh start.`);
}

clean().catch(console.error);
