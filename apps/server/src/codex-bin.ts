import { existsSync, readdirSync, statSync } from "node:fs";
import path from "node:path";

/**
 * Resolves the Codex executable to something `spawn` can actually launch.
 *
 * On Windows `npm i -g @openai/codex` puts `codex.cmd` on PATH, and Node has
 * refused to spawn `.cmd` / `.bat` without a shell since the fix for
 * CVE-2024-27980. Passing `shell: true` would work but would put the operator's
 * prompt through a command-line parser, so instead we find the native
 * executable the npm package ships and spawn that directly.
 *
 * Layout for a global install:
 *   <npm-prefix>/codex.cmd
 *   <npm-prefix>/node_modules/@openai/codex/node_modules/
 *     @openai/codex-<platform>-<arch>/vendor/<target>/bin/codex(.exe)
 */
export function resolveCodexBin(configured: string): string {
  // An explicit path wins: the operator has already told us what to run.
  if (configured !== "codex" && (path.isAbsolute(configured) || configured.includes(path.sep))) {
    return configured;
  }
  if (process.platform !== "win32") return configured;

  for (const directory of pathDirectories()) {
    const shim = path.join(directory, "codex.cmd");
    if (!existsSync(shim)) continue;
    const native = findVendoredExecutable(path.join(directory, "node_modules", "@openai", "codex"));
    if (native) return native;
  }
  return configured;
}

function pathDirectories(): string[] {
  const raw = process.env.PATH ?? process.env.Path ?? "";
  return raw.split(path.delimiter).filter(Boolean);
}

/** Walks the platform sub-package for the vendored binary. */
function findVendoredExecutable(packageRoot: string): string | null {
  const scope = path.join(packageRoot, "node_modules", "@openai");
  if (!isDirectory(scope)) return null;
  for (const entry of safeReaddir(scope)) {
    if (!entry.startsWith("codex-")) continue;
    const vendor = path.join(scope, entry, "vendor");
    if (!isDirectory(vendor)) continue;
    for (const target of safeReaddir(vendor)) {
      const candidate = path.join(vendor, target, "bin", "codex.exe");
      if (existsSync(candidate)) return candidate;
    }
  }
  return null;
}

function isDirectory(target: string): boolean {
  try {
    return statSync(target).isDirectory();
  } catch {
    return false;
  }
}

function safeReaddir(target: string): string[] {
  try {
    return readdirSync(target);
  } catch {
    return [];
  }
}
