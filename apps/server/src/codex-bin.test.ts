import { mkdtemp, mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { resolveCodexBin } from "./codex-bin.js";

const temporaryDirectories: string[] = [];
const originalPath = process.env.PATH;

afterEach(async () => {
  process.env.PATH = originalPath;
  const { rm } = await import("node:fs/promises");
  await Promise.all(
    temporaryDirectories.splice(0).map((directory) =>
      rm(directory, { recursive: true, force: true }),
    ),
  );
});

/** Recreates the layout `npm i -g @openai/codex` produces on Windows. */
async function makeGlobalInstall(withNative: boolean): Promise<string> {
  const root = await mkdtemp(path.join(tmpdir(), "launchpad-codexbin-"));
  temporaryDirectories.push(root);
  await writeFile(path.join(root, "codex.cmd"), "@echo off\r\n", "utf8");
  if (withNative) {
    const vendor = path.join(
      root,
      "node_modules",
      "@openai",
      "codex",
      "node_modules",
      "@openai",
      "codex-win32-x64",
      "vendor",
      "x86_64-pc-windows-msvc",
      "bin",
    );
    await mkdir(vendor, { recursive: true });
    await writeFile(path.join(vendor, "codex.exe"), "", "utf8");
  }
  return root;
}

describe("resolveCodexBin", () => {
  it("keeps an explicit path exactly as configured", () => {
    const explicit = path.join("C:", "tools", "codex.exe");
    expect(resolveCodexBin(explicit)).toBe(explicit);
  });

  it.runIf(process.platform === "win32")(
    "resolves the shim on PATH to the vendored executable",
    async () => {
      const root = await makeGlobalInstall(true);
      process.env.PATH = root;
      const resolved = resolveCodexBin("codex");
      // Node refuses to spawn codex.cmd without a shell, so the resolver must
      // hand back the real executable instead.
      expect(resolved.endsWith("codex.exe")).toBe(true);
      expect(resolved.startsWith(root)).toBe(true);
    },
  );

  it.runIf(process.platform === "win32")(
    "falls back to the configured name when no vendored binary exists",
    async () => {
      const root = await makeGlobalInstall(false);
      process.env.PATH = root;
      expect(resolveCodexBin("codex")).toBe("codex");
    },
  );

  it.runIf(process.platform !== "win32")("leaves the name untouched off Windows", () => {
    expect(resolveCodexBin("codex")).toBe("codex");
  });
});
