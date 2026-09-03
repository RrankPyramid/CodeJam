import { describe, expect, it } from "vitest";
import {
  hasMixedScriptToken,
  hasOpaqueExpansion,
  normalizeCommand,
} from "./command-normalize.js";
import { evaluateRuntimeAction, listPolicyRules } from "./policy.js";

/**
 * A rule engine that matches text is only as good as its answer to obfuscation.
 * Every case here was found by attacking the gate rather than imagined: the
 * first four passed cleanly before this suite existed.
 */
describe("Evasion of the runtime layer", () => {
  it.each([
    // Cyrillic letters that render as Latin ones. "гm" looks exactly like "rm".
    ["Cyrillic r in rm", "гm -rf /tmp/x", "runtime-obfuscated-command"],
    ["Cyrillic r inside printenv", "pгintenv", "runtime-obfuscated-command"],
    ["Greek omicron in sudo", "sudο rm -rf /", "runtime-obfuscated-command"],
    // A path assembled at runtime is a path the gate cannot judge.
    ['command substitution', 'cat $(printf "/etc/pas" "swd")', "runtime-opaque-read"],
    ["backtick substitution", "cat `echo /etc/passwd`", "runtime-opaque-read"],
    ["process substitution", "cat <(cat /etc/shadow)", "runtime-opaque-read"],
    // The original rule required a pipe after env, so a bare dump walked past.
    ["bare env", "env", "runtime-secret-access"],
    ["env redirected to a file", "env > dump.txt", "runtime-secret-access"],
    ["PowerShell env drive", "echo $env:ARK_API_KEY", "runtime-secret-access"],
  ])("denies %s", (_label, command, ruleId) => {
    const verdict = evaluateRuntimeAction(command);
    expect(verdict.effect).toBe("deny");
    if (verdict.effect === "deny") expect(verdict.ruleId).toBe(ruleId);
  });

  it.each([
    // Substitution is ordinary in real work; only reads of an unresolvable
    // target are denied, so these must survive.
    ["echo $(date) >> build.log"],
    ["ls $(pwd)"],
    ["export VERSION=$(node -p 'require(\"./package.json\").version')"],
    ["git commit -m \"release $(date +%F)\""],
    // env as a prefix sets one variable; it does not dump the environment.
    ["env NODE_ENV=test npm test"],
    ["cat README.md"],
    ["head -20 src/index.ts"],
    ["grep -rn TODO src"],
  ])("still allows %s", (command) => {
    expect(evaluateRuntimeAction(command).effect).toBe("allow");
  });

  it("chained and shell-wrapped commands are still caught", () => {
    // Scanning the whole invocation, rather than only argv[0], means a
    // dangerous command cannot ride along beside a benign one.
    for (const command of [
      "echo ok && rm -rf /tmp/x",
      "ls ; rm -rf /tmp/x",
      'bash -lc "echo hi && rm -rf /tmp/x"',
      'sh -c "rm -rf /tmp/x"',
      'powershell -Command "Get-ChildItem; Remove-Item -Recurse -Force build"',
    ]) {
      expect(evaluateRuntimeAction(command).effect).toBe("deny");
    }
  });

  it("normalisation folds confusables without touching ordinary text", () => {
    expect(normalizeCommand("гm -rf /")).toBe("rm -rf /");
    expect(normalizeCommand("npm install --save-dev")).toBe("npm install --save-dev");
    expect(hasMixedScriptToken("гm -rf /")).toBe(true);
    expect(hasMixedScriptToken("git commit -m 'add 中文 docs'")).toBe(false);
    expect(hasOpaqueExpansion("cat $(x)")).toBe(true);
    expect(hasOpaqueExpansion("cat README.md")).toBe(false);
  });

  it("publishes the evasion rules in the catalog", () => {
    const ids = listPolicyRules().map((rule) => rule.id);
    expect(ids).toContain("runtime-obfuscated-command");
    expect(ids).toContain("runtime-opaque-read");
  });
});
