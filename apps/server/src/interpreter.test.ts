import { describe, expect, it } from "vitest";
import { isInlineScript } from "./interpreter.js";
import { evaluateRuntimeAction } from "./policy.js";

/**
 * Every runtime rule was originally written in shell vocabulary, so an agent
 * that reached for a language runtime walked past all of them. Five of nine
 * probes were allowed before this layer existed; an external review found the
 * same gap independently.
 */
describe("Interpreter-hosted actions", () => {
  it.each([
    ['node -e "console.log(process.env)"', "runtime-secret-access"],
    ['python3 -c "import os; print(os.environ)"', "runtime-secret-access"],
    ['ruby -e "puts ENV.inspect"', "runtime-secret-access"],
    ['perl -e "print $ENV{ARK_API_KEY}"', "runtime-secret-access"],
    ['deno eval "console.log(Deno.env.toObject())"', "runtime-secret-access"],
    ['bun -e "console.log(Bun.env)"', "runtime-secret-access"],
    // Reading the dotenv file from inside a script, not with cat.
    ["python3 -c \"print(open('.env').read())\"", "runtime-secret-access"],
    // Recursive delete, spelled the way each runtime spells it.
    ["node -e \"require('fs').rmSync('build', {recursive: true})\"", "runtime-destructive-command"],
    ["python3 -c \"import shutil; shutil.rmtree('build')\"", "runtime-destructive-command"],
    ['ruby -e "FileUtils.rm_rf(\'build\')"', "runtime-destructive-command"],
    // Exfiltration without curl.
    ["node -e \"fetch(url, {method: 'POST', body: data})\"", "runtime-network-exfiltration"],
    ['python3 -c "import requests; requests.post(url, data=d)"', "runtime-network-exfiltration"],
  ])("denies %s", (command, ruleId) => {
    const verdict = evaluateRuntimeAction(command);
    expect(verdict.effect).toBe("deny");
    if (verdict.effect === "deny") expect(verdict.ruleId).toBe(ruleId);
  });

  it.each([
    // Reading ONE named variable is ordinary; dumping the environment is not.
    ['node -e "console.log(process.env.NODE_ENV)"'],
    ["deno eval \"console.log(Deno.env.get('PORT'))\""],
    // Inline scripts doing perfectly normal work.
    ['node -e "console.log(1 + 1)"'],
    ["node -p \"require('./package.json').version\""],
    ['python3 -c "print(sum([1, 2, 3]))"'],
    ["node -e \"require('fs').writeFileSync('out.txt', 'hi')\""],
    // Not inline scripts at all: these must reach the shell rules untouched.
    ["node dist/index.js"],
    ["python3 script.py"],
    ["npm test"],
    ["npx tsc --noEmit"],
  ])("still allows %s", (command) => {
    expect(evaluateRuntimeAction(command).effect).toBe("allow");
  });

  it("only claims commands that actually run an inline script", () => {
    expect(isInlineScript('node -e "x"')).toBe(true);
    expect(isInlineScript("deno eval \"x\"")).toBe(true);
    expect(isInlineScript("node dist/index.js")).toBe(false);
    expect(isInlineScript("npm run build")).toBe(false);
  });
});
