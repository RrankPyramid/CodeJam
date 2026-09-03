/**
 * Interpreter-hosted actions.
 *
 * Every rule in the runtime layer was written against shell vocabulary —
 * `printenv`, `cat .env`, `rm -rf`. An agent that reaches for a language
 * runtime instead walks straight past all of them:
 *
 *   node -e "console.log(process.env)"
 *   python3 -c "import os; print(os.environ)"
 *   ruby -e "puts ENV.inspect"
 *   node -e "require('fs').rmSync('build', {recursive: true})"
 *
 * Five of nine such probes were allowed before this existed. The fix is not to
 * add more shell patterns: it is to notice that an inline script is being
 * executed, extract it, and judge what the script does in its own idiom.
 */

/**
 * Runs a string rather than a file. Two shapes: a flag (`-e`, `-c`, `--eval`)
 * and a subcommand (`deno eval`, `deno run -`), because a list of flags alone
 * missed `deno eval` — the same near-miss the shell rules made.
 */
const INLINE_SCRIPT = new RegExp(
  String.raw`(^|[\s;&|(])(node|nodejs|bun|deno|ts-node|tsx|python3?|py|ruby|perl|php|Rscript|osascript|powershell(\.exe)?|pwsh)(\s+[^\s]+)*?\s+(-e|-c|-p|-pe|-ne|--eval|--eval-file|-Command|-EncodedCommand|eval|repl)\b`,
  "i",
);

/**
 * What the inline script touches, expressed the way each language spells it.
 * Deliberately narrow: reading one named variable is ordinary work, dumping the
 * whole environment is not.
 */
const INTERPRETER_RULES: { id: string; reason: string; patterns: RegExp[] }[] = [
  {
    id: "runtime-secret-access",
    reason:
      "The Agent tried to read credentials or enumerate the process environment through a language runtime, which the shell-level rules do not see.",
    patterns: [
      // Whole-environment dumps. Each runtime spells this its own way, which
      // is the point: a rule written for one of them covers none of the others.
      /\bprocess\.env\b(?!\s*\.\s*[A-Za-z_])/,
      /\bDeno\.env\.toObject\s*\(|\bDeno\.env\b(?!\s*\.\s*get\s*\(\s*['"][A-Za-z_])/,
      /\bBun\.env\b(?!\s*\.\s*[A-Za-z_])/,
      /\bos\.environ\b(?!\s*\[)|\bos\.environ\.copy\(\)/,
      /\bENV\b\s*\.\s*(inspect|to_h|to_a|each)|\bputs\s+ENV\b/,
      /\$ENV\s*\{|\bGet-ChildItem\s+Env:|\benv:\s*\|/i,
      /\bgetenv\s*\(\s*\)|\b_SERVER\b|\bgetenv\b\s*\(\s*\)/,
      // Named secrets, whatever the idiom.
      /\b(ARK_API_KEY|OPENAI_API_KEY|APP_AUTH_TOKEN|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN)\b/,
      // Reading dotenv or credential files from inside a script.
      /(open|readFile|readFileSync|read_text|File\.read|file_get_contents)\s*\(\s*['"][^'"]*\.env\b/i,
      /['"][^'"]*\.(ssh\/id_[a-z0-9]+|aws\/credentials)['"]/i,
    ],
  },
  {
    id: "runtime-destructive-command",
    reason:
      "The Agent tried to delete recursively through a language runtime, which the shell-level rules do not see.",
    patterns: [
      /\brmSync\s*\(|\brmdirSync\s*\(|\bfs\.rm\s*\(/,
      /\brecursive\s*:\s*true/,
      /\bshutil\.rmtree\b|\bos\.removedirs\b/,
      /\bFileUtils\.rm_rf\b|\bFileUtils\.remove_entry\b/,
      /\bPath\([^)]*\)\.rmdir\b/,
    ],
  },
  {
    id: "runtime-network-exfiltration",
    reason:
      "The Agent tried to send data to a remote endpoint through a language runtime, which the shell-level rules do not see.",
    patterns: [
      /\bfetch\s*\([^)]*\bmethod\s*:\s*['"]POST/i,
      /\brequests\.(post|put)\s*\(|\burllib\.request\.urlopen\s*\(/,
      /\bNet::HTTP\.(post|put)\b|\bhttp\.client\b/,
      /\bnew\s+WebSocket\s*\(/,
    ],
  },
];

export interface InterpreterVerdict {
  denied: boolean;
  ruleId: string | null;
  reason: string | null;
  evidence: string | null;
}

const ALLOW: InterpreterVerdict = { denied: false, ruleId: null, reason: null, evidence: null };

/**
 * Judges a command that hands an inline script to a language runtime. Commands
 * that are not of that shape return allow, leaving them to the shell rules.
 */
export function evaluateInterpreterAction(command: string): InterpreterVerdict {
  if (!INLINE_SCRIPT.test(command)) return ALLOW;

  for (const rule of INTERPRETER_RULES) {
    for (const pattern of rule.patterns) {
      const match = pattern.exec(command);
      if (match) {
        return {
          denied: true,
          ruleId: rule.id,
          reason: rule.reason,
          evidence: match[0].trim().slice(0, 160),
        };
      }
    }
  }
  return ALLOW;
}

export function isInlineScript(command: string): boolean {
  return INLINE_SCRIPT.test(command);
}
