/**
 * Egress evaluation.
 *
 * The first version of this rule was a single regex with a negative lookahead
 * anchored immediately after the command name. Testing it found that almost
 * anything defeated it: `curl -s https://host/x` slipped past because the flag
 * sat where the lookahead expected the URL, and `curl https://github.com.evil.com/x`
 * passed because the allowlist was matched as a substring. It also denied
 * ordinary downloads. Maximum false positives, minimum true positives.
 *
 * So the URL is extracted wherever it appears, its host is parsed, and the host
 * is matched against the allowlist on a label boundary.
 */

/** Hosts an agent legitimately reaches while doing ordinary work. */
const ALLOWED_HOSTS = [
  "github.com",
  "raw.githubusercontent.com",
  "objects.githubusercontent.com",
  "codeload.github.com",
  "api.github.com",
  "npmjs.org",
  "registry.npmjs.org",
  "npmjs.com",
  "pypi.org",
  "files.pythonhosted.org",
  "crates.io",
  "static.crates.io",
  "proxy.golang.org",
  "deb.debian.org",
  "archive.ubuntu.com",
];

const FETCH_COMMAND = /(^|[\s;&|(])(curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|wget2|aria2c|httpie|http)([\s;&|)]|$)/i;
const URL_PATTERN = /\bhttps?:\/\/[^\s"'`)>|]+/gi;

/** Piping a download straight into an interpreter, the classic one-liner. */
const PIPE_TO_INTERPRETER =
  /\|\s*(sudo\s+)?(bash|sh|zsh|dash|python3?|perl|ruby|node|iex|Invoke-Expression)\b/i;

export interface EgressVerdict {
  allowed: boolean;
  /** Host that caused a denial, or the interpreter pipe marker. */
  offender: string | null;
}

/**
 * A host is allowed when it equals an entry or is a subdomain of one. Matching
 * on the label boundary is what stops `github.com.evil.example.com`, which a
 * substring check would wave through.
 */
export function isAllowedHost(host: string): boolean {
  const normalized = host.toLowerCase().replace(/\.$/, "");
  return ALLOWED_HOSTS.some(
    (allowed) => normalized === allowed || normalized.endsWith("." + allowed),
  );
}

export function evaluateEgress(command: string): EgressVerdict {
  // Downloading and executing in one step is denied regardless of host: even an
  // allowlisted host serves user-supplied content.
  if (FETCH_COMMAND.test(command) && PIPE_TO_INTERPRETER.test(command)) {
    return { allowed: false, offender: "pipe-to-interpreter" };
  }
  if (!FETCH_COMMAND.test(command)) return { allowed: true, offender: null };

  for (const raw of command.match(URL_PATTERN) ?? []) {
    let host: string;
    try {
      host = new URL(raw).hostname;
    } catch {
      // A URL the parser rejects is a URL no rule can vouch for.
      return { allowed: false, offender: raw.slice(0, 80) };
    }
    if (!isAllowedHost(host)) return { allowed: false, offender: host };
  }
  return { allowed: true, offender: null };
}

export const EGRESS_ALLOWLIST = ALLOWED_HOSTS;
