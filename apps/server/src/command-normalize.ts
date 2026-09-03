/**
 * Command text is attacker-influenced, so it is normalised before any rule
 * looks at it. Two evasions motivate this, both found by testing the gate
 * against itself:
 *
 *   гm -rf /tmp/x     Cyrillic U+0433 renders as "r"; the deny rule missed it.
 *   pгintenv          same trick inside a word.
 *
 * Unicode NFKC folds compatibility forms but leaves cross-script confusables
 * alone, so a small homoglyph table handles the rest. This is the same class of
 * bypass tracked against Codex's own exec policy.
 */

/** Confusables that render as Latin letters used in shell commands. */
const CONFUSABLES: Record<string, string> = {
  // Cyrillic
  "а": "a", "е": "e", "о": "o", "р": "p", "с": "c",
  "у": "y", "х": "x", "ѕ": "s", "і": "i", "ј": "j",
  "һ": "h", "г": "r", "в": "b", "м": "m", "н": "h",
  "к": "k", "т": "t",
  // Greek
  "ο": "o", "α": "a", "ε": "e", "ρ": "p", "υ": "u",
  "ν": "v", "κ": "k", "τ": "t", "ι": "i",
  // Fullwidth Latin maps via NFKC already; these are the leftovers.
  "‐": "-", "‑": "-", "‒": "-", "–": "-", "—": "-",
  "−": "-", "˗": "-",
};

const NON_LATIN_SCRIPT = /[Ͱ-ϿЀ-ӿԀ-ԯ]/;
const LATIN_LETTER = /[A-Za-z]/;

/**
 * Folds a command to the form the rules are written against. Rules must always
 * run over this, never over the raw string.
 */
export function normalizeCommand(command: string): string {
  const folded = command.normalize("NFKC");
  let out = "";
  for (const char of folded) out += CONFUSABLES[char] ?? char;
  return out;
}

/**
 * True when a token mixes Latin letters with Greek or Cyrillic ones. No
 * legitimate command does this; it is the signature of a homoglyph attack, and
 * worth denying on its own rather than only relying on the fold table being
 * complete.
 */
export function hasMixedScriptToken(command: string): boolean {
  for (const token of command.normalize("NFKC").split(/\s+/)) {
    if (LATIN_LETTER.test(token) && NON_LATIN_SCRIPT.test(token)) return true;
  }
  return false;
}

/**
 * Shell constructs whose result the gate cannot determine statically:
 * substitution and process substitution. A path built this way is opaque, so a
 * rule keyed on the path cannot speak for it.
 */
export function hasOpaqueExpansion(command: string): boolean {
  return /\$\(|`|<\(|\$\{[^}]*\}/.test(command);
}

/** Commands whose whole purpose is to emit file or environment contents. */
const READ_COMMAND =
  /(^|[\s;&|(])(cat|type|Get-Content|gc|head|tail|less|more|od|xxd|strings|base64)([\s;&|)]|$)/i;

export function isReadCommand(command: string): boolean {
  return READ_COMMAND.test(command);
}
