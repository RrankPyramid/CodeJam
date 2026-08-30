import type { AgentSnapshot } from "./types.js";

const defaultSummaryLength = 60;

/**
 * Condenses a Playground prompt into a short task name.
 *
 * Snapshot labels are read by the engineer who wrote the prompt, so the label
 * has to answer "which of my tasks was this?" at a glance. Code fences and
 * inline backticks are stripped because a pasted snippet is never a useful
 * name for the task that contains it.
 */
export function summarizePrompt(
  prompt: string | null,
  maxLength = defaultSummaryLength,
): string {
  const cleaned = (prompt ?? "")
    .replace(/```[\s\S]*?```/g, " ")
    .replace(/`([^`]+)`/g, "$1")
    .replace(/\s+/g, " ")
    .trim();
  if (!cleaned) return "untitled task";

  // Prefer the first sentence, unless it is too short to identify the task.
  const [firstSentence] = cleaned.split(/(?<=[.!?])\s+/);
  const base =
    firstSentence && firstSentence.length >= 16 ? firstSentence : cleaned;
  const trimmed = base.replace(/[.\s]+$/, "");
  if (trimmed.length <= maxLength) return trimmed;

  const cut = trimmed.slice(0, maxLength);
  const lastSpace = cut.lastIndexOf(" ");
  const wordSafe = lastSpace > maxLength * 0.6 ? cut.slice(0, lastSpace) : cut;
  return wordSafe.replace(/[,;:.\s]+$/, "") + "…";
}

/**
 * Names the point in time a snapshot represents, for use inside rollback and
 * fork labels. "before" and "after" matter more to the user than the snapshot
 * kind: they are choosing which version of their workspace to return to.
 */
export function snapshotPointPhrase(snapshot: AgentSnapshot): string {
  const summary = summarizePrompt(snapshot.prompt);
  switch (snapshot.kind) {
    case "pre_run":
      return 'before "' + summary + '"';
    case "final":
      return 'after "' + summary + '"';
    case "checkpoint":
      return 'checkpoint "' + snapshot.label + '"';
    default:
      return '"' + snapshot.label + '"';
  }
}
