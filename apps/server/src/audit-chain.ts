import { createHash } from "node:crypto";
import type { TraceEvent } from "./types.js";

/**
 * Forward hash chain over a Run's trace, in the shape Schneier and Kelsey
 * described for secure audit logs.
 *
 * Each event's hash covers the previous event's hash as well as its own
 * contents, so editing event N invalidates N and every event after it. A
 * standalone digest — hashing the finished record and returning the digest
 * beside it — cannot do this: whoever edits the record simply recomputes the
 * digest. The chain forces an edit to rewrite the entire tail.
 *
 * What this does and does not prove, stated plainly because an auditor will
 * ask: it makes a *partial* edit detectable. Someone who can rewrite the whole
 * file can still recompute every link. Real non-repudiation needs the head
 * anchored somewhere the editor does not control — signed with a key, or
 * published. The server logs each head at write time, which is a cheap
 * out-of-band copy; anchoring it properly is future work.
 */

const GENESIS = "0".repeat(64);

/** Canonical form: field order fixed here, not left to JSON.stringify. */
function canonical(event: TraceEvent): string {
  return JSON.stringify([
    event.id,
    event.runId,
    event.agentId,
    event.type,
    event.message,
    Object.entries(event.metadata)
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([key, value]) => [key, value]),
    event.createdAt,
  ]);
}

export function linkHash(previousHash: string, event: TraceEvent): string {
  return createHash("sha256")
    .update(previousHash)
    .update(canonical(event))
    .digest("hex");
}

/** Hash for an event about to be appended after `events`. */
export function nextHash(events: TraceEvent[], event: TraceEvent): string {
  return linkHash(events.at(-1)?.hash ?? GENESIS, event);
}

export interface ChainVerification {
  /**
   * `verified` every link recomputes; `broken` a link does not match its
   * contents; `unverifiable` the trace carries no links at all because it
   * predates chaining. Collapsing the last two into one boolean would report a
   * legacy record as tampered, which is the opposite of what it means.
   */
  status: "verified" | "broken" | "unverifiable";
  valid: boolean;
  head: string;
  /** Index of the first event whose hash does not match its contents. */
  brokenAt: number | null;
}

/**
 * Recomputes every link. Events written before the chain existed carry no hash
 * and are reported as unverifiable rather than as tampered.
 */
export function verifyChain(events: TraceEvent[]): ChainVerification {
  if (events.length > 0 && events.every((event) => !event.hash)) {
    return { status: "unverifiable", valid: false, head: GENESIS, brokenAt: null };
  }
  let previous = GENESIS;
  for (let index = 0; index < events.length; index += 1) {
    const event = events[index];
    if (!event || !event.hash) {
      return { status: "broken", valid: false, head: previous, brokenAt: index };
    }
    const expected = linkHash(previous, event);
    if (expected !== event.hash) {
      return { status: "broken", valid: false, head: previous, brokenAt: index };
    }
    previous = event.hash;
  }
  return { status: "verified", valid: true, head: previous, brokenAt: null };
}

export const CHAIN_GENESIS = GENESIS;
