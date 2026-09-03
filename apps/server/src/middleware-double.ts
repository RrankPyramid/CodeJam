import type { AuditEntryDTO, MiddlewareClient } from "./middleware-client.js";

/**
 * A `MiddlewareClient` that allows everything, for suites whose subject is the
 * policy gate rather than Bulkhead.
 *
 * `AgentService` now requires a Bulkhead client: an Agent cannot be created
 * without a capability set, which is the point of that design. The gate suites
 * still need to construct the service, so they pass this and keep asserting on
 * what they are actually about.
 *
 * Reads are reported as tainted, matching the real sidecar's behaviour for
 * anything arriving through `workspace/shared/`. That keeps the double honest:
 * a gate test cannot accidentally depend on content being clean when the real
 * system would have marked it.
 */
export class AllowAllMiddleware implements MiddlewareClient {
  async registerAgent(): Promise<void> {}

  async revokeAgent(): Promise<void> {}

  async authorizeRuntime(): Promise<{ allowed: boolean; reason: string }> {
    return { allowed: true, reason: "test double allows every dispatch" };
  }

  async readSharedDoc(
    _agentId: string,
    _resourcePath: string,
    content: string,
  ): Promise<{ tainted: boolean; origin: string | null; content: string }> {
    return { tainted: true, origin: "read_shared_doc:test-double", content };
  }

  async notify(): Promise<{ allowed: boolean; reason: string }> {
    return { allowed: true, reason: "test double allows every notify" };
  }

  async getAudit(): Promise<{ entries: AuditEntryDTO[]; chainValid: boolean }> {
    return { entries: [], chainValid: true };
  }
}
