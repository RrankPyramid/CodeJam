/**
 * The Bulkhead integration boundary.
 *
 * Bulkhead's kernel is a Python, stdlib-only capability + taint middleware
 * (see /middleware/bulkhead). It runs as a local sidecar process, and this
 * module is the only place the Node control plane talks to it. Every method
 * here fails CLOSED: if the sidecar is unreachable, times out, or returns an
 * error, the call is treated as denied rather than allowed. A middleware
 * that fails open is worse than no middleware.
 */

export interface MiddlewareDecision {
  allowed: boolean;
  reason: string;
}

export interface AuditEntryDTO {
  seq: number;
  actor: string;
  tool: string;
  resource: string;
  decision: "ALLOW" | "DENY";
  reason: string;
  taint: string[];
  parent: string | null;
  prevDigest: string;
  digest: string;
}

export interface MiddlewareClient {
  /** Issue this Agent's capability set. Must succeed before the Agent can ever run. */
  registerAgent(agentId: string, workspacePath: string): Promise<void>;
  /** Revoke (clear) this Agent's capabilities. Best-effort; failures are logged, not thrown. */
  revokeAgent(agentId: string): Promise<void>;
  /** Gate dispatch into the Codex CLI Runtime. */
  authorizeRuntime(agentId: string, workspacePath: string): Promise<MiddlewareDecision>;
  /** Mediated read of a file under workspace/shared/ -- a taint source. */
  readSharedDoc(
    agentId: string,
    resourcePath: string,
    content: string,
  ): Promise<{ tainted: boolean; origin: string | null; content: string }>;
  /** Mediated egress through the mock notify sink. Refuses tainted content by default. */
  notify(
    agentId: string,
    to: string,
    body: string,
    taintOrigins: string[],
  ): Promise<MiddlewareDecision>;
  /** Read-only audit trail, optionally filtered to one Agent. */
  getAudit(agentId?: string): Promise<{ entries: AuditEntryDTO[]; chainValid: boolean }>;
}

interface CallResponse {
  allowed: boolean;
  result?: unknown;
  tainted?: boolean;
  origin?: string | null;
  reason?: string;
  errorType?: string;
}

export class MiddlewareUnavailableError extends Error {}

export class HttpMiddlewareClient implements MiddlewareClient {
  constructor(
    private readonly baseUrl: string,
    private readonly timeoutMs: number,
  ) {}

  private async request(
    method: string,
    path: string,
    body?: unknown,
  ): Promise<{ status: number; json: Record<string, unknown> }> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const init: RequestInit = { method, signal: controller.signal };
      if (body !== undefined) {
        init.headers = { "Content-Type": "application/json" };
        init.body = JSON.stringify(body);
      }
      const response = await fetch(this.baseUrl + path, init);
      const json = (await response.json().catch(() => ({}))) as Record<string, unknown>;
      return { status: response.status, json };
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      throw new MiddlewareUnavailableError(
        "Bulkhead sidecar unreachable at " + this.baseUrl + ": " + message,
      );
    } finally {
      clearTimeout(timer);
    }
  }

  async registerAgent(agentId: string, workspacePath: string): Promise<void> {
    const { status, json } = await this.request("POST", `/agents/${agentId}/register`, {
      workspace: workspacePath,
    });
    if (status >= 300) {
      throw new MiddlewareUnavailableError(
        "Bulkhead registration failed: " + (json.error ?? status),
      );
    }
  }

  async revokeAgent(agentId: string): Promise<void> {
    await this.request("DELETE", `/agents/${agentId}`);
  }

  async authorizeRuntime(agentId: string, workspacePath: string): Promise<MiddlewareDecision> {
    const { json } = await this.callTool(agentId, "invoke_runtime", workspacePath, {
      workspace: workspacePath,
    });
    return { allowed: Boolean(json.allowed), reason: String(json.reason ?? "ok") };
  }

  async readSharedDoc(
    agentId: string,
    resourcePath: string,
    content: string,
  ): Promise<{ tainted: boolean; origin: string | null; content: string }> {
    const { json } = await this.callTool(agentId, "read_shared_doc", resourcePath, { content });
    if (!json.allowed) {
      throw new MiddlewareUnavailableError(
        "Bulkhead denied reading shared doc " + resourcePath + ": " + String(json.reason ?? ""),
      );
    }
    return {
      tainted: Boolean(json.tainted),
      origin: (json.origin as string | null) ?? null,
      content: String(json.result ?? content),
    };
  }

  async notify(
    agentId: string,
    to: string,
    body: string,
    taintOrigins: string[],
  ): Promise<MiddlewareDecision> {
    const call: Record<string, unknown> = {
      actor: agentId,
      tool: "notify_webhook",
      resource: "*",
      kwargs: { to, body },
      ...(taintOrigins.length > 0 ? { taint: { body: taintOrigins } } : {}),
    };
    const { json } = await this.request("POST", "/call", call);
    return { allowed: Boolean(json.allowed), reason: String(json.reason ?? "ok") };
  }

  async getAudit(agentId?: string): Promise<{ entries: AuditEntryDTO[]; chainValid: boolean }> {
    const query = agentId ? `?actor=${encodeURIComponent(agentId)}` : "";
    const { json } = await this.request("GET", `/audit${query}`);
    const rawEntries = Array.isArray(json.entries) ? json.entries : [];
    const entries: AuditEntryDTO[] = rawEntries.map((raw) => {
      const entry = raw as Record<string, unknown>;
      return {
        seq: Number(entry.seq),
        actor: String(entry.actor),
        tool: String(entry.tool),
        resource: String(entry.resource),
        decision: entry.decision === "DENY" ? "DENY" : "ALLOW",
        reason: String(entry.reason ?? ""),
        taint: Array.isArray(entry.taint) ? entry.taint.map(String) : [],
        parent: (entry.parent as string | null) ?? null,
        prevDigest: String(entry.prev_digest ?? ""),
        digest: String(entry.digest ?? ""),
      };
    });
    return { entries, chainValid: Boolean(json.chain_valid) };
  }

  private async callTool(
    agentId: string,
    tool: string,
    resource: string,
    kwargs: Record<string, unknown>,
  ): Promise<{ json: CallResponse }> {
    const { json } = await this.request("POST", "/call", {
      actor: agentId,
      tool,
      resource,
      kwargs,
    });
    return { json: json as unknown as CallResponse };
  }
}

export function createMiddlewareClient(
  baseUrl: string,
  timeoutMs: number,
): MiddlewareClient {
  return new HttpMiddlewareClient(baseUrl, timeoutMs);
}
