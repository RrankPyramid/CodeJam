import { randomUUID } from "node:crypto";
import { HttpError } from "./errors.js";
import type { Redactor } from "./redact.js";
import { JsonStore } from "./store.js";
import type {
  RunTrace,
  RunUsage,
  TraceSpan,
  TraceSpanStatus,
  TraceSpanType,
} from "./types.js";

const now = () => new Date().toISOString();

/** Keeps one runaway run from filling the JSON store with runtime spans. */
const maxSpansPerRun = 200;

export interface SpanContext {
  traceId: string;
  runId: string;
  agentId: string;
}

interface StartSpanInput extends SpanContext {
  parentSpanId: string | null;
  type: TraceSpanType;
  name: string;
  startedAt?: string;
  metadata?: Record<string, unknown>;
}

interface EndSpanInput {
  status: TraceSpanStatus;
  error?: string | null;
  usage?: RunUsage | null;
  metadata?: Record<string, unknown>;
  completedAt?: string;
}

/**
 * Records correlated spans for one Agent run.
 *
 * Every method swallows persistence failures on purpose: a trace is evidence
 * about a run, and losing evidence must never be able to fail the run itself.
 */
export class TraceRecorder {
  constructor(
    private readonly store: JsonStore,
    private readonly redactor: Redactor,
  ) {}

  async startSpan(input: StartSpanInput): Promise<TraceSpan> {
    const span: TraceSpan = {
      id: randomUUID(),
      traceId: input.traceId,
      runId: input.runId,
      agentId: input.agentId,
      parentSpanId: input.parentSpanId,
      type: input.type,
      name: this.redactor.text(input.name),
      status: "running",
      startedAt: input.startedAt ?? now(),
      completedAt: null,
      durationMs: null,
      error: null,
      usage: null,
      metadata: this.redactor.metadata(input.metadata ?? {}),
    };
    await this.persist((database) => {
      if (this.spanCount(database.traceSpans, span.runId) >= maxSpansPerRun) {
        return;
      }
      database.traceSpans.push(span);
    });
    return span;
  }

  async endSpan(spanId: string, input: EndSpanInput): Promise<void> {
    const completedAt = input.completedAt ?? now();
    await this.persist((database) => {
      const span = database.traceSpans.find((item) => item.id === spanId);
      if (!span) return;
      span.status = input.status;
      span.completedAt = completedAt;
      span.durationMs = Math.max(
        0,
        new Date(completedAt).getTime() - new Date(span.startedAt).getTime(),
      );
      span.error = this.redactor.optional(input.error);
      span.usage = input.usage ?? span.usage;
      span.metadata = {
        ...span.metadata,
        ...this.redactor.metadata(input.metadata ?? {}),
      };
    });
  }

  /** Records an already-finished step in a single write. */
  async recordSpan(
    input: StartSpanInput &
      Pick<EndSpanInput, "status" | "error" | "usage" | "completedAt">,
  ): Promise<TraceSpan> {
    const startedAt = input.startedAt ?? now();
    const completedAt = input.completedAt ?? now();
    const span: TraceSpan = {
      id: randomUUID(),
      traceId: input.traceId,
      runId: input.runId,
      agentId: input.agentId,
      parentSpanId: input.parentSpanId,
      type: input.type,
      name: this.redactor.text(input.name),
      status: input.status,
      startedAt,
      completedAt,
      durationMs: Math.max(
        0,
        new Date(completedAt).getTime() - new Date(startedAt).getTime(),
      ),
      error: this.redactor.optional(input.error),
      usage: input.usage ?? null,
      metadata: this.redactor.metadata(input.metadata ?? {}),
    };
    await this.persist((database) => {
      if (this.spanCount(database.traceSpans, span.runId) >= maxSpansPerRun) {
        return;
      }
      database.traceSpans.push(span);
    });
    return span;
  }

  listRunSpans(runId: string): TraceSpan[] {
    return this.store
      .snapshot()
      .traceSpans.filter((span) => span.runId === runId)
      .sort((left, right) => left.startedAt.localeCompare(right.startedAt));
  }

  getRunTrace(runId: string): RunTrace {
    const run = this.store.snapshot().runs.find((item) => item.id === runId);
    if (!run) throw new HttpError(404, "Run not found");
    return {
      traceId: run.traceId,
      runId: run.id,
      agentId: run.agentId,
      spans: this.listRunSpans(runId),
    };
  }

  private spanCount(spans: TraceSpan[], runId: string): number {
    return spans.reduce((total, span) => (span.runId === runId ? total + 1 : total), 0);
  }

  private async persist(
    mutation: (database: { traceSpans: TraceSpan[] }) => void,
  ): Promise<void> {
    try {
      await this.store.mutate(mutation);
    } catch {
      // Tracing is best-effort evidence and must not break the run it observes.
    }
  }
}
