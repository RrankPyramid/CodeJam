# Knowledge Base: Glass Box Trace and Audit

This KB is based on the first concrete hackathon problem statement: Track A,
The Glass Box (Trace and Audit).

## Problem Summary

The Starter Kit can create Agents and run Codex tasks, but a failed run is hard
to diagnose. The Glass Box track asks the team to make each Agent run
understandable by recording correlated trace and audit evidence across the
backend and runtime path.

The judge should be able to answer this question within 30 seconds:

> Why did this Agent fail?

## Selected Track

- Track: Glass Box
- Theme: Trace and audit
- Mission: Make an Agent run understandable
- Middleware boundary: Control plane and Agent Runner execution path
- Primary user: A reviewer watching a three-minute live demo

## Required Outcome

The application must show a visual timeline or tree for a real Agent run. The
trace must identify meaningful steps, their status, timing, errors, and
available model usage. Secrets must be redacted before events are stored or
shown in the browser.

## Minimum Requirements

1. Define stable IDs:
   - `agentId`
   - `runId`
   - `traceId`
   - `spanId`

2. Capture at least three meaningful step types:
   - `orchestration`: backend lifecycle and queue/run/complete transitions
   - `model_call`: Codex or Ark model invocation metadata and usage when
     available
   - `command_execution`: shell command or runtime operation evidence when
     available
   - Optional: `file_change`, `workspace_event`, `redaction`

3. Store useful event fields:
   - status
   - start time
   - end time
   - duration
   - error detail
   - token usage when available
   - parent span relationship

4. Show evidence in the browser:
   - timeline or tree per run
   - step status
   - duration
   - failing step and diagnostic context
   - token usage if present

5. Redact secrets:
   - API keys
   - bearer tokens
   - passwords
   - configured secret values
   - values matching common secret patterns

## Non-Goals

- Do not replace the model.
- Do not rebuild the UI or control plane.
- Do not create a generic log page without run correlation.
- Do not store or display raw secrets.
- Do not rely only on static demo screens.

## Current Starter Kit Surface

Relevant backend files:

- `apps/server/src/agent-service.ts`
  - owns Agent CRUD, message creation, run lifecycle, and status transitions
  - calls `runner.run(...)`
  - stores run output, error, and usage

- `apps/server/src/types.ts`
  - defines `AgentRun`, `RunUsage`, `AgentRunner`, and persisted database shape

- `apps/server/src/store.ts`
  - JSON persistence layer

- `apps/server/src/app.ts`
  - Fastify API routes

- `apps/server/src/codex-runner.ts`
  - local Codex CLI runner

- `apps/server/src/container-codex-runner.ts`
  - container-backed Codex runner

Relevant frontend files:

- `apps/web/src/App.tsx`
  - Agent list, Playground, active run state, run polling, settings modal

- `apps/web/src/api.ts`
  - typed API client

- `apps/web/src/types.ts`
  - frontend type mirrors

## Proposed Data Model

Add persisted trace records to the database.

```ts
export type TraceSpanStatus = "running" | "completed" | "failed" | "cancelled";

export type TraceSpanType =
  | "orchestration"
  | "model_call"
  | "command_execution"
  | "file_change"
  | "redaction";

export interface TraceSpan {
  id: string;
  traceId: string;
  runId: string;
  agentId: string;
  parentSpanId: string | null;
  type: TraceSpanType;
  name: string;
  status: TraceSpanStatus;
  startedAt: string;
  completedAt: string | null;
  durationMs: number | null;
  error: string | null;
  usage: RunUsage | null;
  metadata: Record<string, unknown>;
}
```

Extend `Database`:

```ts
export interface Database {
  version: 1;
  agents: Agent[];
  messages: Message[];
  runs: AgentRun[];
  traceSpans: TraceSpan[];
}
```

If schema migration is needed, initialize `traceSpans` to an empty array when
loading older store files.

## Trace Lifecycle

1. User sends a prompt.
2. Backend creates `runId` and `traceId`.
3. Backend records root orchestration span:
   - name: `Agent run`
   - status: `running`
4. Backend records child orchestration events:
   - `Validate request`
   - `Queue run`
   - `Start runner`
   - `Persist result`
5. Runner records runtime span:
   - local process or container Codex invocation
6. On success:
   - mark spans completed
   - attach usage to model/runtime span when available
7. On failure:
   - mark failing span failed
   - store redacted error context
   - mark root span failed
8. UI fetches spans for the selected run and renders the trace.

## Redaction Rules

Redaction must happen before persistence and before UI response serialization.

Recommended redactor behavior:

- Replace exact configured secret values with `[REDACTED]`.
- Replace bearer tokens with `Bearer [REDACTED]`.
- Replace common key formats:
  - `ARK_API_KEY=...`
  - `OPENAI_API_KEY=...`
  - `AK=...`
  - `SK=...`
  - `password=...`
  - `token=...`
- Preserve enough context to debug the step.

Example:

```text
Before: command failed with ARK_API_KEY=abc123
After:  command failed with ARK_API_KEY=[REDACTED]
```

## Backend API Shape

Add a read endpoint:

```http
GET /api/runs/:runId/trace
```

Response:

```json
{
  "traceId": "trace-id",
  "runId": "run-id",
  "spans": []
}
```

Optional filtering:

```http
GET /api/runs/:runId/trace?status=failed
```

## UI Behavior

Add a trace panel near the active or selected run.

Minimum useful display:

- root run status
- ordered span list or nested tree
- duration per span
- type badge
- usage badge when present
- failed span highlighted
- expandable redacted metadata

Avoid a standalone page that is disconnected from the Playground. The trace
should be reachable directly after a run completes or fails.

## Demo Script

Positive case:

1. Create or select an Agent.
2. Run a simple coding task, such as:

```text
Create a small TypeScript function that adds two numbers and add a test for it.
```

3. Open the trace panel.
4. Show completed orchestration, runner/model, and persistence spans.
5. Point out duration and token usage if available.

Failure case:

1. Run a task that predictably fails, such as:

```text
Run a command that does not exist, then explain the failure.
```

2. Open the trace panel.
3. Show the failed span.
4. Explain the redacted error detail and why the run failed.

Secret redaction case:

1. Configure a known fake secret in the app config or test fixture.
2. Trigger an error containing the fake secret.
3. Show that stored trace metadata and UI output contain `[REDACTED]`.

## Acceptance Checklist

- [ ] README names Glass Box as the selected track.
- [ ] Every run has a stable `traceId`.
- [ ] Every trace has correlated `agentId`, `runId`, and `spanId`.
- [ ] At least three meaningful step types are captured.
- [ ] Failed runs identify the failing step.
- [ ] Trace UI shows status, duration, error detail, and usage when available.
- [ ] Redaction is tested before persistence.
- [ ] Automated tests cover trace creation and failure recording.
- [ ] No secrets appear in source, logs, traces, screenshots, or browser output.

## Suggested Implementation Order

1. Add trace types and store migration.
2. Add a small trace recorder service.
3. Instrument `AgentService.executeRun`.
4. Instrument the runner boundary around Codex invocation.
5. Add redaction utility and unit tests.
6. Add `GET /api/runs/:runId/trace`.
7. Add frontend trace types and API client method.
8. Render the trace panel in the Playground.
9. Add success, failure, and redaction tests.
10. Update README with selected track, demo steps, and limitations.

## Risks and Trade-Offs

- Codex CLI may not expose every internal tool call in structured form. If so,
  record the runner invocation as a span and parse only stable output fields.
- Token usage may be unavailable for some failures. Show `Unavailable` rather
  than inventing values.
- Redaction must prefer false positives over leaking secrets.
- A narrow end-to-end trace is better than broad but unreliable observability.

## Definition of Done

The feature is done when a reviewer can run the local POC, trigger one
successful run and one failed run, open the browser trace evidence for each, and
identify the failing step without reading server logs.
