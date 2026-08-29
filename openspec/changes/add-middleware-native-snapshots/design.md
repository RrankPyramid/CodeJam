# Design: Middleware-Native Agent Snapshots

## Background

LangGraph is relevant because it treats agent execution as checkpointable state:
threads can be replayed, forked, and resumed from prior checkpoints. This change
borrows that mental model but applies it to the Starter Kit's operational state:
workspace files, diffs, run metadata, trace events, and conversation continuity.

The key distinction:

```text
LangGraph checkpoints graph state.
This middleware checkpoints graph-like context plus filesystem state.
```

## Architecture

```text
User prompt
  |
  v
AgentService
  |
  v
Workspace Transaction Manager
  |  beginRunSnapshot()
  v
AgentRunner / Runtime
  |  checkpoint(label, reason)
  v
Workspace Transaction Manager
  |  finalRunSnapshot()
  v
Snapshot Store
  |-- workspace tree / commit
  |-- diff metadata
  |-- run and trace context
  |-- Codex thread pointer
  |-- model-visible summary
```

The Agent sees a normal workspace. It may request a checkpoint by calling a
semantic harness operation, not by running `git`.

## Lightweight DIY Model

Implement a small local checkpoint layer rather than adopting LangGraph:

```ts
interface SnapshotManager {
  beginRun(input: BeginRunInput): Promise<Snapshot>;
  createCheckpoint(input: CheckpointInput): Promise<Snapshot>;
  finalizeRun(input: FinalizeRunInput): Promise<Snapshot>;
  rollbackTo(snapshotId: string): Promise<Snapshot>;
  forkFrom(snapshotId: string): Promise<Snapshot>;
  diff(fromSnapshotId: string, toSnapshotId: string): Promise<SnapshotDiff>;
}
```

The manager can use git internally for content storage:

- initialize each Agent workspace as an internal repo if needed
- create commits or commit-tree objects for snapshots
- tag or record snapshot IDs in the JSON store
- compute diffs with internal git commands
- restore files from selected trees during rollback

Git remains an implementation detail. The API, UI, and Agent instructions talk
about snapshots, checkpoints, rollback, and fork.

## Snapshot Model

```ts
type SnapshotKind = "pre_run" | "checkpoint" | "final" | "rollback" | "fork";

interface AgentSnapshot {
  id: string;
  agentId: string;
  runId: string | null;
  parentSnapshotId: string | null;
  kind: SnapshotKind;
  label: string;
  reason: string | null;
  workspaceRef: string;
  codexThreadId: string | null;
  prompt: string | null;
  modelVisibleSummary: string | null;
  traceSpanId: string | null;
  diffSummary: SnapshotDiffSummary;
  createdAt: string;
}
```

`workspaceRef` may be a git commit hash, tree hash, or later a content-addressed
filesystem snapshot.

## Mid-Run Checkpoints

Long runs need task-level checkpoints. The Agent should be instructed to create
checkpoints at natural boundaries:

- after finishing investigation
- after completing backend changes
- after completing frontend changes
- after tests pass
- before risky refactors

The middleware enforces safety:

- maximum checkpoints per run
- maximum label and reason length
- redact secrets from labels, reasons, and metadata
- ignore no-op checkpoints when the workspace tree is unchanged
- reject checkpoint requests outside an active run
- record failed checkpoint attempts as trace/audit events

## Runtime Integration Options

### Option A: Harness Command File

Expose a small file or local endpoint inside the runtime:

```text
.harness/checkpoint-request.jsonl
```

The Agent writes a structured request. The host watches or reads requests and
creates snapshots.

Pros: simple, language-agnostic.
Cons: needs careful validation and deduplication.

### Option B: Wrapped CLI Command

Place a `checkpoint` helper on PATH inside the runtime:

```bash
checkpoint "backend API complete"
```

The helper calls the host-controlled snapshot API.

Pros: easy for agents to use.
Cons: must ensure it cannot mutate version storage directly.

### Option C: Parse Structured Agent Events

Ask the Agent to emit a structured event in the Codex stream.

Pros: no extra filesystem API.
Cons: less deterministic because it depends on model output format.

Recommended MVP: Option B if the container/runtime wrapper is easy to mount;
otherwise Option A.

## Rollback and Resume

Rollback should restore both workspace state and active conversation context:

```text
rollback(snapshotId)
  restore workspace tree
  set agent.codexThreadId to snapshot.codexThreadId
  mark later snapshots as superseded, not deleted
  create rollback snapshot for auditability
```

Fork creates a new branch of history from a snapshot without destroying the
existing path.

Hidden model chain-of-thought is not recoverable and should not be claimed.
Resume continuity comes from persisted model-visible state: thread ID,
transcript, summary, run metadata, and trace observations.

## API Surface

```http
GET /api/agents/:id/snapshots
GET /api/snapshots/:id/diff
POST /api/snapshots/:id/rollback
POST /api/snapshots/:id/fork
```

Internal runtime endpoint:

```http
POST /internal/runs/:runId/checkpoints
```

The internal endpoint must not be reachable from the browser.

## UI

Show a snapshot timeline near the Playground:

```text
Run 42
  S0 pre-run
  S1 investigation complete
  S2 backend complete
  S3 frontend complete
  S4 final
```

Each snapshot entry should show:

- label
- kind
- timestamp
- changed files count
- additions/deletions
- associated run status
- rollback action
- fork action
- diff view

## Risks

- Restoring files without reverting conversation context creates confusing
  resumes.
- Letting agents run raw git keeps the old failure mode.
- Too many checkpoints can slow long runs and clutter the UI.
- Git commands must be carefully wrapped so user data outside the workspace is
  never touched.
- Partial hunk rollback is useful but can wait until after the MVP.
