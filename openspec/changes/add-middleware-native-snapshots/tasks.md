# Tasks

## 1. Snapshot Data Model

- [x] 1.1 Add `AgentSnapshot`, `SnapshotKind`, and diff summary types.
- [x] 1.2 Extend the JSON database with a `snapshots` collection.
- [x] 1.3 Add store initialization/migration for older database files.
- [x] 1.4 Persist parent snapshot and timeline branch metadata.

## 2. Snapshot Manager

- [x] 2.1 Add a `SnapshotManager` service with begin, checkpoint, finalize,
  rollback, fork, and diff methods.
- [x] 2.2 Use git internally or another local content store behind the service.
- [x] 2.3 Ensure storage implementation details are not exposed to Agents or the
  browser API.
- [x] 2.4 Detect no-op checkpoints where the workspace tree has not changed.

## 3. Run Lifecycle Integration

- [x] 3.1 Create a pre-run snapshot before invoking `AgentRunner.run`.
- [x] 3.2 Create a final snapshot for completed, failed, and cancelled runs.
- [x] 3.3 Store Codex thread ID and model-visible resume context on snapshots.
- [x] 3.4 Block rollback and fork operations while an Agent is busy.

## 4. Mid-Run Checkpoint API

- [x] 4.1 Choose the MVP checkpoint mechanism: wrapped CLI helper or harness
  command file.
- [x] 4.2 Validate checkpoint labels and reasons.
- [x] 4.3 Enforce maximum checkpoint count per run.
- [x] 4.4 Redact secrets from checkpoint metadata before persistence.
- [x] 4.5 Record invalid checkpoint requests as trace or audit evidence.

## 5. Rollback and Fork

- [x] 5.1 Implement workspace restore from a selected snapshot.
- [x] 5.2 Restore the Agent conversation/session pointer from snapshot metadata.
- [x] 5.3 Create rollback snapshots for auditability.
- [x] 5.4 Implement fork metadata without deleting the original timeline.

## 6. API

- [x] 6.1 Add `GET /api/agents/:id/snapshots`.
- [x] 6.2 Add `GET /api/snapshots/:id/diff`.
- [x] 6.3 Add `POST /api/snapshots/:id/rollback`.
- [x] 6.4 Add `POST /api/snapshots/:id/fork`.
- [x] 6.5 Add an internal-only checkpoint endpoint or runtime channel.

## 7. UI

- [x] 7.1 Add frontend snapshot and diff types.
- [x] 7.2 Add API client methods for snapshot timeline, diff, rollback, and fork.
- [x] 7.3 Render a snapshot timeline in the Playground.
- [x] 7.4 Show checkpoint labels, kind, timestamp, changed file count, and diff
  summary.
- [x] 7.5 Add rollback and fork actions with clear disabled states.

## 8. Tests and Documentation

- [x] 8.1 Test pre-run and final snapshot creation.
- [x] 8.2 Test agent-requested mid-run checkpoint creation.
- [x] 8.3 Test rollback restores workspace files and Codex thread pointer.
- [x] 8.4 Test rollback rejection during active runs.
- [x] 8.5 Test checkpoint metadata redaction.
- [x] 8.6 Update README to highlight middleware-native version control as the
  feature USP.
- [x] 8.7 Document LangGraph as inspiration, not a required dependency.
