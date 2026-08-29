# Workspace Version Control Delta Spec

## ADDED Requirements

### Requirement: Middleware-owned snapshots

The system SHALL manage Agent workspace snapshots as a first-class middleware
capability rather than requiring the Agent to call version-control commands.

#### Scenario: Snapshot is created before a run

- **WHEN** a user starts an Agent run
- **THEN** the system SHALL create a pre-run snapshot before invoking the runner
- **AND** the snapshot SHALL include the Agent ID, run ID, workspace reference,
  Codex thread ID, prompt, and creation time

#### Scenario: Snapshot storage is implementation-private

- **WHEN** the system stores a snapshot using git or another storage engine
- **THEN** the storage mechanism SHALL remain hidden behind the snapshot API
- **AND** the Agent SHALL NOT need to run git commands to make rollback work

### Requirement: Agent-requested mid-run checkpoints

The system SHALL allow an active Agent run to request named checkpoints through
a harness-controlled checkpoint API.

#### Scenario: Agent creates a checkpoint after a task

- **GIVEN** an Agent run is active
- **WHEN** the Agent requests a checkpoint with a label
- **THEN** the system SHALL create a checkpoint snapshot for the current
  workspace state
- **AND** the snapshot SHALL store the label, run ID, Agent ID, parent snapshot,
  workspace reference, and diff summary

#### Scenario: Checkpoint request is invalid

- **GIVEN** no Agent run is active for the request
- **WHEN** a checkpoint is requested
- **THEN** the system SHALL reject the request
- **AND** the rejection SHALL be recorded as audit or trace evidence

#### Scenario: Checkpoint has no file changes

- **GIVEN** an Agent run is active
- **WHEN** the Agent requests a checkpoint and the workspace tree has not changed
  since the latest snapshot
- **THEN** the system MAY record checkpoint metadata without creating a duplicate
  workspace object
- **AND** the UI SHALL make clear that the checkpoint had no file changes

### Requirement: Final run snapshot

The system SHALL create a final snapshot when an Agent run completes, fails, or
is cancelled.

#### Scenario: Successful run finalizes

- **WHEN** an Agent run completes successfully
- **THEN** the system SHALL create a final snapshot
- **AND** the snapshot SHALL include output status, usage when available, and a
  diff summary from the previous snapshot

#### Scenario: Failed run finalizes

- **WHEN** an Agent run fails
- **THEN** the system SHALL create a final snapshot if the workspace can be read
- **AND** the snapshot SHALL preserve redacted failure context for diagnosis

### Requirement: Rollback to snapshot

The system SHALL allow a user to rollback an Agent workspace to a selected
snapshot.

#### Scenario: User rolls back to a prior snapshot

- **GIVEN** an Agent is not currently running
- **WHEN** the user requests rollback to a snapshot for that Agent
- **THEN** the system SHALL restore the workspace to that snapshot's workspace
  reference
- **AND** the system SHALL restore the Agent conversation/session pointer to the
  snapshot's persisted model-visible context
- **AND** the system SHALL create a rollback snapshot for auditability

#### Scenario: User attempts rollback during active run

- **GIVEN** an Agent has an active run
- **WHEN** the user requests rollback
- **THEN** the system SHALL reject the rollback
- **AND** the workspace SHALL remain unchanged

### Requirement: Fork from snapshot

The system SHALL allow a user to fork from a prior snapshot without deleting the
later timeline.

#### Scenario: User forks a snapshot

- **WHEN** the user forks from a snapshot
- **THEN** the system SHALL create a new timeline branch from the selected
  snapshot
- **AND** later snapshots from the original timeline SHALL remain inspectable

### Requirement: Snapshot timeline UI

The browser UI SHALL show snapshots as a run timeline with diff and restore
actions.

#### Scenario: User inspects a run timeline

- **WHEN** a run has pre-run, checkpoint, and final snapshots
- **THEN** the UI SHALL show them in order
- **AND** each snapshot SHALL show label, kind, timestamp, changed file count,
  diff summary, and available actions

### Requirement: Lightweight implementation

The system SHALL implement a lightweight, local checkpoint manager inspired by
LangGraph concepts without requiring LangGraph as a runtime dependency.

#### Scenario: Developer reviews dependencies

- **WHEN** the feature is implemented
- **THEN** LangGraph SHALL NOT be required to run the Starter Kit
- **AND** the design SHALL document LangGraph only as conceptual inspiration for
  checkpoints, threads, time travel, and forking
