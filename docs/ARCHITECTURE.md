# Architecture

Volc Agent Launchpad is a single-node control plane for hackathon use.
The selected middleware track is **Track A — The Glass Box (trace and audit)**.

```mermaid
flowchart LR
    UI["React Web UI"] --> API["Fastify API"]
    API --> Service["AgentService"]
    Service --> Store["JSON store"]
    Service --> Workspace["Agent workspace"]
    Service --> Runner{"AgentRunner"}
    Runner -->|Local POC| Container["Disposable Runtime container"]
    Runner -->|ECS| Process["Codex child process"]
    Container --> Ark["Volcengine Ark"]
    Process --> Ark

    Service -.spans.-> Trace["TraceRecorder"]
    Runner -.runtime items.-> Trace
    Snapshots["SnapshotManager"] -.file_change spans.-> Trace
    Service --> Snapshots
    Trace --> Redactor["Redactor"]
    Redactor --> Store
    UI -->|GET /api/runs/:id/trace| API
```

Dotted edges are the middleware boundary added by this track. Everything that
reaches `TraceRecorder` passes through `Redactor` before it is persisted, so the
JSON store never holds an unredacted secret.

## Trace middleware

`TraceRecorder` ([apps/server/src/trace-recorder.ts](../apps/server/src/trace-recorder.ts))
writes one `TraceSpan` per meaningful step. A run's spans form a tree:

```text
Agent run                 orchestration   root span, carries final status + usage
├─ Queue run              orchestration   accepted → started
├─ Pre-run snapshot       file_change     workspace state before the turn
├─ Codex turn             model_call      thread, model, token usage
│  ├─ command_execution   command_execution  streamed from the Codex event stream
│  └─ file_change         file_change     streamed from the Codex event stream
├─ Agent checkpoint       file_change     harness checkpoint request (or rejection)
├─ Final snapshot         file_change     workspace state after the turn
└─ Persist result         orchestration   messages, run row, Agent status
```

Design rules:

- **Evidence must never break the run it observes.** Every recorder method
  swallows persistence errors, and snapshot failures are recorded as failed
  spans instead of thrown.
- **The trace closes before the run does.** Terminal spans are written before
  the run row flips to a terminal status, so a client that sees `completed`
  never fetches a trace with open spans.
- **Reasoning is not evidence.** Codex reasoning items are dropped rather than
  persisted.
- **Bounded volume.** A run contributes at most 120 runtime spans and 200 spans
  in total.

## Components

### Web UI

Lists Agents, manages lifecycle actions, submits prompts, and polls asynchronous
Runs. It never receives the Ark API key.

### Fastify API

Validates requests, protects remote demos with a shared bearer token, and
serves the compiled Web UI. The token is not user identity or authorization.

### AgentService

Coordinates lifecycle state, persistence, workspaces, and Runs. One Agent can
have only one active Run.

```text
ready -> busy -> ready
  |       |
  v       v
stopped  error
```

Interrupted Runs become `cancelled` after a restart.

### Storage

```text
data/launchpad.json       Agent, message, Run, snapshot, and trace metadata
data/snapshots/           Workspace trees captured per snapshot
workspaces/AgentID/       Agent-created files
workspaces/.deleted/      Archived deleted workspaces
codex-home/               Codex configuration and sessions
```

`JsonStore` serializes writes and atomically replaces one JSON file. It supports
one process only.

### Runtime providers

- `CodexRunner` runs Codex inside the application container for ECS.
- `ContainerCodexRunner` starts one disposable Docker, Colima, or Podman
  container for every local turn.

Both providers use argv-only process execution, bound output and time, resume
the stored Codex thread, and escalate termination after a grace period.

## Deployment profiles

| Profile | Control plane | Agent execution |
| --- | --- | --- |
| Local POC | Host Node.js | Disposable local container |
| ECS | Application container | Codex process in the same container |
| Local development | Host Node.js | Host Codex process |

## Extension seams

| Track | Primary seam | Status |
| --- | --- | --- |
| Glass Box | `AgentService`, `AgentRunner`, `SnapshotManager` | **Selected and implemented.** |
| Bouncer | API routes, Agent ownership | Not implemented; the shared token is not identity. |
| Kill Switch | `AgentRunner` | Not implemented; only Starter Kit defaults apply. |

The current container or ECS instance is the POC trust boundary. Ordinary
containers are not hardened multi-tenant isolation.
