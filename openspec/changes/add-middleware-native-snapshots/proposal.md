# Add Middleware-Native Agent Snapshots

## Summary

Build lightweight, harness-owned version control for Agent workspaces. Each run
becomes a recoverable workspace timeline with pre-run, agent-requested mid-run,
and final snapshots. Agents may request named checkpoints during long tasks, but
the middleware owns the persistence, diffing, rollback, fork, and resume
semantics.

This uses LangGraph as inspiration for checkpoints, threads, time travel, and
forking, but keeps the implementation small and local to the Starter Kit instead
of replacing the runtime with LangGraph.

## Motivation

Today, coding agents treat version control as an external tool. They call `git`
through the shell, often inside worktrees, and rollback depends on the agent
using the tool correctly. Codex also does not expose a first-class revert
function, so undoing already-applied agent edits is awkward.

The platform should make rollback deterministic by ingraining version control
into the harness/middleware. This unlocks more agent autonomy because every
long-running task can be broken into named checkpoints that users can inspect,
revert, fork, or resume from.

## Goals

- Make version control a middleware primitive, not an agent-visible plugin.
- Create a pre-run snapshot before each Agent run.
- Allow the Agent to request named mid-run checkpoints for task boundaries.
- Create a final snapshot after each completed, failed, or cancelled run.
- Store workspace state, diff metadata, run context, and conversation/session
  pointers per snapshot.
- Let users inspect snapshot timelines and rollback to a selected snapshot.
- Preserve enough model-visible context to continue from a snapshot.

## Non-Goals

- Do not introduce LangGraph as a hard runtime dependency.
- Do not expose raw `git` commands as the product interface.
- Do not build a full distributed VCS.
- Do not guarantee recovery of private model chain-of-thought.
- Do not support collaborative multi-user merging in this change.

## User Value

The unique selling point is that version control is built into the middleware.
Compared with git as an agent tool, the harness can guarantee deterministic
checkpoints, reliable rollback, task-level diffs, and resume continuity even
when the agent forgets, fails, or behaves unexpectedly.

## Assumptions

- The initial implementation can use git internally as a storage engine.
- Snapshots persist model-visible state: transcript references, Codex thread ID,
  run ID, prompt, checkpoint label, trace context, and summaries. They do not
  persist hidden chain-of-thought.
- Mid-run checkpoints can be requested through a small harness-controlled API or
  structured runtime event.
