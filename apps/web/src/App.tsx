import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, ApiError, setAuthToken } from "./api";
import type {
  Agent,
  AgentRun,
  AgentSnapshot,
  Message,
  RunTrace,
  SnapshotDiff,
  SystemInfo,
  TraceSpan,
} from "./types";

const starterPrompts = [
  "Create a small TypeScript CLI that prints a weather summary from sample JSON.",
  "Inspect this workspace and explain what you would improve first.",
  "Build a responsive single-page todo app with tests.",
];

const emptyForm = {
  name: "",
  description: "",
  instructions:
    "Help me build and test software in this workspace. Keep changes small and explain the result.",
};

function formatTime(value: string): string {
  return new Intl.DateTimeFormat(undefined, {
    hour: "2-digit",
    minute: "2-digit",
  }).format(new Date(value));
}

function StatusPill({ status }: { status: Agent["status"] }) {
  return (
    <span className={"status status-" + status}>
      <span className="status-dot" />
      {status}
    </span>
  );
}

function formatSnapshotKind(kind: AgentSnapshot["kind"]): string {
  return kind.replace("_", " ");
}

function formatDuration(durationMs: number | null): string {
  if (durationMs === null) return "—";
  if (durationMs < 1000) return durationMs + " ms";
  return (durationMs / 1000).toFixed(durationMs < 10_000 ? 2 : 1) + " s";
}

function formatSpanType(type: TraceSpan["type"]): string {
  return type.replace("_", " ");
}

function formatUsage(usage: TraceSpan["usage"]): string | null {
  if (!usage) return null;
  const parts: string[] = [];
  if (usage.inputTokens !== undefined) parts.push(usage.inputTokens + " in");
  if (usage.cachedInputTokens !== undefined) {
    parts.push(usage.cachedInputTokens + " cached");
  }
  if (usage.outputTokens !== undefined) parts.push(usage.outputTokens + " out");
  return parts.length ? parts.join(" · ") + " tokens" : null;
}

/** Orders spans as a depth-first tree so children sit under their parent. */
function orderSpans(spans: TraceSpan[]): { span: TraceSpan; depth: number }[] {
  const byParent = new Map<string | null, TraceSpan[]>();
  const known = new Set(spans.map((span) => span.id));
  for (const span of spans) {
    const key =
      span.parentSpanId && known.has(span.parentSpanId) ? span.parentSpanId : null;
    byParent.set(key, [...(byParent.get(key) ?? []), span]);
  }
  const ordered: { span: TraceSpan; depth: number }[] = [];
  const walk = (parentId: string | null, depth: number) => {
    for (const span of byParent.get(parentId) ?? []) {
      ordered.push({ span, depth });
      walk(span.id, depth + 1);
    }
  };
  walk(null, 0);
  return ordered;
}

function Spinner() {
  return <span className="spinner" aria-label="Loading" />;
}

export default function App() {
  const [agents, setAgents] = useState<Agent[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [messages, setMessages] = useState<Message[]>([]);
  const [snapshots, setSnapshots] = useState<AgentSnapshot[]>([]);
  const [snapshotDiff, setSnapshotDiff] = useState<SnapshotDiff | null>(null);
  const [expandedSnapshotId, setExpandedSnapshotId] = useState<string | null>(null);
  const [trace, setTrace] = useState<RunTrace | null>(null);
  const [expandedSpanId, setExpandedSpanId] = useState<string | null>(null);
  const [failedOnly, setFailedOnly] = useState(false);
  const [traceOpen, setTraceOpen] = useState(false);
  const [snapshotsOpen, setSnapshotsOpen] = useState(false);
  const [system, setSystem] = useState<SystemInfo | null>(null);
  const [showCreate, setShowCreate] = useState(false);
  const [showSettings, setShowSettings] = useState(false);
  const [form, setForm] = useState(emptyForm);
  const [prompt, setPrompt] = useState("");
  const [activeRun, setActiveRun] = useState<AgentRun | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [authRequired, setAuthRequired] = useState<boolean | null>(null);
  const [authInput, setAuthInput] = useState("");
  const messageEnd = useRef<HTMLDivElement>(null);
  const selectedIdRef = useRef<string | null>(null);
  const mountedRef = useRef(true);
  const pollingRunIds = useRef(new Set<string>());
  selectedIdRef.current = selectedId;

  const selected = useMemo(
    () => agents.find((agent) => agent.id === selectedId) ?? null,
    [agents, selectedId],
  );

  const refreshAgents = useCallback(async () => {
    const { agents: next } = await api.listAgents();
    setAgents(next);
    setSelectedId((current) =>
      current && next.some((agent) => agent.id === current)
        ? current
        : (next[0]?.id ?? null),
    );
  }, []);

  const refreshMessages = useCallback(async (agentId: string) => {
    const result = await api.messages(agentId);
    if (mountedRef.current && selectedIdRef.current === agentId) {
      setMessages(result.messages);
    }
  }, []);

  const refreshSnapshots = useCallback(async (agentId: string) => {
    const result = await api.snapshots(agentId);
    if (mountedRef.current && selectedIdRef.current === agentId) {
      setSnapshots(result.snapshots);
    }
  }, []);

  const refreshTrace = useCallback(async (runId: string) => {
    try {
      const result = await api.runTrace(runId);
      if (mountedRef.current) setTrace(result.trace);
    } catch {
      // Missing trace evidence should not interrupt the Playground.
    }
  }, []);

  const bootstrap = useCallback(async () => {
    await Promise.all([refreshAgents(), api.system().then(setSystem)]);
  }, [refreshAgents]);

  useEffect(() => {
    mountedRef.current = true;
    void api
      .auth()
      .then(async ({ required }) => {
        if (!mountedRef.current) return;
        setAuthRequired(required);
        if (!required) await bootstrap();
      })
      .catch((reason) => setError(reason instanceof Error ? reason.message : String(reason)));
    return () => {
      mountedRef.current = false;
    };
  }, [bootstrap]);

  useEffect(() => {
    setActiveRun(null);
    setShowSettings(false);
    setSnapshotDiff(null);
    setExpandedSnapshotId(null);
    setTrace(null);
    setExpandedSpanId(null);
    if (!selectedId) {
      setMessages([]);
      setSnapshots([]);
      return;
    }
    void Promise.all([
      refreshMessages(selectedId),
      refreshSnapshots(selectedId),
      api.runs(selectedId),
    ])
      .then(([, , result]) => {
        if (selectedIdRef.current !== selectedId) return;
        const latest = result.runs[0] ?? null;
        setActiveRun(latest);
        if (latest) void refreshTrace(latest.id);
        if (latest && ["queued", "running"].includes(latest.status)) {
          void pollRun(latest.id, selectedId).catch((reason) =>
            setError(reason instanceof Error ? reason.message : String(reason)),
          );
        }
      })
      .catch((reason) =>
        setError(reason instanceof Error ? reason.message : String(reason)),
      );
  }, [refreshMessages, refreshSnapshots, refreshTrace, selectedId]);

  useEffect(() => {
    if (selected) {
      setForm({
        name: selected.name,
        description: selected.description,
        instructions: selected.instructions,
      });
    }
  }, [selected]);

  useEffect(() => {
    messageEnd.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages, activeRun]);

  const createAgent = async (event: React.FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const { agent } = await api.createAgent(form);
      await refreshAgents();
      setSelectedId(agent.id);
      setShowCreate(false);
      setForm(emptyForm);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : String(reason));
    } finally {
      setBusy(false);
    }
  };

  const saveAgent = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!selected) return;
    setBusy(true);
    setError(null);
    try {
      await api.updateAgent(selected.id, form);
      await refreshAgents();
      setShowSettings(false);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : String(reason));
    } finally {
      setBusy(false);
    }
  };

  const toggleAgent = async () => {
    if (!selected) return;
    setBusy(true);
    setError(null);
    try {
      if (selected.status === "stopped") {
        await api.startAgent(selected.id);
      } else {
        await api.stopAgent(selected.id);
      }
      await refreshAgents();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : String(reason));
    } finally {
      setBusy(false);
    }
  };

  const deleteAgent = async () => {
    if (!selected) return;
    if (!window.confirm("Delete " + selected.name + "? Its workspace will be archived.")) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await api.deleteAgent(selected.id);
      await refreshAgents();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : String(reason));
    } finally {
      setBusy(false);
    }
  };

  const pollRun = async (runId: string, agentId: string) => {
    if (pollingRunIds.current.has(runId)) return;
    pollingRunIds.current.add(runId);
    try {
      while (mountedRef.current) {
        await new Promise((resolve) => window.setTimeout(resolve, 900));
        if (!mountedRef.current) return;
        const result = await api.run(runId);
        if (selectedIdRef.current === agentId) setActiveRun(result.run);
        // Refresh while running so the trace builds up live during the demo.
        void refreshTrace(runId);
        if (!["queued", "running"].includes(result.run.status)) {
          await Promise.all([
            refreshMessages(agentId),
            refreshSnapshots(agentId),
            refreshAgents(),
            refreshTrace(runId),
          ]);
          return;
        }
      }
    } finally {
      pollingRunIds.current.delete(runId);
    }
  };

  const showSnapshotDiff = async (snapshot: AgentSnapshot) => {
    setError(null);
    try {
      if (expandedSnapshotId === snapshot.id) {
        setExpandedSnapshotId(null);
        setSnapshotDiff(null);
        return;
      }
      const result = await api.snapshotDiff(snapshot.id);
      setExpandedSnapshotId(snapshot.id);
      setSnapshotDiff(result.diff);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : String(reason));
    }
  };

  const rollbackSnapshot = async (snapshot: AgentSnapshot) => {
    if (!selected) return;
    if (!window.confirm("Rollback " + selected.name + " to " + snapshot.label + "?")) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await api.rollbackSnapshot(snapshot.id);
      await Promise.all([
        refreshAgents(),
        refreshMessages(selected.id),
        refreshSnapshots(selected.id),
      ]);
      setExpandedSnapshotId(null);
      setSnapshotDiff(null);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : String(reason));
    } finally {
      setBusy(false);
    }
  };

  const forkSnapshot = async (snapshot: AgentSnapshot) => {
    if (!selected) return;
    setBusy(true);
    setError(null);
    try {
      await api.forkSnapshot(snapshot.id);
      await Promise.all([
        refreshAgents(),
        refreshMessages(selected.id),
        refreshSnapshots(selected.id),
      ]);
      setExpandedSnapshotId(null);
      setSnapshotDiff(null);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : String(reason));
    } finally {
      setBusy(false);
    }
  };

  const sendMessage = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!selected || !prompt.trim()) return;
    const content = prompt.trim();
    setPrompt("");
    setError(null);
    try {
      const result = await api.sendMessage(selected.id, content);
      if (selectedIdRef.current === selected.id) {
        setMessages((current) => [...current, result.message]);
        setActiveRun(result.run);
        setTrace(null);
        setExpandedSpanId(null);
      }
      setAgents((current) =>
        current.map((agent) =>
          agent.id === selected.id ? { ...agent, status: "busy" } : agent,
        ),
      );
      await pollRun(result.run.id, selected.id);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : String(reason));
      setActiveRun(null);
      await refreshAgents();
    }
  };

  const unlock = async (event: React.FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setAuthToken(authInput);
    try {
      await bootstrap();
      setAuthRequired(false);
      setAuthInput("");
    } catch (reason) {
      if (reason instanceof ApiError && reason.status === 401) {
        setError("The access token is not valid.");
      } else {
        setError(reason instanceof Error ? reason.message : String(reason));
      }
    } finally {
      setBusy(false);
    }
  };

  if (authRequired === null) {
    return (
      <main className="auth-screen">
        <section className="auth-card" aria-live="polite">
          <div className="brand-mark">A</div>
          <span className="eyebrow">Agent Launchpad</span>
          <h1>Connecting to the control plane</h1>
          {error ? <div className="error-banner" role="alert">{error}</div> : <Spinner />}
        </section>
      </main>
    );
  }

  if (authRequired) {
    return (
      <main className="auth-screen">
        <form className="auth-card" onSubmit={unlock}>
          <div className="brand-mark">A</div>
          <span className="eyebrow">Agent Launchpad</span>
          <h1>Enter the access token</h1>
          <p>This shared demo token is configured by the platform operator.</p>
          {error && <div className="error-banner" role="alert">{error}</div>}
          <label>
            Access token
            <input
              autoFocus
              type="password"
              value={authInput}
              onChange={(event) => setAuthInput(event.target.value)}
              autoComplete="current-password"
              required
            />
          </label>
          <button className="button button-primary" disabled={busy || !authInput.trim()}>
            {busy ? <Spinner /> : "Open Launchpad"}
          </button>
        </form>
      </main>
    );
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">A</div>
          <div>
            <strong>Agent Launchpad</strong>
            <span>
              {system?.runtimeProvider === "container"
                ? "Local container · Codex CLI"
                : "ECS / Docker · Codex CLI"}
            </span>
          </div>
        </div>

        <button
          className="button button-primary create-button"
          onClick={() => {
            setForm(emptyForm);
            setShowCreate(true);
          }}
        >
          <span>＋</span> Create Agent
        </button>

        <div className="sidebar-label">
          <span>Your Agents</span>
          <span>{agents.length}</span>
        </div>
        <nav className="agent-list">
          {agents.map((agent) => (
            <button
              className={"agent-card " + (agent.id === selectedId ? "selected" : "")}
              key={agent.id}
              onClick={() => setSelectedId(agent.id)}
            >
              <div className="agent-avatar">{agent.name.slice(0, 1).toUpperCase()}</div>
              <div className="agent-card-copy">
                <strong>{agent.name}</strong>
                <span>{agent.description || "Coding Agent"}</span>
              </div>
              <span className={"mini-dot mini-" + agent.status} />
            </button>
          ))}
          {agents.length === 0 && (
            <div className="empty-sidebar">
              <span>◇</span>
              Create your first coding Agent.
            </div>
          )}
        </nav>

        <div className="runtime-card">
          <span className="eyebrow">Runtime</span>
          <strong>{system?.runtime ?? "Checking…"}</strong>
          <span>
            {system?.arkModel ?? "Ark model not configured"}
            {system?.containerEngine ? " · " + system.containerEngine : ""}
          </span>
        </div>
      </aside>

      <main className="main">
        {!system?.arkConfigured || !system?.codexAvailable ? (
          <div className="config-banner">
            <span>!</span>
            <div>
              <strong>Runtime configuration needed</strong>
              <p>
                {!system?.arkConfigured
                  ? "Set ARK_API_KEY and ARK_MODEL in .env before using the Playground."
                  : system.runtimeProvider === "container"
                    ? "The local container engine or Agent Runtime image is unavailable. Rerun npm run poc."
                    : "Codex CLI was not found. Use the Docker image or install @openai/codex."}
              </p>
            </div>
          </div>
        ) : null}

        {error && (
          <div className="error-banner" role="alert">
            <span>{error}</span>
            <button onClick={() => setError(null)}>×</button>
          </div>
        )}

        {selected ? (
          <>
            <header className="agent-header">
              <div>
                <div className="header-title-row">
                  <h1>{selected.name}</h1>
                  <StatusPill status={selected.status} />
                </div>
                <p>{selected.description || "A Codex coding Agent in an isolated workspace."}</p>
              </div>
              <div className="header-actions">
                <button
                  className="button button-ghost"
                  onClick={() => setShowSettings((value) => !value)}
                  disabled={busy || selected.status === "busy"}
                >
                  Settings
                </button>
                <button
                  className="button button-ghost"
                  onClick={toggleAgent}
                  disabled={busy}
                >
                  {selected.status === "stopped" ? "Start" : "Stop"}
                </button>
                <button
                  className="button button-danger"
                  onClick={deleteAgent}
                  disabled={busy || selected.status === "busy"}
                >
                  Delete
                </button>
              </div>
            </header>

            {showSettings && (
              <form className="settings-panel" onSubmit={saveAgent}>
                <div className="settings-title">
                  <div>
                    <span className="eyebrow">Agent configuration</span>
                    <h2>Instructions and identity</h2>
                  </div>
                  <button type="button" onClick={() => setShowSettings(false)}>×</button>
                </div>
                <div className="form-grid">
                  <label>
                    Name
                    <input
                      value={form.name}
                      onChange={(event) => setForm({ ...form, name: event.target.value })}
                      required
                      maxLength={80}
                    />
                  </label>
                  <label>
                    Description
                    <input
                      value={form.description}
                      onChange={(event) =>
                        setForm({ ...form, description: event.target.value })
                      }
                      maxLength={500}
                    />
                  </label>
                </div>
                <label>
                  System instructions
                  <textarea
                    value={form.instructions}
                    onChange={(event) =>
                      setForm({ ...form, instructions: event.target.value })
                    }
                    rows={5}
                    maxLength={10_000}
                  />
                </label>
                <div className="panel-footer">
                  <code>{selected.workspacePath}</code>
                  <button className="button button-primary" disabled={busy}>
                    {busy ? <Spinner /> : "Save changes"}
                  </button>
                </div>
              </form>
            )}

            <section className="playground">
              <div className="playground-topbar">
                <div>
                  <span className="eyebrow">Playground</span>
                  <h2>Build something with your Agent</h2>
                </div>
                <div className="session-info">
                  <span className="pulse" />
                  {selected.codexThreadId ? "Session connected" : "New session"}
                </div>
              </div>

              <div className="messages">
                {messages.length === 0 && !activeRun ? (
                  <div className="welcome">
                    <div className="welcome-orbit">
                      <div>⌁</div>
                    </div>
                    <h3>What should {selected.name} build?</h3>
                    <p>
                      The Agent can inspect files, write code, run commands, and continue the
                      same Codex session across messages.
                    </p>
                    <div className="prompt-grid">
                      {starterPrompts.map((item) => (
                        <button key={item} onClick={() => setPrompt(item)}>
                          <span>↗</span>
                          {item}
                        </button>
                      ))}
                    </div>
                  </div>
                ) : (
                  messages.map((message) => (
                    <article className={"message message-" + message.role} key={message.id}>
                      <div className="message-meta">
                        <strong>{message.role === "user" ? "You" : selected.name}</strong>
                        <span>{formatTime(message.createdAt)}</span>
                      </div>
                      <div className="message-body">{message.content}</div>
                    </article>
                  ))
                )}
                {activeRun && ["queued", "running"].includes(activeRun.status) && (
                  <article className="message message-assistant thinking">
                    <div className="message-meta">
                      <strong>{selected.name}</strong>
                      <span>working in the Agent workspace</span>
                    </div>
                    <div className="thinking-row">
                      <Spinner />
                      Codex is reading, editing, or running commands…
                    </div>
                  </article>
                )}
                {activeRun?.status === "failed" && (
                  <article className="run-error">
                    <strong>Run failed</strong>
                    <span>{activeRun.error}</span>
                  </article>
                )}
                <div ref={messageEnd} />
              </div>

              {trace && trace.spans.length > 0 && (
                <section className="trace-panel" aria-label="Run trace">
                  <div className="trace-heading">
                    <button
                      type="button"
                      className="panel-toggle"
                      aria-expanded={traceOpen}
                      onClick={() => setTraceOpen((current) => !current)}
                    >
                      <span
                        className={traceOpen ? "panel-caret open" : "panel-caret"}
                        aria-hidden="true"
                      >
                        ▸
                      </span>
                      <span className="eyebrow">Glass Box</span>
                      <strong>Run trace</strong>
                      <span className="panel-summary">
                        {trace.spans.length} steps
                        {trace.spans.some((span) => span.status === "failed") &&
                          " · " +
                            trace.spans.filter((span) => span.status === "failed")
                              .length +
                            " failed"}
                      </span>
                    </button>
                    {traceOpen && (
                      <div className="trace-heading-meta">
                        <code>trace {trace.traceId.slice(0, 8)}</code>
                        <button
                          type="button"
                          className={failedOnly ? "trace-filter active" : "trace-filter"}
                          onClick={() => setFailedOnly((current) => !current)}
                        >
                          {failedOnly ? "Showing failures" : "Failures only"}
                        </button>
                      </div>
                    )}
                  </div>
                  {traceOpen && (
                  <div className="trace-list">
                    {orderSpans(trace.spans)
                      .filter(({ span }) => !failedOnly || span.status === "failed")
                      .map(({ span, depth }) => {
                        const usage = formatUsage(span.usage);
                        const hasMetadata = Object.keys(span.metadata).length > 0;
                        return (
                          <article
                            key={span.id}
                            className={"trace-span trace-" + span.status}
                            style={{
                              marginInlineStart: (failedOnly ? 0 : depth * 18) + "px",
                            }}
                          >
                            <button
                              type="button"
                              className="trace-row"
                              disabled={!hasMetadata}
                              onClick={() =>
                                setExpandedSpanId(
                                  expandedSpanId === span.id ? null : span.id,
                                )
                              }
                            >
                              <span className={"trace-dot trace-dot-" + span.status} />
                              <span className="trace-type">
                                {formatSpanType(span.type)}
                              </span>
                              <strong className="trace-name">{span.name}</strong>
                              {usage && <span className="trace-usage">{usage}</span>}
                              <span className="trace-duration">
                                {formatDuration(span.durationMs)}
                              </span>
                            </button>
                            {span.error && <p className="trace-error">{span.error}</p>}
                            {span.type === "runtime_notice" &&
                              typeof span.metadata.detail === "string" && (
                                <p className="trace-notice">{span.metadata.detail}</p>
                              )}
                            {expandedSpanId === span.id && hasMetadata && (
                              <dl className="trace-metadata">
                                {Object.entries(span.metadata).map(([key, value]) => (
                                  <div key={key}>
                                    <dt>{key}</dt>
                                    <dd>
                                      {typeof value === "string"
                                        ? value
                                        : JSON.stringify(value)}
                                    </dd>
                                  </div>
                                ))}
                              </dl>
                            )}
                          </article>
                        );
                      })}
                  </div>
                  )}
                  {traceOpen &&
                    failedOnly &&
                    !trace.spans.some((span) => span.status === "failed") && (
                      <p className="trace-empty">No failed steps in this run.</p>
                    )}
                </section>
              )}

              {snapshots.length > 0 && (
                <section className="snapshot-panel" aria-label="Workspace snapshots">
                  <div className="snapshot-heading">
                    <button
                      type="button"
                      className="panel-toggle"
                      aria-expanded={snapshotsOpen}
                      onClick={() => setSnapshotsOpen((current) => !current)}
                    >
                      <span
                        className={snapshotsOpen ? "panel-caret open" : "panel-caret"}
                        aria-hidden="true"
                      >
                        ▸
                      </span>
                      <span className="eyebrow">Middleware snapshots</span>
                      <strong>Workspace timeline</strong>
                      <span className="panel-summary">
                        {snapshots.length} snapshots
                      </span>
                    </button>
                  </div>
                  {snapshotsOpen && (
                  <div className="snapshot-list">
                    {snapshots.slice(-8).map((snapshot) => (
                      <article className="snapshot-item" key={snapshot.id}>
                        <div className="snapshot-main">
                          <span className={"snapshot-kind kind-" + snapshot.kind}>
                            {formatSnapshotKind(snapshot.kind)}
                          </span>
                          <strong title={snapshot.label}>{snapshot.label}</strong>
                          <span>{formatTime(snapshot.createdAt)}</span>
                        </div>
                        <div className="snapshot-stats">
                          <span>
                            {snapshot.diffSummary.noFileChanges
                              ? "No file changes"
                              : snapshot.diffSummary.changedFiles + " files"}
                          </span>
                          <span>+{snapshot.diffSummary.additions}</span>
                          <span>-{snapshot.diffSummary.deletions}</span>
                        </div>
                        <div className="snapshot-actions">
                          <button type="button" onClick={() => void showSnapshotDiff(snapshot)}>
                            Diff
                          </button>
                          <button
                            type="button"
                            disabled={busy || selected.status === "busy"}
                            onClick={() => void rollbackSnapshot(snapshot)}
                          >
                            Rollback
                          </button>
                          <button
                            type="button"
                            disabled={busy || selected.status === "busy"}
                            onClick={() => void forkSnapshot(snapshot)}
                          >
                            Fork
                          </button>
                        </div>
                        {expandedSnapshotId === snapshot.id && snapshotDiff && (
                          <div className="snapshot-diff">
                            {snapshotDiff.files.length === 0 ? (
                              <span>No file changes in this snapshot.</span>
                            ) : (
                              snapshotDiff.files.slice(0, 8).map((file) => (
                                <div key={file.path}>
                                  <code>{file.path}</code>
                                  <span>{file.status}</span>
                                  <span>
                                    +{file.additions} / -{file.deletions}
                                  </span>
                                </div>
                              ))
                            )}
                          </div>
                        )}
                      </article>
                    ))}
                  </div>
                  )}
                </section>
              )}

              <form className="composer" onSubmit={sendMessage}>
                <textarea
                  value={prompt}
                  onChange={(event) => setPrompt(event.target.value)}
                  onKeyDown={(event) => {
                    if (event.key === "Enter" && !event.shiftKey) {
                      event.preventDefault();
                      event.currentTarget.form?.requestSubmit();
                    }
                  }}
                  placeholder={
                    selected.status === "stopped"
                      ? "Start this Agent to continue…"
                      : "Describe what you want the Agent to do…"
                  }
                  disabled={
                    selected.status === "stopped" ||
                    selected.status === "busy" ||
                    activeRun != null && ["queued", "running"].includes(activeRun.status)
                  }
                  rows={3}
                />
                <div className="composer-footer">
                  <span>
                    Enter to send · Shift + Enter for newline · {system?.codexSandboxMode ?? "checking sandbox"}
                  </span>
                  <button
                    className="send-button"
                    disabled={
                      !prompt.trim() ||
                      selected.status === "stopped" ||
                      selected.status === "busy" ||
                      (activeRun != null && ["queued", "running"].includes(activeRun.status))
                    }
                    aria-label="Send message"
                  >
                    ↑
                  </button>
                </div>
              </form>
            </section>
          </>
        ) : (
          <div className="no-agent">
            <div className="no-agent-art">A</div>
            <span className="eyebrow">Agent Launchpad</span>
            <h1>Your runtime is ready for an Agent.</h1>
            <p>Create a workspace, give Codex a job, and continue the conversation here.</p>
            <button
              className="button button-primary"
              onClick={() => {
                setForm(emptyForm);
                setShowCreate(true);
              }}
            >
              Create your first Agent
            </button>
          </div>
        )}
      </main>

      {showCreate && (
        <div className="modal-backdrop" onMouseDown={() => setShowCreate(false)}>
          <form
            className="modal"
            onSubmit={createAgent}
            onMouseDown={(event) => event.stopPropagation()}
          >
            <div className="modal-heading">
              <div>
                <span className="eyebrow">New workspace</span>
                <h2>Create an Agent</h2>
                <p>Each Agent gets a persistent folder and a resumable Codex session.</p>
              </div>
              <button type="button" onClick={() => setShowCreate(false)}>×</button>
            </div>
            <label>
              Name
              <input
                autoFocus
                placeholder="Frontend Builder"
                value={form.name}
                onChange={(event) => setForm({ ...form, name: event.target.value })}
                required
                maxLength={80}
              />
            </label>
            <label>
              Description
              <input
                placeholder="Builds polished React prototypes"
                value={form.description}
                onChange={(event) =>
                  setForm({ ...form, description: event.target.value })
                }
                maxLength={500}
              />
            </label>
            <label>
              Instructions
              <textarea
                value={form.instructions}
                onChange={(event) =>
                  setForm({ ...form, instructions: event.target.value })
                }
                rows={6}
                maxLength={10_000}
              />
            </label>
            <div className="modal-footer">
              <button
                type="button"
                className="button button-ghost"
                onClick={() => setShowCreate(false)}
              >
                Cancel
              </button>
              <button className="button button-primary" disabled={busy}>
                {busy ? <Spinner /> : "Create Agent"}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
