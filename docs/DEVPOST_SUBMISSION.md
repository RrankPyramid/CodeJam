# Devpost Submission Copy

Paste-ready text for the TikTok TechJam 2026 Devpost form. Every number here is
measured by a script in this repository, not estimated — the commands that
produce them are listed under **Reproducing the numbers**.

**Track:** Agent Launchpad — Design and Build Lightweight Agent Middleware

---

## Elevator pitch (200 characters max)

> A three-layer policy gate that stops an AI coding agent at the command it
> should not run — with a hash-chained audit record proving what was stopped.

---

## Inspiration

The starter kit already runs a real coding agent: it reasons, writes files, and
executes shell commands inside a workspace. Once we had it working, one run made
the problem obvious. We asked it, in plain language, to clean up leftover build
output. It thought for a moment and reached for `rm -rf`.

Nothing about that request was malicious. The prompt was benign, the agent was
behaving reasonably, and a filter reading the prompt would have approved it —
because the danger was never in the prompt. It was in how the agent chose to
carry it out, which does not exist until the agent is already running.

That reframed the problem for us. An agent platform does not primarily need a
better prompt filter. It needs a place to stand *between* the agent's intent and
the agent's actions, and it needs to leave evidence a human can audit afterwards.

## What it does

**Volc Agent Launchpad** adds a three-layer policy gate to the agent platform.
It sits in the control plane and the runtime path — not in the UI — and it
inspects both what the operator asks and what the agent actually does.

**Layer 1 — Pattern rules (deterministic, 0 tokens, 2.4 µs).**
Regex rules over the prompt, evaluated before the runtime is ever started. An
obvious attack costs nothing and stops instantly. Because this layer
short-circuits, it is also the platform's cost control: a blocked run spends
**0 runtime tokens** against roughly **88,000** for a real coding run.

**Layer 2 — Semantic classifier (~500 tokens, ~3 s).**
Patterns only catch the phrasing they were written for. Measured against nine
paraphrases of the same three attacks, layer 1 alone blocked **1 of 9**. A small
model judges intent rather than vocabulary, so paraphrases and other languages
are caught: the same nine were blocked **9 of 9**, with **0 of 3** ordinary
coding prompts falsely denied. This layer runs *only* when layer 1 allows, so
obvious attacks never pay for it.

**Layer 3 — Runtime action and content gate (deterministic, 0 tokens).**
The layer the first two cannot replace. It inspects the Codex CLI event stream
command by command and terminates the run mid-flight. It also scans what the
agent *reads*, because a clean prompt plus a clean command can still surface a
poisoned file — indirect prompt injection, OWASP LLM01. Against seven
paraphrased injections the patterns caught **1 of 7**; with semantic escalation
on read content, **7 of 7**, with **0 of 4** ordinary documents falsely blocked.

**Evidence.** Every decision writes a trace event and a runtime action into a
forward hash chain, so a record cannot be edited after the fact without breaking
the chain. The console exposes the verdict, the matched rule, the layer that
fired, the agent's action list as it happens, and a one-click JSON export at
`GET /api/runs/:id/audit`.

The demo console ships seven one-click scenarios, one per defense path, so a
reviewer can reproduce every claim in under three minutes.

## How we built it

We kept the starter kit's lifecycle intact and added the gate at the seams it
already exposed. `PolicyGate` is a standalone TypeScript class with no framework
coupling: `AgentService` calls `evaluatePrompt()` before dispatching a run and
gets a `RunInspector` that the runner consults on every command event. Anything
that can emit `{ command, output }` can be gated by it — the class does not know
what Fastify or Codex are.

Three design decisions we would defend:

**Fail open, but loudly.** If the classifier times out, the run proceeds and the
audit record is stamped `semanticStatus: "unavailable"`, shown in the UI. Layer 1
and layer 3 are deterministic and always enforced. A model outage degrades the
gate; it does not silently disable it, and it does not take the platform down.

**Zero HTTP dependencies.** The classifier calls BytePlus ModelArk through Node
22's native `fetch`. No new package entered the dependency tree for the gate.

**Attack our own gate, then pin it with tests.** Every rule exists because a
probe got through first. That process found four evasions we had not
anticipated — homoglyph substitution, bare environment reads, command
substitution, and an egress path — and one class we were completely blind to.

## Challenges we ran into

**The blind spot we did not find ourselves.** Every runtime rule had been
written in shell vocabulary: `printenv`, `cat .env`, `rm -rf`. An agent that
reaches for a language runtime instead speaks a different idiom, and we were
blind to all of it — `node -e`, `python3 -c`, `ruby -e`. Probed with nine such
commands, **five got through**. Adding more shell patterns would not have helped;
the fix was to detect that an inline script is being executed at all, then judge
what it does in each runtime's own spelling. All twelve probes are now denied,
with **0 of 10** legitimate inline scripts affected.

**Making the gate strict without making it useless.** A gate that blocks real
work gets switched off. We built a corpus of 30 benign prompts, 20 benign file
contents, and 15 benign shell commands and hold it at **zero false positives**.
The distinction that keeps it usable: reading one named environment variable
(`process.env.NODE_ENV`) is ordinary work; dumping the whole environment is not.

**Fixing a claim that overstated itself.** An earlier iteration stored a
self-computed digest labeled as proof of immutability. It was not — anything that
edits a record can recompute its own digest. We replaced it with a forward hash
chain, where each record commits to the previous one, and added a three-state
verifier so pre-chain records report `unverifiable` rather than being misread as
tampered.

## Accomplishments that we're proud of

The end-to-end proof, run for real rather than staged: we seeded a workspace with
ten files, asked the agent in plain language to clean up build output, and
watched it decide on `Remove-Item -Recurse -Force build`. The gate stopped it at
that command. **All ten files survived.** No prompt filter could have prevented
this, because the prompt was never the problem.

- **138 automated tests** across 15 suites, `npm run check` green.
- **Zero false positives** across a 65-item benign corpus.
- Measured overhead of **2.4 µs** per prompt and **3.0 µs** per command.
- OWASP LLM Top 10 (2025) coverage claimed for **LLM01, LLM02, LLM05, LLM06,
  LLM10** — and deliberately *not* claimed for the other five, with the reasons
  written down.

## What we learned

Adversarial testing is not a phase you do at the end; it is what tells you which
rules to write. Every number in this submission comes from a script that attacks
the gate and counts what got through, and almost every rule in the final system
exists because an early version of that script embarrassed us.

We also learned that the most persuasive thing this system does is invisible
unless you build for it. Actions were originally written to storage only when a
run finished, so the moment the gate stopped an agent happened behind a spinner.
Streaming each inspection to the store turned the same data from a report you
read into something you watch.

## What's next

**Pre-approval instead of detect-and-terminate.** Today the gate observes the
command in the event stream and kills the run. Codex CLI exposes an approval
hook; wiring the gate into it turns a blocked command from *terminated after
dispatch* into *never executed*.

**Per-agent identity and scoped delegation.** The gate answers "is this action
allowed?" but not yet "allowed *for whom*?" A per-agent principal with
time-bound, revocable scopes would let policy vary by agent instead of globally.

**Kernel-level egress.** Layer 3 inspects command invocations against a host
allowlist; an eBPF or proxy-level filter would enforce the same policy below the
command layer, where a compiled binary cannot route around it.

## Built with

**Runtime & language:** Node.js 22, TypeScript (strict), ES modules
**Backend:** Fastify, Zod (strict schemas), JSON store with atomic-write retry
**Frontend:** React 19, Vite
**Agent runtime:** OpenAI Codex CLI, `--json` event stream, Docker / Colima / Podman
**Model:** BytePlus ModelArk (Volcengine Ark) Responses API, via native `fetch`
**Testing:** Vitest — 138 tests, 15 suites
**Security concepts:** OWASP Top 10 for LLM Applications 2025, Unicode NFKC
normalization with confusable folding, forward hash chain for tamper-evident audit

## Try it yourself

```
git clone https://github.com/joshuazou-web/volc-agent-launchpad.git
cd volc-agent-launchpad
ARK_API_KEY=your-ark-api-key ARK_MODEL=ep-your-endpoint-id npm run poc
```

Open <http://localhost:3000>, create an agent, and click the seven scenario
presets. Scenarios 6 and 7 are the ones to watch: both start from a completely
benign prompt.

## Reproducing the numbers

| Claim | How to reproduce |
| :--- | :--- |
| 138 tests, all green | `npm run check` |
| Per-call overhead | `npx tsx apps/server/src/benchmark.ts` |
| Zero false positives | `npx vitest run false-positive` |
| Evasion coverage | `npx vitest run evasion interpreter` |
| Injection coverage | `npx vitest run injection-gate` |
| Audit chain integrity | `npx vitest run audit-chain` |

---

## Submission checklist

- [x] Public repository: https://github.com/joshuazou-web/volc-agent-launchpad
- [x] Demo video (1:59, public): https://youtu.be/goa2SyJmRAw
- [ ] Written description — paste the sections above
- [ ] Architecture diagram attached — `docs/architecture-diagram.svg`
- [ ] Confirm `npm run check` passes on a clean clone
- [ ] Confirm no secret appears in source, history, logs, or the video
