# Bulkhead (middleware core)

Capability + taint middleware kernel, standard library only, Python 3.10+.

This directory is the portable core: three primitives (`Capability`, `Tainted`,
`AuditChain`) and a `Kernel` that mediates every tool call through them. It has
no dependency on the Agent Launchpad control plane above it — see
[`sidecar.py`](./sidecar.py) for the thin HTTP layer that exposes it to the
Node/TypeScript server, and [`../../docs/BULKHEAD.md`](../../docs/BULKHEAD.md)
for how the two are wired together and why.

```bash
python -m unittest discover -s tests   # 38 tests, adversarial by construction
python sidecar.py                       # run the mediation API standalone
```

## The idea

Almost every prompt-injection defence is a classifier: read the text, guess
whether it's an attack, hope the guess is right. Bulkhead doesn't classify
anything. It assumes the injection succeeds and makes the attempt structurally
impossible to complete:

> Authority comes from capabilities, not from text. Data that entered from
> outside can never leave through a sink. Every attempt, allowed or denied, is
> committed to a hash chain.

## What it does

| layer | rule |
| --- | --- |
| **authorize** | deny by default; the call must match a held, HMAC-signed, unexpired capability naming one tool and one resource scope |
| **budget** | per-agent call ceiling and delegation depth ceiling |
| **egress** | data labelled as external cannot reach a tool declared as a `sink`, unless that sink explicitly opted in |
| **audit** | every decision appended to a SHA-256 hash chain |

See the module docstrings in `bulkhead/core.py` and `bulkhead/kernel.py` for
the full design rationale — they're written as documentation, not just code.

## Honest limitations

- **Taint is coarse.** A single label with an origin, not a lattice; no
  declassification path other than a sink opting in wholesale.
- **`sink` and `source` are declarations a human makes.** Mislabel a tool and
  the guarantee is gone.
- **In-process only.** The audit chain and capability set live in the
  sidecar's memory; a restart clears them. A real deployment wants an
  append-only store and a KMS-backed signer.
- **The HTTP boundary to Node is a new trust seam.** The sidecar binds to
  127.0.0.1 by default and is meant to run on the same host as the control
  plane, not across a network you don't control.

How this kernel is actually put to work against the Agent Launchpad control
plane — including where the taint story is necessarily approximate once an
LLM's free-form output is involved — is documented in
[`../../docs/BULKHEAD.md`](../../docs/BULKHEAD.md), under "Honest limitations."
