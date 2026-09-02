"""Bulkhead sidecar: exposes the Kernel over a tiny stdlib-only HTTP API.

The Agent Launchpad control plane (apps/server, Node/TypeScript) is a
different language runtime than Bulkhead's kernel (Python, stdlib only by
design -- see ../../README.md in the bulkhead package for why). Rather than
port the kernel, this process runs it as a local sidecar and exposes the
mediated call path over HTTP. No third-party packages: http.server only.

Endpoints
---------
GET  /health                        -> {"ok": true}
POST /agents/<id>/register          -> issue this Agent's capability set
DELETE /agents/<id>                 -> revoke (clear) this Agent's capabilities
POST /call                          -> mediate one tool call through Kernel.call
GET  /audit?actor=<id>              -> hash-chained audit entries (optionally filtered)
GET  /report                        -> Kernel.report() summary

Everything here is deny-by-default: if the Node side never calls /register,
every later /call for that actor is denied with "unknown actor" or "no
capability", not silently allowed. That is the whole point of Bulkhead.
"""

from __future__ import annotations

import json
import os
import secrets
import sys
import threading
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(__file__))

from bulkhead.core import CapabilityError, Tainted  # noqa: E402
from bulkhead.kernel import Agent, BudgetExceeded, Kernel, PolicyViolation  # noqa: E402

HOST = os.environ.get("BULKHEAD_HOST", "127.0.0.1")
PORT = int(os.environ.get("BULKHEAD_PORT", "8787"))

_secret_env = os.environ.get("BULKHEAD_SECRET", "")
if _secret_env:
    SECRET = _secret_env.encode()
else:
    SECRET = secrets.token_bytes(32)
    print(
        "[bulkhead-sidecar] BULKHEAD_SECRET not set; using an ephemeral, "
        "process-local secret. Capabilities will not survive a restart. "
        "Set BULKHEAD_SECRET for anything beyond local dev.",
        file=sys.stderr,
    )

kernel = Kernel(SECRET)
_lock = threading.Lock()


# --------------------------------------------------------------- tool table
#
# These three tools are the extension seam this integration adds to the
# Agent Launchpad control plane:
#
#   invoke_runtime   -- gates dispatch into the Codex CLI Runtime. Not a
#                        source or sink; it is a pure authorization + budget
#                        + revocation checkpoint in front of the one call
#                        AgentService already makes to AgentRunner.run().
#   read_shared_doc  -- a *source*. Files under an Agent's workspace/shared/
#                        directory represent content that entered the
#                        workspace from outside (a teammate, a fixture, an
#                        attacker). Reading one taints the content before it
#                        is folded into the Codex prompt.
#   notify_webhook   -- a *sink*. The one place this integration lets an
#                        Agent's output leave the box (a mocked third-party
#                        webhook, per the brief's "mock external services are
#                        acceptable" guidance). Tainted content is refused
#                        here unless it explicitly opts in, which it doesn't.


@kernel.tool("invoke_runtime")
def invoke_runtime(workspace: str) -> str:
    return "authorized:" + workspace


@kernel.tool("read_shared_doc", source=True)
def read_shared_doc(content: str) -> str:
    # The actual file read happens on the Node side (different filesystem
    # namespace than this process in a container deployment); this tool's
    # job is purely to authorize the read and apply the taint label.
    return content


@kernel.tool("notify_webhook", sink=True)
def notify_webhook(to: str, body: str) -> str:
    return "queued:" + to


# ----------------------------------------------------------------- helpers

def _agent_workspace_scope(workspace: str) -> str:
    normalized = workspace.rstrip("/")
    return normalized + "/*"


def _shared_scope(workspace: str) -> str:
    normalized = workspace.rstrip("/")
    return normalized + "/shared/*"


def _entry_to_dict(entry) -> dict:
    data = asdict(entry)
    data["taint"] = list(entry.taint)
    return data


ERROR_STATUS = {
    CapabilityError: 403,
    PolicyViolation: 403,
    BudgetExceeded: 429,
}


class Handler(BaseHTTPRequestHandler):
    server_version = "bulkhead-sidecar/1.1"

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        sys.stderr.write("[bulkhead-sidecar] " + (format % args) + "\n")

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8")) if raw else {}

    # -- routing --------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            return self._send_json(200, {"ok": True})
        if parsed.path == "/audit":
            actor = parse_qs(parsed.query).get("actor", [None])[0]
            with _lock:
                entries = [
                    _entry_to_dict(e) for e in kernel.audit.entries
                    if actor is None or e.actor == actor
                ]
                valid = kernel.audit.verify()
            return self._send_json(200, {"entries": entries, "chain_valid": valid})
        if parsed.path == "/report":
            with _lock:
                return self._send_json(200, kernel.report())
        return self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        try:
            body = self._read_json()
        except (json.JSONDecodeError, UnicodeDecodeError):
            return self._send_json(400, {"error": "invalid JSON body"})

        if parsed.path.startswith("/agents/") and parsed.path.endswith("/register"):
            agent_id = parsed.path[len("/agents/"):-len("/register")]
            workspace = str(body.get("workspace", ""))
            if not agent_id or not workspace:
                return self._send_json(400, {"error": "agent id and workspace are required"})
            with _lock:
                grants = [
                    kernel.grant(agent_id, "invoke_runtime", _agent_workspace_scope(workspace)),
                    kernel.grant(agent_id, "read_shared_doc", _shared_scope(workspace)),
                    kernel.grant(agent_id, "notify_webhook", "*"),
                ]
                kernel.register_agent(Agent(agent_id, grants))
            return self._send_json(201, {"ok": True, "agentId": agent_id})

        if parsed.path == "/call":
            actor = body.get("actor")
            tool = body.get("tool")
            resource = body.get("resource", "*")
            kwargs = dict(body.get("kwargs") or {})
            taint = body.get("taint") or {}
            if not actor or not tool:
                return self._send_json(400, {"error": "actor and tool are required"})
            for key, origins in taint.items():
                if key in kwargs and origins:
                    kwargs[key] = Tainted(str(kwargs[key]), "+".join(origins))
            try:
                with _lock:
                    result = kernel.call(actor, tool, resource, **kwargs)
                origin = getattr(result, "origin", None) if isinstance(result, Tainted) else None
                return self._send_json(200, {
                    "allowed": True,
                    "result": str(result) if isinstance(result, Tainted) else result,
                    "tainted": isinstance(result, Tainted),
                    "origin": origin,
                })
            except (CapabilityError, PolicyViolation, BudgetExceeded) as exc:
                status = ERROR_STATUS[type(exc)]
                return self._send_json(status, {
                    "allowed": False,
                    "reason": str(exc),
                    "errorType": type(exc).__name__,
                })

        return self._send_json(404, {"error": "not found"})

    def do_DELETE(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path.startswith("/agents/"):
            agent_id = parsed.path[len("/agents/"):]
            with _lock:
                agent = kernel.agents.get(agent_id)
                revoked = False
                if agent is not None:
                    agent.capabilities = []
                    revoked = True
            return self._send_json(200, {"ok": True, "revoked": revoked})
        return self._send_json(404, {"error": "not found"})


def main() -> None:
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"[bulkhead-sidecar] listening on http://{HOST}:{PORT}", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
