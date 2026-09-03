"""Core primitives: capabilities, taint, and a tamper-evident audit chain.

Three small ideas that compose into the whole security story:

``Capability``
    An unforgeable, HMAC-signed grant naming one subject, one tool, and one
    resource scope. Deny by default: an agent with no capability can call
    nothing. Capabilities *attenuate* -- a sub-agent can only ever receive a
    subset of what its parent holds, so delegation cannot escalate.

``Tainted``
    Any value that came back from the outside world. Taint is sticky: it
    survives string operators, it is discoverable inside nested containers, and
    :func:`retaint` re-applies it to whatever a tool returns.

``AuditChain``
    A hash-chained log. Each entry commits to the previous digest, so an entry
    cannot be removed or edited after the fact without breaking the chain --
    and ``verify()`` proves it in O(n).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from typing import Any, Iterable

__all__ = [
    "Capability", "CapabilityError", "Tainted", "AuditChain", "AuditEntry",
    "taint_of", "retaint", "normalize_resource",
]


class CapabilityError(PermissionError):
    """Raised when a call is not covered by a held capability."""


# --------------------------------------------------------------- capabilities

def normalize_resource(resource: str) -> str | None:
    """Canonical form of a resource identifier, or ``None`` if it is unsafe.

    Prefix matching on raw strings is a classic authorization bug: the scope
    ``/workspace/*`` happily matches ``/workspace/../secrets/keys`` under
    ``str.startswith``. Rather than trying to out-clever the traversal, we
    refuse to interpret any path containing a ``..`` segment at all -- an
    identifier that needs one is malformed for our purposes, and rejecting it
    is always safe. ``.`` segments and duplicate separators are collapsed.
    """
    if resource == "*":
        return "*"
    parts: list[str] = []
    for segment in resource.replace("\\", "/").split("/"):
        if segment == "..":
            return None
        if segment in ("", "."):
            continue
        parts.append(segment)
    prefix = "/" if resource.startswith("/") else ""
    trailing = "/" if resource.endswith("/") and parts else ""
    return prefix + "/".join(parts) + trailing


@dataclass(frozen=True)
class Capability:
    """A signed grant for one subject, one tool, and one resource scope.

    ``scope`` is matched by exact string or by a single trailing ``*``. We
    deliberately do not support general globbing: every extra matching rule is
    another place for an authorization bug to hide.
    """

    subject: str
    tool: str
    scope: str = "*"
    expires_at: float = float("inf")
    signature: str = ""

    def payload(self) -> str:
        return json.dumps(
            {"subject": self.subject, "tool": self.tool, "scope": self.scope,
             "expires_at": self.expires_at},
            sort_keys=True,
        )

    def signed(self, secret: bytes) -> "Capability":
        mac = hmac.new(secret, self.payload().encode(), hashlib.sha256).hexdigest()
        return Capability(self.subject, self.tool, self.scope, self.expires_at, mac)

    def signature_ok(self, secret: bytes) -> bool:
        """Authenticity only. Expiry is checked separately so the kernel can
        cache this result -- the signature covers every field, so a capability
        that verified once can never later verify differently."""
        expected = hmac.new(secret, self.payload().encode(), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, self.signature)

    def valid(self, secret: bytes, now: float | None = None) -> bool:
        if not self.signature_ok(secret):
            return False
        return (now if now is not None else time.time()) < self.expires_at

    def covers(self, tool: str, resource: str) -> bool:
        if self.tool != tool:
            return False
        canonical = normalize_resource(resource)
        if canonical is None:
            return False                    # traversal attempt: never matches
        if self.scope == "*":
            return True
        scope = self.scope
        if scope.endswith("*"):
            base = normalize_resource(scope[:-1])
            if base is None:
                return False
            # Match on a segment boundary so /workspace* cannot reach
            # /workspace-secrets.
            return canonical == base.rstrip("/") or canonical.startswith(base.rstrip("/") + "/")
        return normalize_resource(scope) == canonical

    def _narrower(self, scope: str) -> bool:
        """True when ``scope`` is inside this capability's own scope."""
        if self.scope == "*":
            return True
        if scope == "*":
            return False
        if self.scope.endswith("*"):
            base = normalize_resource(self.scope[:-1])
            candidate = normalize_resource(scope[:-1] if scope.endswith("*") else scope)
            if base is None or candidate is None:
                return False
            base = base.rstrip("/")
            return candidate == base or candidate.startswith(base + "/")
        return normalize_resource(scope) == normalize_resource(self.scope)

    def attenuate(self, secret: bytes, *, scope: str | None = None,
                  expires_at: float | None = None) -> "Capability":
        """Derive a strictly weaker capability for a sub-agent.

        Narrowing only: a requested scope that is not already covered, or a
        later expiry, is rejected rather than silently clamped -- a caller that
        asks for more than it holds has a bug worth surfacing.
        """
        new_scope = self.scope if scope is None else scope
        new_expiry = self.expires_at if expires_at is None else expires_at
        if new_expiry > self.expires_at:
            raise CapabilityError("attenuation cannot extend expiry")
        if not self._narrower(new_scope):
            raise CapabilityError(f"attenuation cannot widen scope {self.scope!r} -> {new_scope!r}")
        return Capability(self.subject, self.tool, new_scope, new_expiry).signed(secret)


# ---------------------------------------------------------------------- taint

class Tainted(str):
    """A string that remembers it came from outside the trust boundary.

    Subclassing ``str`` is the point: tainted data flows through ordinary code
    that knows nothing about this library, and the label survives. Operations
    that build new strings from it re-wrap the result, so taint spreads the way
    the data does instead of being lost at the first ``+``.
    """

    __slots__ = ("origin",)

    def __new__(cls, value: str, origin: str = "unknown") -> "Tainted":
        obj = super().__new__(cls, value)
        obj.origin = origin
        return obj

    def __add__(self, other: Any) -> "Tainted":
        return Tainted(str.__add__(self, str(other)), self.origin)

    def __radd__(self, other: Any) -> "Tainted":
        return Tainted(str(other) + str(self), self.origin)

    def __mod__(self, other: Any) -> "Tainted":
        return Tainted(str.__mod__(self, other), self.origin)

    def __getitem__(self, item: Any) -> "Tainted":
        return Tainted(str.__getitem__(self, item), self.origin)

    def format(self, *args: Any, **kwargs: Any) -> "Tainted":
        return Tainted(str.format(self, *args, **kwargs), self.origin)

    def strip(self, *args: Any) -> "Tainted":
        return Tainted(str.strip(self, *args), self.origin)

    def lower(self) -> "Tainted":
        return Tainted(str.lower(self), self.origin)

    def upper(self) -> "Tainted":
        return Tainted(str.upper(self), self.origin)

    def split(self, *args: Any, **kwargs: Any) -> list["Tainted"]:
        return [Tainted(part, self.origin) for part in str.split(self, *args, **kwargs)]

    def join(self, parts: Iterable[Any]) -> "Tainted":
        return Tainted(str.join(self, [str(p) for p in parts]), self.origin)

    def encode(self, *args: Any, **kwargs: Any) -> bytes:
        return str.encode(self, *args, **kwargs)

    def __repr__(self) -> str:
        return f"Tainted({str.__repr__(self)}, origin={self.origin!r})"


_CONTAINERS = (list, tuple, set, frozenset)


def taint_of(value: Any, _depth: int = 0) -> list[str]:
    """Origins of every tainted string reachable from ``value``."""
    found: list[str] = []
    stack: list[tuple[Any, int]] = [(value, 0)]
    while stack:
        item, depth = stack.pop()
        if depth > 12:                      # cycle / pathological-nesting guard
            continue
        if isinstance(item, Tainted):
            found.append(item.origin)
        elif isinstance(item, dict):
            stack.extend((k, depth + 1) for k in item.keys())
            stack.extend((v, depth + 1) for v in item.values())
        elif isinstance(item, _CONTAINERS):
            stack.extend((v, depth + 1) for v in item)
    return sorted(set(found))


def retaint(value: Any, origin: str, _depth: int = 0) -> Any:
    """Re-apply a taint label to every string reachable from ``value``.

    A tool that receives tainted input can return anything -- a sliced string,
    a parsed dict, a list of fields -- and every Python-level label is gone.
    The kernel knows what went in, so it re-labels what comes out. This is the
    difference between taint tracking that works and taint tracking that is one
    ``json.loads`` away from being bypassed.
    """
    if _depth > 12:
        return value
    if isinstance(value, Tainted):
        return value
    if isinstance(value, str):
        return Tainted(value, origin)
    if isinstance(value, dict):
        return {retaint(k, origin, _depth + 1): retaint(v, origin, _depth + 1)
                for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return type(value)(retaint(v, origin, _depth + 1) for v in value)
    return value


# ---------------------------------------------------------------------- audit

@dataclass(frozen=True)
class AuditEntry:
    seq: int
    actor: str
    tool: str
    resource: str
    decision: str
    reason: str
    taint: tuple[str, ...]
    parent: str | None
    prev_digest: str
    digest: str = ""

    def body(self) -> str:
        """Injective, allocation-cheap encoding of the entry.

        Length-prefixing every field makes the encoding unambiguous without a
        JSON round-trip. That matters: this runs on every mediated call, and
        ``json.dumps`` was the single largest cost in the hot path.
        """
        fields = (str(self.seq), self.actor, self.tool, self.resource, self.decision,
                  self.reason, "\x1f".join(self.taint), self.parent or "", self.prev_digest)
        return "|".join(f"{len(f)}:{f}" for f in fields)

    def compute_digest(self) -> str:
        return hashlib.sha256(self.body().encode()).hexdigest()


class AuditChain:
    """Append-only, hash-chained record of every mediated call."""

    GENESIS = "0" * 64

    def __init__(self) -> None:
        self.entries: list[AuditEntry] = []
        self._head = self.GENESIS

    @property
    def head(self) -> str:
        return self._head

    def append(self, *, actor: str, tool: str, resource: str, decision: str,
               reason: str, taint: Iterable[str] = (), parent: str | None = None) -> AuditEntry:
        draft = AuditEntry(
            seq=len(self.entries), actor=actor, tool=tool, resource=resource,
            decision=decision, reason=reason, taint=tuple(taint), parent=parent,
            prev_digest=self._head,
        )
        entry = AuditEntry(**{**draft.__dict__, "digest": draft.compute_digest()})
        self.entries.append(entry)
        self._head = entry.digest
        return entry

    def verify(self) -> bool:
        """True only if no entry has been edited, removed, or reordered."""
        prev = self.GENESIS
        for position, entry in enumerate(self.entries):
            if entry.seq != position or entry.prev_digest != prev:
                return False
            if entry.compute_digest() != entry.digest:
                return False
            prev = entry.digest
        return True

    def denials(self) -> list[AuditEntry]:
        return [e for e in self.entries if e.decision == "DENY"]

    def to_jsonl(self) -> str:
        return "\n".join(json.dumps({**e.__dict__, "taint": list(e.taint)}) for e in self.entries)
