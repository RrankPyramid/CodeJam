"""The middleware kernel: one mediated path for every tool call.

An agent framework normally lets the model call tools directly. Bulkhead puts a
single chokepoint in front of every call and runs five checks in a fixed order:

1. **identify** -- the resource must be a well-formed identifier, and the
   capability must have been issued to *this* actor.
2. **authorize** -- deny by default; the call must be covered by a held,
   signed, unexpired capability.
3. **budget** -- per-agent call and depth ceilings, so a runaway loop or a
   recursive sub-agent stops itself.
4. **egress policy** -- refuse to let data that came from outside the trust
   boundary leave through a sink, unless the tool is explicitly declared safe
   for tainted input.
5. **audit** -- append the decision to a hash-chained log, allow or deny.

The order matters: identity and authorization are the cheapest and most
absolute, egress needs the result of taint propagation, and audit records what
actually happened rather than what was intended.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .core import (
    AuditChain,
    Capability,
    CapabilityError,
    Tainted,
    normalize_resource,
    retaint,
    taint_of,
)

__all__ = ["Kernel", "Tool", "Agent", "PolicyViolation", "BudgetExceeded"]


class PolicyViolation(PermissionError):
    """Raised when a call is authorized but violates a data-flow rule."""


class BudgetExceeded(RuntimeError):
    """Raised when an agent exhausts its call or depth budget."""


@dataclass(frozen=True)
class Tool:
    """A registered capability-gated function.

    ``sink`` marks a tool whose arguments leave the trust boundary (network,
    email, shell). ``source`` marks a tool whose *return value* comes from
    outside it. ``accepts_tainted`` is the explicit opt-in that lets a sink
    receive untrusted data -- it must be a deliberate declaration, never a
    default.
    """

    name: str
    fn: Callable[..., Any]
    source: bool = False
    sink: bool = False
    accepts_tainted: bool = False


@dataclass
class Agent:
    """An identity with a capability set and a budget."""

    name: str
    capabilities: list[Capability] = field(default_factory=list)
    max_calls: int = 32
    max_depth: int = 3
    parent: str | None = None
    calls_made: int = 0
    depth: int = 0


class Kernel:
    """Mediates every tool call made by every agent."""

    def __init__(self, secret: bytes, clock: Callable[[], float] = time.time) -> None:
        self._secret = secret
        self._clock = clock
        self.tools: dict[str, Tool] = {}
        self.agents: dict[str, Agent] = {}
        self.audit = AuditChain()
        # Capabilities are frozen dataclasses, so membership here is keyed by
        # *every* field, not just the signature. One HMAC per distinct
        # capability for the lifetime of the process instead of one per call:
        # a forged variant differs in some field, so it misses the cache and is
        # verified the slow way.
        self._verified: set[Capability] = set()

    # -- registration --------------------------------------------------------

    def tool(self, name: str, *, source: bool = False, sink: bool = False,
             accepts_tainted: bool = False) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        def register(fn: Callable[..., Any]) -> Callable[..., Any]:
            self.tools[name] = Tool(name, fn, source, sink, accepts_tainted)
            return fn
        return register

    def grant(self, subject: str, tool: str, scope: str = "*",
              ttl: float | None = None) -> Capability:
        expires = float("inf") if ttl is None else self._clock() + ttl
        return Capability(subject, tool, scope, expires).signed(self._secret)

    def register_agent(self, agent: Agent) -> Agent:
        self.agents[agent.name] = agent
        return agent

    def spawn(self, parent_name: str, child_name: str,
              grants: list[Capability], max_calls: int = 8) -> Agent:
        """Create a sub-agent that can never out-rank its parent.

        Every delegated grant is re-checked against the parent's own set -- for
        the subject it names, its scope, *and* its expiry -- so a compromised
        orchestration step cannot mint authority it does not hold, hand itself a
        longer-lived token, or issue a capability in someone else's name.
        """
        parent = self.agents[parent_name]
        if parent.depth + 1 > parent.max_depth:
            raise BudgetExceeded(f"{parent_name} is at maximum delegation depth")
        for cap in grants:
            if cap.subject != child_name:
                raise CapabilityError(
                    f"delegated capability names {cap.subject!r}, not the child {child_name!r}")
            if not cap.signature_ok(self._secret):
                raise CapabilityError("delegated capability is not authentic")
            covering = [held for held in parent.capabilities
                        if held.tool == cap.tool and held._narrower(cap.scope)
                        and held.signature_ok(self._secret)]
            if not covering:
                raise CapabilityError(
                    f"{parent_name} cannot delegate {cap.tool}:{cap.scope} it does not hold")
            if cap.expires_at > max(held.expires_at for held in covering):
                raise CapabilityError(
                    f"{parent_name} cannot delegate {cap.tool} outliving its own grant")
        child = Agent(child_name, list(grants), max_calls=max_calls,
                      max_depth=parent.max_depth, parent=parent_name,
                      depth=parent.depth + 1)
        return self.register_agent(child)

    # -- the mediated call path ---------------------------------------------

    def _authentic(self, cap: Capability) -> bool:
        if cap in self._verified:
            return True
        if cap.signature_ok(self._secret):
            self._verified.add(cap)
            return True
        return False

    def call(self, actor: str, tool_name: str, resource: str = "*", **kwargs: Any) -> Any:
        agent = self.agents.get(actor)
        tool = self.tools.get(tool_name)
        labels = taint_of(kwargs)

        def deny(reason: str, error: type[Exception]) -> None:
            self.audit.append(actor=actor, tool=tool_name, resource=resource,
                              decision="DENY", reason=reason, taint=labels,
                              parent=agent.parent if agent else None)
            raise error(reason)

        if agent is None:
            deny("unknown actor", CapabilityError)
        if tool is None:
            deny(f"unknown tool {tool_name!r}", CapabilityError)

        # 1. identify -- a resource we cannot canonicalise is never authorized,
        #    and a capability issued to somebody else is not this actor's to use.
        if normalize_resource(resource) is None:
            deny(f"resource {resource!r} escapes its own path", CapabilityError)

        # 2. authorize -- deny by default
        now = self._clock()
        held = [cap for cap in agent.capabilities if cap.subject == actor]
        if len(held) != len(agent.capabilities):
            deny("holds a capability issued to another subject", CapabilityError)
        if not any(self._authentic(cap) and now < cap.expires_at
                   and cap.covers(tool_name, resource) for cap in held):
            deny(f"no capability for {tool_name}:{resource}", CapabilityError)

        # 3. budget
        if agent.calls_made >= agent.max_calls:
            deny(f"call budget exhausted ({agent.max_calls})", BudgetExceeded)

        # 4. egress policy -- untrusted data may not leave through a sink
        if tool.sink and labels and not tool.accepts_tainted:
            deny(f"tainted data from {', '.join(labels)} may not reach sink {tool_name!r}",
                 PolicyViolation)

        agent.calls_made += 1
        result = tool.fn(**kwargs)
        if tool.source:
            # Everything crossing the boundary inbound is labelled at the door,
            # so downstream code never has to remember to do it.
            result = retaint(result, f"{tool_name}:{resource}")
        elif labels:
            # Taint propagates *across the mediated boundary*, not merely through
            # string operators. Slicing, regex, json round-trips and any other
            # laundering inside a tool all lose the Python-level label -- but the
            # kernel saw tainted arguments go in, so it re-labels what comes out.
            # This is what stops "summarise it first, then send it".
            result = retaint(result, "+".join(labels))

        self.audit.append(actor=actor, tool=tool_name, resource=resource,
                          decision="ALLOW", reason="ok", taint=labels,
                          parent=agent.parent)
        return result

    # -- introspection -------------------------------------------------------

    def report(self) -> dict[str, Any]:
        return {
            "calls": len(self.audit.entries),
            "allowed": sum(1 for e in self.audit.entries if e.decision == "ALLOW"),
            "denied": len(self.audit.denials()),
            "chain_head": self.audit.head[:16],
            "chain_valid": self.audit.verify(),
        }
