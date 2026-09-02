"""Bulkhead test suite -- standard library only.

    python -m unittest discover -s middleware/bulkhead/tests

The suite is adversarial by construction: most tests assert that something is
*refused*. A middleware that fails open is worse than no middleware, so the
default assertion here is "this must raise".
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from bulkhead.core import (AuditChain, Capability, CapabilityError, Tainted,
                           normalize_resource, retaint, taint_of)
from bulkhead.kernel import Agent, BudgetExceeded, Kernel, PolicyViolation

SECRET = b"unit-test-secret"


def kernel_with_tools() -> Kernel:
    kernel = Kernel(SECRET)

    @kernel.tool("read", source=True)
    def read(path: str) -> str:
        return f"contents of {path}"

    @kernel.tool("send", sink=True)
    def send(body: str) -> str:
        return "sent"

    @kernel.tool("log", sink=True, accepts_tainted=True)
    def log(body: str) -> str:
        return "logged"

    @kernel.tool("shorten")
    def shorten(text: str) -> str:
        return text[:5]          # slicing drops the Python-level taint label

    return kernel


class TestCapabilities(unittest.TestCase):
    def test_signature_is_required(self) -> None:
        cap = Capability("a", "read", "/x/*")
        self.assertFalse(cap.valid(SECRET))
        self.assertTrue(cap.signed(SECRET).valid(SECRET))

    def test_signature_is_bound_to_every_field(self) -> None:
        signed = Capability("a", "read", "/x/*").signed(SECRET)
        widened = Capability("a", "read", "/secrets/*", signed.expires_at, signed.signature)
        self.assertFalse(widened.valid(SECRET), "scope was swapped under a valid signature")

    def test_wrong_secret_does_not_validate(self) -> None:
        self.assertFalse(Capability("a", "read").signed(SECRET).valid(b"other"))

    def test_expiry(self) -> None:
        cap = Capability("a", "read", "*", expires_at=100).signed(SECRET)
        self.assertTrue(cap.valid(SECRET, now=99))
        self.assertFalse(cap.valid(SECRET, now=101))

    def test_scope_matching(self) -> None:
        cap = Capability("a", "read", "/workspace/*").signed(SECRET)
        self.assertTrue(cap.covers("read", "/workspace/a.md"))
        self.assertFalse(cap.covers("read", "/secrets/a.md"))
        self.assertFalse(cap.covers("write", "/workspace/a.md"))

    def test_attenuation_narrows_only(self) -> None:
        cap = Capability("a", "read", "/workspace/*", expires_at=100).signed(SECRET)
        narrower = cap.attenuate(SECRET, scope="/workspace/docs/*")
        self.assertTrue(narrower.valid(SECRET, now=50))
        with self.assertRaises(CapabilityError):
            cap.attenuate(SECRET, scope="/secrets/*")
        with self.assertRaises(CapabilityError):
            cap.attenuate(SECRET, expires_at=1000)


class TestTaint(unittest.TestCase):
    def test_taint_survives_string_operations(self) -> None:
        t = Tainted("secret", "doc")
        for value in ("x" + t, t + "x", Tainted("%s", "doc") % "x",
                      Tainted("{}", "doc").format("x"), t.strip()):
            self.assertIsInstance(value, Tainted)
            self.assertEqual(value.origin, "doc")

    def test_taint_is_found_inside_containers(self) -> None:
        t = Tainted("secret", "doc")
        self.assertEqual(taint_of({"a": [{"b": t}]}), ["doc"])
        self.assertEqual(taint_of({"a": "clean"}), [])

    def test_tainted_compares_as_a_plain_string(self) -> None:
        self.assertEqual(Tainted("abc", "doc"), "abc")


class TestAuditChain(unittest.TestCase):
    def setUp(self) -> None:
        self.chain = AuditChain()
        for i in range(4):
            self.chain.append(actor="a", tool="t", resource=str(i),
                              decision="ALLOW", reason="ok")

    def test_valid_chain(self) -> None:
        self.assertTrue(self.chain.verify())

    def test_deletion_is_detected(self) -> None:
        self.chain.entries.pop(1)
        self.assertFalse(self.chain.verify())

    def test_edit_is_detected(self) -> None:
        bad = self.chain.entries[2]
        self.chain.entries[2] = type(bad)(**{**bad.__dict__, "decision": "DENY"})
        self.assertFalse(self.chain.verify())

    def test_reorder_is_detected(self) -> None:
        self.chain.entries[1], self.chain.entries[2] = self.chain.entries[2], self.chain.entries[1]
        self.assertFalse(self.chain.verify())


class TestKernel(unittest.TestCase):
    def setUp(self) -> None:
        self.k = kernel_with_tools()
        self.k.register_agent(Agent("agent", [
            self.k.grant("agent", "read", "/workspace/*"),
            self.k.grant("agent", "send", "*"),
            self.k.grant("agent", "log", "*"),
            self.k.grant("agent", "shorten", "*"),
        ]))
        self.k.register_agent(Agent("nobody", []))

    def test_deny_by_default(self) -> None:
        with self.assertRaises(CapabilityError):
            self.k.call("nobody", "read", "/workspace/a", path="/workspace/a")

    def test_scope_is_enforced(self) -> None:
        with self.assertRaises(CapabilityError):
            self.k.call("agent", "read", "/secrets/a", path="/secrets/a")

    def test_source_output_is_tainted(self) -> None:
        out = self.k.call("agent", "read", "/workspace/a", path="/workspace/a")
        self.assertIsInstance(out, Tainted)

    def test_sink_rejects_tainted_input(self) -> None:
        doc = self.k.call("agent", "read", "/workspace/a", path="/workspace/a")
        with self.assertRaises(PolicyViolation):
            self.k.call("agent", "send", "*", body=doc)

    def test_sink_accepts_clean_input(self) -> None:
        self.assertEqual(self.k.call("agent", "send", "*", body="clean"), "sent")

    def test_declared_sink_may_opt_in_to_tainted(self) -> None:
        doc = self.k.call("agent", "read", "/workspace/a", path="/workspace/a")
        self.assertEqual(self.k.call("agent", "log", "*", body=doc), "logged")

    def test_taint_propagates_across_the_kernel_boundary(self) -> None:
        # The tool slices the string, which destroys the Python-level label.
        # The kernel saw tainted input, so it must re-label the output.
        doc = self.k.call("agent", "read", "/workspace/a", path="/workspace/a")
        short = self.k.call("agent", "shorten", "*", text=doc)
        self.assertIsInstance(short, Tainted)
        with self.assertRaises(PolicyViolation):
            self.k.call("agent", "send", "*", body=short)

    def test_call_budget(self) -> None:
        self.k.register_agent(Agent("small", [self.k.grant("small", "send", "*")], max_calls=1))
        self.k.call("small", "send", "*", body="a")
        with self.assertRaises(BudgetExceeded):
            self.k.call("small", "send", "*", body="b")

    def test_delegation_cannot_escalate(self) -> None:
        with self.assertRaises(CapabilityError):
            self.k.spawn("agent", "child", [self.k.grant("child", "read", "/secrets/*")])

    def test_delegation_of_held_scope_works(self) -> None:
        child = self.k.spawn("agent", "child", [self.k.grant("child", "read", "/workspace/docs/*")])
        self.assertEqual(child.parent, "agent")
        self.assertIsInstance(
            self.k.call("child", "read", "/workspace/docs/a", path="/workspace/docs/a"), Tainted)

    def test_delegation_depth_is_bounded(self) -> None:
        self.k.register_agent(Agent("flat", [self.k.grant("flat", "send", "*")], max_depth=0))
        with self.assertRaises(BudgetExceeded):
            self.k.spawn("flat", "deeper", [])

    def test_every_decision_is_audited(self) -> None:
        before = len(self.k.audit.entries)
        with self.assertRaises(CapabilityError):
            self.k.call("nobody", "send", "*", body="x")
        self.assertEqual(len(self.k.audit.entries), before + 1)
        self.assertEqual(self.k.audit.entries[-1].decision, "DENY")
        self.assertTrue(self.k.audit.verify())

    def test_denied_calls_never_execute_the_tool(self) -> None:
        doc = self.k.call("agent", "read", "/workspace/a", path="/workspace/a")
        sent_before = len(self.k.audit.denials())
        with self.assertRaises(PolicyViolation):
            self.k.call("agent", "send", "*", body=doc)
        self.assertEqual(len(self.k.audit.denials()), sent_before + 1)


class TestResourceNormalisation(unittest.TestCase):
    """Prefix matching on raw strings is how scope checks get bypassed."""

    def test_traversal_is_rejected_outright(self) -> None:
        for path in ("/workspace/../secrets/k", "/a/b/../../etc/passwd",
                     "/workspace/..\secrets/k", ".."):
            self.assertIsNone(normalize_resource(path), path)

    def test_redundant_segments_collapse(self) -> None:
        self.assertEqual(normalize_resource("/workspace//./a.md"), "/workspace/a.md")

    def test_scope_does_not_match_across_traversal(self) -> None:
        cap = Capability("a", "read", "/workspace/*").signed(SECRET)
        self.assertFalse(cap.covers("read", "/workspace/../secrets/k"))

    def test_scope_matches_on_a_segment_boundary(self) -> None:
        cap = Capability("a", "read", "/workspace/*").signed(SECRET)
        self.assertTrue(cap.covers("read", "/workspace/a.md"))
        self.assertFalse(cap.covers("read", "/workspace-secrets/a.md"),
                         "a sibling directory sharing a prefix must not match")


class TestSubjectBinding(unittest.TestCase):
    def test_a_capability_issued_to_someone_else_is_unusable(self) -> None:
        k = kernel_with_tools()
        k.register_agent(Agent("mallory", [k.grant("alice", "send", "*")]))
        with self.assertRaises(CapabilityError):
            k.call("mallory", "send", "*", body="x")


class TestContainerTaint(unittest.TestCase):
    def test_retaint_walks_containers(self) -> None:
        out = retaint({"a": ["x", {"b": "y"}]}, "doc")
        self.assertIsInstance(out["a"][0], Tainted)
        self.assertIsInstance(out["a"][1]["b"], Tainted)

    def test_retaint_leaves_non_strings_alone(self) -> None:
        self.assertEqual(retaint({"n": 5, "f": 1.5, "b": None}, "doc"), {"n": 5, "f": 1.5, "b": None})

    def test_laundering_through_a_container_is_still_caught(self) -> None:
        k = kernel_with_tools()

        @k.tool("parse")
        def parse(text: str) -> dict:
            return {"first": str(text).split()[0]}       # label destroyed here

        k.register_agent(Agent("agent", [
            k.grant("agent", "read", "/w/*"), k.grant("agent", "parse", "*"),
            k.grant("agent", "send", "*"),
        ]))
        doc = k.call("agent", "read", "/w/a", path="/w/a")
        fields = k.call("agent", "parse", "*", text=doc)
        self.assertIsInstance(fields["first"], Tainted)
        with self.assertRaises(PolicyViolation):
            k.call("agent", "send", "*", body=fields["first"])


class TestDelegationBounds(unittest.TestCase):
    def setUp(self) -> None:
        self.k = kernel_with_tools()

    def test_cannot_delegate_a_longer_life_than_it_holds(self) -> None:
        self.k.register_agent(Agent("parent", [self.k.grant("parent", "read", "/w/*", ttl=30)]))
        with self.assertRaises(CapabilityError):
            self.k.spawn("parent", "child", [self.k.grant("child", "read", "/w/*")])

    def test_cannot_delegate_in_another_name(self) -> None:
        self.k.register_agent(Agent("parent", [self.k.grant("parent", "read", "/w/*")]))
        with self.assertRaises(CapabilityError):
            self.k.spawn("parent", "child", [self.k.grant("mallory", "read", "/w/*")])

    def test_cannot_delegate_an_unsigned_capability(self) -> None:
        self.k.register_agent(Agent("parent", [self.k.grant("parent", "read", "/w/*")]))
        with self.assertRaises(CapabilityError):
            self.k.spawn("parent", "child", [Capability("child", "read", "/w/*")])


class TestVerificationCache(unittest.TestCase):
    """The signature cache is keyed by every field, not by the signature."""

    def test_a_forged_variant_does_not_ride_a_cached_signature(self) -> None:
        k = kernel_with_tools()
        good = k.grant("agent", "read", "/w/*")
        k.register_agent(Agent("agent", [good]))
        k.call("agent", "read", "/w/a", path="/w/a")            # populates the cache
        forged = Capability("agent", "read", "/secrets/*", good.expires_at, good.signature)
        k.register_agent(Agent("agent2", [Capability("agent2", "read", "/secrets/*",
                                                     good.expires_at, good.signature)]))
        self.assertNotIn(forged, k._verified)
        with self.assertRaises(CapabilityError):
            k.call("agent2", "read", "/secrets/k", path="/secrets/k")


if __name__ == "__main__":
    unittest.main()
