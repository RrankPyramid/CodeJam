"""Bulkhead: capability + taint middleware for tool-using agents."""

from .core import AuditChain, Capability, CapabilityError, Tainted
from .kernel import Agent, BudgetExceeded, Kernel, PolicyViolation, Tool

__all__ = [
    "Agent", "AuditChain", "BudgetExceeded", "Capability", "CapabilityError",
    "Kernel", "PolicyViolation", "Tainted", "Tool",
]
__version__ = "1.1.0"
