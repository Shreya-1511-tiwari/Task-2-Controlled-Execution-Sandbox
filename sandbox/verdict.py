"""
Verdict Builder — Structured Execution Outcomes
=================================================
Every execution request produces a Verdict — a structured,
serializable record of what happened and why.

Verdicts are the primary output of the sandbox and serve as:
  • User-facing feedback (accepted / rejected / terminated)
  • Audit trail entries
  • API response bodies
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional


class VerdictStatus(str, Enum):
    ACCEPTED   = "ACCEPTED"      # Input was approved and executed successfully
    REJECTED   = "REJECTED"      # Input was blocked before execution
    TERMINATED = "TERMINATED"    # Execution started but was killed
    ERROR      = "ERROR"         # Internal sandbox error


@dataclass
class Verdict:
    """Complete execution outcome."""
    input_id: str = field(default_factory=lambda: str(uuid.uuid4())[:12])
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    status: VerdictStatus = VerdictStatus.REJECTED
    decision: str = ""
    reason: str = ""
    input_preview: str = ""
    output: Optional[str] = None
    error_output: Optional[str] = None
    execution_time_ms: float = 0.0
    resource_usage: dict = field(default_factory=dict)
    containment_layers: list = field(default_factory=list)
    termination_reason: Optional[str] = None
    policy_details: Optional[dict] = None
    resource_limits_applied: Optional[dict] = None

    def to_dict(self) -> dict:
        d = asdict(self)
        d["status"] = self.status.value
        return d

    def to_display(self) -> dict:
        """Compact version for console display."""
        return {
            "id": self.input_id,
            "status": self.status.value,
            "decision": self.decision,
            "reason": self.reason,
            "output": self.output[:500] if self.output else None,
            "time_ms": round(self.execution_time_ms, 2),
            "terminated": self.termination_reason,
        }


class VerdictBuilder:
    """Fluent builder for constructing Verdict objects."""

    def __init__(self):
        self._verdict = Verdict()

    def set_input(self, source: str) -> VerdictBuilder:
        # Store a safe preview (first 200 chars)
        self._verdict.input_preview = source[:200] if source else ""
        return self

    def set_accepted(self, output: str, error: str = "") -> VerdictBuilder:
        self._verdict.status = VerdictStatus.ACCEPTED
        self._verdict.decision = "ALLOW"
        self._verdict.reason = "Input passed all policy checks and executed successfully."
        self._verdict.output = output
        self._verdict.error_output = error if error else None
        return self

    def set_rejected(self, decision: str, reason: str, details: dict = None) -> VerdictBuilder:
        self._verdict.status = VerdictStatus.REJECTED
        self._verdict.decision = decision
        self._verdict.reason = reason
        self._verdict.policy_details = details
        return self

    def set_terminated(self, reason: str) -> VerdictBuilder:
        self._verdict.status = VerdictStatus.TERMINATED
        self._verdict.decision = "REJECT_TIMEOUT" if "timeout" in reason.lower() else "REJECT_RESOURCE_LIMIT"
        self._verdict.reason = reason
        self._verdict.termination_reason = reason
        return self

    def set_error(self, error: str) -> VerdictBuilder:
        self._verdict.status = VerdictStatus.ERROR
        self._verdict.decision = "INTERNAL_ERROR"
        self._verdict.reason = error
        return self

    def set_execution_time(self, ms: float) -> VerdictBuilder:
        self._verdict.execution_time_ms = ms
        return self

    def set_resource_usage(self, usage: dict) -> VerdictBuilder:
        self._verdict.resource_usage = usage
        return self

    def set_containment_layers(self, layers: list) -> VerdictBuilder:
        self._verdict.containment_layers = layers
        return self

    def set_resource_limits(self, limits: dict) -> VerdictBuilder:
        self._verdict.resource_limits_applied = limits
        return self

    def build(self) -> Verdict:
        return self._verdict
