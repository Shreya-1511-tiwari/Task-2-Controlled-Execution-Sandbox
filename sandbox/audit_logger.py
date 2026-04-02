"""
Audit Logger — Tamper-Aware Execution Log
==========================================
Records every execution request and its outcome in a JSON-Lines
file for forensic analysis and demonstration.

Features:
  • Thread-safe writes with file locking
  • Input hashing (SHA-256) instead of raw storage
  • Query interface for the web UI
  • Configurable log path
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import config
from sandbox.verdict import Verdict


class AuditLogger:
    """
    Appends structured JSON records to the audit log file.
    Each record contains the verdict, input hash, and timestamps.
    """

    def __init__(self, log_path: Optional[Path] = None):
        self.log_path = Path(log_path or config.AUDIT_LOG_PATH)
        self._lock = threading.Lock()

        # Ensure the parent directory exists
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def log(self, verdict: Verdict, raw_input: str = "") -> dict:
        """
        Record a verdict to the audit log.
        Returns the audit entry that was written.
        """
        entry = {
            "audit_timestamp": datetime.now(timezone.utc).isoformat(),
            "input_id": verdict.input_id,
            "input_hash": self._hash_input(raw_input),
            "input_preview": verdict.input_preview[:100],
            "status": verdict.status.value,
            "decision": verdict.decision,
            "reason": verdict.reason,
            "execution_time_ms": round(verdict.execution_time_ms, 2),
            "output_preview": (verdict.output[:100] if verdict.output else None),
            "termination_reason": verdict.termination_reason,
            "resource_usage": verdict.resource_usage,
            "containment_layers": verdict.containment_layers,
        }

        with self._lock:
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, default=str) + "\n")

        return entry

    def get_recent(self, count: int = 50) -> list[dict]:
        """Return the most recent audit entries."""
        if not self.log_path.exists():
            return []

        entries = []
        with self._lock:
            with open(self.log_path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        try:
                            entries.append(json.loads(line))
                        except json.JSONDecodeError:
                            continue

        return entries[-count:]

    def get_stats(self) -> dict:
        """Return aggregate statistics about audit entries."""
        entries = self.get_recent(count=10000)
        if not entries:
            return {
                "total_entries": 0,
                "accepted": 0,
                "rejected": 0,
                "terminated": 0,
                "errors": 0,
            }

        statuses = {}
        decisions = {}
        for entry in entries:
            status = entry.get("status", "UNKNOWN")
            statuses[status] = statuses.get(status, 0) + 1
            decision = entry.get("decision", "UNKNOWN")
            decisions[decision] = decisions.get(decision, 0) + 1

        return {
            "total_entries": len(entries),
            "by_status": statuses,
            "by_decision": decisions,
            "log_file": str(self.log_path),
            "log_size_bytes": self.log_path.stat().st_size if self.log_path.exists() else 0,
        }

    def clear(self):
        """Clear the audit log (for testing)."""
        with self._lock:
            if self.log_path.exists():
                self.log_path.unlink()

    @staticmethod
    def _hash_input(raw_input: str) -> str:
        """SHA-256 hash of the raw input for safe storage."""
        return hashlib.sha256(raw_input.encode("utf-8")).hexdigest()[:16]
