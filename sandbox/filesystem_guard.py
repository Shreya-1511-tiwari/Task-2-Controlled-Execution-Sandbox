"""
Filesystem Guard — Path Validation and Access Control
======================================================
Protects the host filesystem from unauthorized reads, writes,
and path-traversal attacks.  Every file operation must pass
through this guard before it touches any path.

Design principle: deny-by-default.  Only the sandbox workspace
directory is writable.  All sensitive system paths are blocked.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Optional

import config


class FileAction(str, Enum):
    READ = "READ"
    WRITE = "WRITE"
    EXECUTE = "EXECUTE"
    LIST = "LIST"


@dataclass
class FileAccessDecision:
    """Result of a filesystem access check."""
    allowed: bool
    path: str
    resolved_path: str
    action: FileAction
    reason: str

    def to_dict(self) -> dict:
        return {
            "allowed": self.allowed,
            "path": self.path,
            "resolved_path": self.resolved_path,
            "action": self.action.value,
            "reason": self.reason,
        }


class FilesystemGuard:
    """
    Validates and restricts all filesystem access to the sandbox workspace.
    Blocks access to sensitive paths and detects traversal attempts.
    """

    def __init__(self, workspace: Optional[Path] = None):
        self.workspace = Path(workspace or config.SANDBOX_WORKSPACE).resolve()
        self.sensitive_paths = {Path(p).resolve() for p in config.SENSITIVE_PATHS}
        self._ensure_workspace()

    def _ensure_workspace(self):
        """Create the sandbox workspace directory if it doesn't exist."""
        try:
            self.workspace.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass  # Best-effort; workspace may already exist

    def validate_path(self, path: str, action: FileAction = FileAction.READ) -> FileAccessDecision:
        """
        Check whether the given path is safe to access.
        Returns a FileAccessDecision with allow/deny and reason.
        """
        try:
            raw_path = Path(path)
            resolved = raw_path.resolve()
        except (OSError, ValueError) as e:
            return FileAccessDecision(
                allowed=False,
                path=path,
                resolved_path=str(path),
                action=action,
                reason=f"Invalid path: {e}",
            )

        # ── Check for path traversal ─────────────────────────────────────
        if ".." in str(raw_path):
            return FileAccessDecision(
                allowed=False,
                path=path,
                resolved_path=str(resolved),
                action=action,
                reason="Path traversal detected: '..' components are not allowed.",
            )

        # ── Check for symlink escape ─────────────────────────────────────
        if raw_path.is_symlink():
            link_target = raw_path.resolve()
            if not str(link_target).startswith(str(self.workspace)):
                return FileAccessDecision(
                    allowed=False,
                    path=path,
                    resolved_path=str(link_target),
                    action=action,
                    reason=f"Symlink escape detected: link points to '{link_target}' outside workspace.",
                )

        # ── Check against sensitive paths ────────────────────────────────
        for sensitive in self.sensitive_paths:
            try:
                resolved.relative_to(sensitive)
                return FileAccessDecision(
                    allowed=False,
                    path=path,
                    resolved_path=str(resolved),
                    action=action,
                    reason=f"Access to sensitive path '{sensitive}' is blocked.",
                )
            except ValueError:
                continue

        # ── Check that path is within workspace ──────────────────────────
        try:
            resolved.relative_to(self.workspace)
        except ValueError:
            return FileAccessDecision(
                allowed=False,
                path=path,
                resolved_path=str(resolved),
                action=action,
                reason=f"Path '{resolved}' is outside the sandbox workspace '{self.workspace}'.",
            )

        # ── Path is safe ─────────────────────────────────────────────────
        return FileAccessDecision(
            allowed=True,
            path=path,
            resolved_path=str(resolved),
            action=action,
            reason=f"{action.value} access granted within sandbox workspace.",
        )

    def get_workspace_info(self) -> dict:
        """Return information about the sandbox workspace."""
        return {
            "workspace": str(self.workspace),
            "exists": self.workspace.exists(),
            "writable": os.access(self.workspace, os.W_OK) if self.workspace.exists() else False,
            "sensitive_paths_blocked": sorted(str(p) for p in self.sensitive_paths),
        }
