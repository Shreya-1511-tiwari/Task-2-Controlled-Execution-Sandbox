"""
Resource Guard — Hard Execution Limits
=======================================
Sets OS-level resource limits on the worker process using the
``resource`` module.  These limits are the HARD boundary — even
if malicious code bypasses the policy engine, it cannot exceed
these bounds.

Limits enforced:
  • CPU time    — prevents infinite computation
  • Address space — prevents memory exhaustion
  • File size   — prevents disk abuse
  • Process count — prevents fork bombs
  • Open files  — prevents file-descriptor exhaustion
"""

from __future__ import annotations

import resource
import time
from dataclasses import dataclass, field
from typing import Optional

import config


@dataclass
class ResourceUsage:
    """Captures resource consumption of the worker process."""
    cpu_time_user: float = 0.0
    cpu_time_system: float = 0.0
    wall_clock_ms: float = 0.0
    max_memory_kb: int = 0
    voluntary_ctx_switches: int = 0
    involuntary_ctx_switches: int = 0

    def to_dict(self) -> dict:
        return {
            "cpu_time_user_sec": round(self.cpu_time_user, 4),
            "cpu_time_system_sec": round(self.cpu_time_system, 4),
            "wall_clock_ms": round(self.wall_clock_ms, 2),
            "max_memory_kb": self.max_memory_kb,
            "voluntary_ctx_switches": self.voluntary_ctx_switches,
            "involuntary_ctx_switches": self.involuntary_ctx_switches,
        }


@dataclass
class ResourceLimits:
    """Configuration for resource limits."""
    cpu_time: int = config.MAX_CPU_TIME_SECONDS
    memory_bytes: int = config.MAX_MEMORY_BYTES
    file_size_bytes: int = config.MAX_FILE_SIZE_BYTES
    max_processes: int = config.MAX_PROCESSES
    max_open_files: int = config.MAX_OPEN_FILES

    def to_dict(self) -> dict:
        return {
            "cpu_time_seconds": self.cpu_time,
            "memory_mb": self.memory_bytes // (1024 * 1024),
            "file_size_mb": round(self.file_size_bytes / (1024 * 1024), 2),
            "max_processes": self.max_processes,
            "max_open_files": self.max_open_files,
        }


def apply_resource_limits(limits: Optional[ResourceLimits] = None) -> dict:
    """
    Apply hard resource limits to the CURRENT process.
    Must be called inside the worker process before executing user code.
    Returns a dict summarising the limits that were applied.
    """
    if limits is None:
        limits = ResourceLimits()

    applied = {}

    try:
        # CPU time limit
        resource.setrlimit(resource.RLIMIT_CPU, (limits.cpu_time, limits.cpu_time + 1))
        applied["RLIMIT_CPU"] = f"{limits.cpu_time}s hard"
    except (ValueError, OSError) as e:
        applied["RLIMIT_CPU"] = f"failed: {e}"

    try:
        # Address space (virtual memory) limit
        resource.setrlimit(resource.RLIMIT_AS, (limits.memory_bytes, limits.memory_bytes))
        applied["RLIMIT_AS"] = f"{limits.memory_bytes // (1024*1024)} MB"
    except (ValueError, OSError) as e:
        applied["RLIMIT_AS"] = f"failed: {e}"

    try:
        # File size limit
        resource.setrlimit(resource.RLIMIT_FSIZE, (limits.file_size_bytes, limits.file_size_bytes))
        applied["RLIMIT_FSIZE"] = f"{limits.file_size_bytes // 1024} KB"
    except (ValueError, OSError) as e:
        applied["RLIMIT_FSIZE"] = f"failed: {e}"

    try:
        # Process limit (prevent fork bombs)
        resource.setrlimit(resource.RLIMIT_NPROC, (limits.max_processes, limits.max_processes))
        applied["RLIMIT_NPROC"] = f"{limits.max_processes}"
    except (ValueError, OSError) as e:
        applied["RLIMIT_NPROC"] = f"failed: {e}"

    try:
        # Open files limit
        resource.setrlimit(resource.RLIMIT_NOFILE, (limits.max_open_files, limits.max_open_files))
        applied["RLIMIT_NOFILE"] = f"{limits.max_open_files}"
    except (ValueError, OSError) as e:
        applied["RLIMIT_NOFILE"] = f"failed: {e}"

    return applied


def get_resource_usage() -> ResourceUsage:
    """Capture current resource usage of this process."""
    ru = resource.getrusage(resource.RUSAGE_SELF)
    return ResourceUsage(
        cpu_time_user=ru.ru_utime,
        cpu_time_system=ru.ru_stime,
        max_memory_kb=ru.ru_maxrss,
        voluntary_ctx_switches=ru.ru_nvcsw,
        involuntary_ctx_switches=ru.ru_nivcsw,
    )


class ResourceTimer:
    """Context manager to measure wall-clock execution time."""

    def __init__(self):
        self.start_time: float = 0
        self.end_time: float = 0
        self.elapsed_ms: float = 0

    def __enter__(self):
        self.start_time = time.perf_counter()
        return self

    def __exit__(self, *args):
        self.end_time = time.perf_counter()
        self.elapsed_ms = (self.end_time - self.start_time) * 1000
