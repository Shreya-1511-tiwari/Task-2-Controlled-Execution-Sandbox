"""
Isolated Worker — Disposable Execution Process
================================================
Runs approved user code inside a separate process with:
  • Restricted built-ins (only allowlisted functions)
  • Resource limits (CPU, memory, file size)
  • Wall-clock timeout (killed if exceeded)
  • Captured stdout/stderr
  • No access to host globals

Design principle: every execution is disposable.
The worker process is created, used once, and destroyed.

Implementation note: Uses multiprocessing.Pipe instead of Queue
because Pipe does not require background threads — this is critical
since we restrict NPROC to prevent fork bombs, which would also
block Queue's internal thread.
"""

from __future__ import annotations

import io
import json
import multiprocessing
import multiprocessing.connection
import os
import sys
import traceback
import time
from typing import Optional

import config
from sandbox.resource_guard import (
    ResourceLimits,
    ResourceUsage,
    ResourceTimer,
    apply_resource_limits,
    get_resource_usage,
)


def _build_restricted_builtins() -> dict:
    """
    Construct a restricted __builtins__ dict containing ONLY
    the functions listed in config.ALLOWED_BUILTINS.
    """
    import builtins as _builtins

    safe = {}
    for name in config.ALLOWED_BUILTINS:
        if hasattr(_builtins, name):
            safe[name] = getattr(_builtins, name)

    # Add None, True, False for basic operation
    safe["None"] = None
    safe["True"] = True
    safe["False"] = False

    return safe


def _worker_target(
    code: str,
    mode: str,
    result_pipe: multiprocessing.connection.Connection,
    limits: Optional[dict] = None,
):
    """
    Worker function that runs inside the child process.
    Applies resource limits, executes the code, and sends results
    back through a Pipe (no threads needed).
    """
    output = ""
    error = ""
    success = False
    resource_usage = {}
    limits_applied = {}

    try:
        # ── Apply resource limits ────────────────────────────────
        rl = ResourceLimits(**(limits or {}))
        limits_applied = apply_resource_limits(rl)

        # ── Build restricted execution environment ───────────────
        restricted_builtins = _build_restricted_builtins()
        restricted_globals = {"__builtins__": restricted_builtins}
        restricted_locals = {}

        # ── Capture stdout/stderr ────────────────────────────────
        stdout_capture = io.StringIO()
        stderr_capture = io.StringIO()
        old_stdout = sys.stdout
        old_stderr = sys.stderr
        sys.stdout = stdout_capture
        sys.stderr = stderr_capture

        try:
            if mode == "eval":
                # Single expression — capture the result
                compiled = compile(code, "<sandbox>", "eval")
                result = eval(compiled, restricted_globals, restricted_locals)
                if result is not None:
                    print(repr(result))
            else:
                # Statement(s) — execute
                compiled = compile(code, "<sandbox>", "exec")
                exec(compiled, restricted_globals, restricted_locals)

            success = True

        except MemoryError:
            print("⚠ MemoryError: Execution exceeded memory limit.", file=stderr_capture)
        except RecursionError:
            print("⚠ RecursionError: Maximum recursion depth exceeded.", file=stderr_capture)
        except Exception as e:
            print(f"⚠ {type(e).__name__}: {e}", file=stderr_capture)
        finally:
            sys.stdout = old_stdout
            sys.stderr = old_stderr

        output = stdout_capture.getvalue()[:config.MAX_OUTPUT_LENGTH]
        error = stderr_capture.getvalue()[:config.MAX_OUTPUT_LENGTH]

        # ── Capture resource usage ───────────────────────────────
        ru = get_resource_usage()
        resource_usage = ru.to_dict()

    except Exception as e:
        error = f"Worker internal error: {type(e).__name__}: {e}"

    try:
        result_pipe.send({
            "success": success,
            "output": output,
            "error": error,
            "resource_usage": resource_usage,
            "limits_applied": limits_applied,
        })
    except Exception:
        # If pipe send fails (e.g. broken pipe), write to stderr as last resort
        pass
    finally:
        result_pipe.close()


class IsolatedWorker:
    """
    Manages the lifecycle of a disposable worker process.
    """

    def __init__(self, timeout: int = config.MAX_WALL_CLOCK_SECONDS):
        self.timeout = timeout

    def execute(self, code: str, mode: str = "exec") -> dict:
        """
        Execute approved code in an isolated worker process.
        Returns a dict with output, errors, timing, and resource usage.
        """
        # Use Pipe instead of Queue — no background threads needed
        parent_conn, child_conn = multiprocessing.Pipe(duplex=False)

        process = multiprocessing.Process(
            target=_worker_target,
            args=(code, mode, child_conn),
            daemon=True,
        )

        timer = ResourceTimer()

        with timer:
            process.start()
            child_conn.close()  # Close child end in parent
            process.join(timeout=self.timeout)

        # ── Check if process is still alive (timeout) ────────────
        terminated = False
        termination_reason = None

        if process.is_alive():
            process.kill()
            process.join(timeout=2)
            terminated = True
            termination_reason = (
                f"Wall-clock timeout: execution exceeded {self.timeout}s limit. "
                f"Process was forcefully terminated."
            )

        # ── Collect results from pipe ────────────────────────────
        result = None
        try:
            if parent_conn.poll(timeout=0.5):
                result = parent_conn.recv()
        except (EOFError, OSError):
            pass
        finally:
            parent_conn.close()

        if result is None:
            result = {
                "success": False,
                "output": "",
                "error": termination_reason or "Worker process did not return results.",
                "resource_usage": {},
                "limits_applied": {},
            }

        # ── Check exit code ──────────────────────────────────────
        exit_code = process.exitcode
        if exit_code is not None and exit_code < 0:
            import signal
            try:
                sig_name = signal.Signals(-exit_code).name
            except (ValueError, AttributeError):
                sig_name = f"signal {-exit_code}"

            if not terminated:
                terminated = True
                if exit_code == -9:  # SIGKILL — usually from OOM or CPU limit
                    termination_reason = (
                        f"Process killed by {sig_name}. "
                        f"Likely exceeded CPU time or memory resource limit."
                    )
                elif exit_code == -24:  # SIGXCPU
                    termination_reason = (
                        f"CPU time limit exceeded. Process received {sig_name}."
                    )
                else:
                    termination_reason = f"Process terminated by {sig_name} (exit code: {exit_code})."

        result["terminated"] = terminated
        result["termination_reason"] = termination_reason
        result["execution_time_ms"] = timer.elapsed_ms
        result["exit_code"] = exit_code

        return result
