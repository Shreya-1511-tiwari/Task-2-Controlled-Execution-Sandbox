"""
FastAPI Web Application — Sandbox Control Interface
=====================================================
Provides a browser-based interface for submitting inputs,
viewing verdicts, checking containment status, and browsing
the audit trail.
"""

from __future__ import annotations

import sys
import os

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from typing import Optional

from sandbox.parser import parse_input
from sandbox.policy_engine import PolicyEngine
from sandbox.worker import IsolatedWorker
from sandbox.verdict import VerdictBuilder
from sandbox.audit_logger import AuditLogger
from sandbox.containment import ContainmentManager
from sandbox.resource_guard import ResourceTimer
import config


# ─── FastAPI App ──────────────────────────────────────────────────────────────

app = FastAPI(
    title="Controlled Execution Sandbox",
    description="A layered security system for safe execution of untrusted input.",
    version="1.0.0",
)

# Static files
STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")
TEMPLATE_DIR = os.path.join(os.path.dirname(__file__), "templates")

app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

# ─── Shared Instances ────────────────────────────────────────────────────────

policy_engine = PolicyEngine()
worker = IsolatedWorker()
audit_logger = AuditLogger()
containment_manager = ContainmentManager()


# ─── Request/Response Models ─────────────────────────────────────────────────

class ExecuteRequest(BaseModel):
    code: str
    timeout: Optional[int] = None


class ExecuteResponse(BaseModel):
    verdict: dict


# ─── Routes ──────────────────────────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse)
async def index():
    """Serve the main web UI."""
    html_path = os.path.join(TEMPLATE_DIR, "index.html")
    with open(html_path, "r", encoding="utf-8") as f:
        return HTMLResponse(content=f.read())


@app.post("/api/execute")
async def execute_code(req: ExecuteRequest):
    """
    Execute user input through the full sandbox pipeline.
    Returns a structured verdict.
    """
    user_input = req.code.strip()

    if not user_input:
        return JSONResponse({"verdict": {
            "status": "REJECTED",
            "decision": "REJECT_PARSE",
            "reason": "Empty input provided.",
        }})

    # Apply custom timeout if provided
    if req.timeout and 1 <= req.timeout <= 30:
        w = IsolatedWorker(timeout=req.timeout)
    else:
        w = worker

    builder = VerdictBuilder()
    builder.set_input(user_input)
    builder.set_containment_layers(
        containment_manager.get_active_layers() or containment_manager.get_modeled_layers()
    )

    timer = ResourceTimer()

    with timer:
        # Stage 1: Parse
        parse_result = parse_input(user_input)

        if not parse_result.success:
            builder.set_rejected("REJECT_PARSE", parse_result.error or "Parse failed.")
            builder.set_execution_time(timer.elapsed_ms)
            verdict = builder.build()
            audit_logger.log(verdict, user_input)
            return {"verdict": verdict.to_dict()}

        # Stage 2: Policy check
        policy_decision = policy_engine.evaluate(parse_result)

        if not policy_decision.is_allowed():
            builder.set_rejected(
                policy_decision.decision.value,
                policy_decision.reason,
                policy_decision.details,
            )
            builder.set_execution_time(timer.elapsed_ms)
            verdict = builder.build()
            audit_logger.log(verdict, user_input)
            return {"verdict": verdict.to_dict()}

        # Stage 3: Execute in isolated worker
        result = w.execute(user_input, mode=parse_result.mode)

        if result.get("terminated"):
            builder.set_terminated(result["termination_reason"] or "Process terminated.")
        elif result.get("success"):
            builder.set_accepted(
                output=result.get("output", ""),
                error=result.get("error", ""),
            )
        else:
            error_msg = result.get("error", "") or ""
            resource_errors = ["MemoryError", "RecursionError", "resource limit"]
            if any(re_kw in error_msg for re_kw in resource_errors):
                builder.set_terminated(
                    f"Resource limit exceeded during execution. {error_msg.strip()}"
                )
            else:
                builder.set_accepted(
                    output=result.get("output", ""),
                    error=error_msg,
                )

        builder.set_resource_usage(result.get("resource_usage", {}))
        builder.set_resource_limits(result.get("limits_applied", {}))

    builder.set_execution_time(timer.elapsed_ms)
    verdict = builder.build()
    audit_logger.log(verdict, user_input)
    return {"verdict": verdict.to_dict()}


@app.get("/api/audit")
async def get_audit_log(count: int = 50):
    """Return recent audit log entries."""
    entries = audit_logger.get_recent(count)
    stats = audit_logger.get_stats()
    return {"entries": entries, "stats": stats}


@app.get("/api/policy")
async def get_policy():
    """Return the current security policy configuration."""
    return {"policy": policy_engine.get_policy_summary()}


@app.get("/api/containment")
async def get_containment():
    """Return containment layer status."""
    return {
        "summary": containment_manager.summary(),
        "layers": containment_manager.get_status(),
    }


@app.get("/api/demos")
async def get_demos():
    """Return the list of demonstration scenarios."""
    from tests.demo_scenarios import DEMO_SCENARIOS
    return {"scenarios": DEMO_SCENARIOS}
