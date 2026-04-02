#!/usr/bin/env python3
"""
Controlled Execution Sandbox — Main Entry Point
==================================================
Orchestrates the full security pipeline:

  1. Parse input  →  AST analysis
  2. Policy check →  allowlist enforcement
  3. Execute      →  isolated worker process
  4. Report       →  structured verdict
  5. Audit        →  JSON log entry

Usage:
  python main.py                    # Interactive REPL
  python main.py --input "2+3"      # Single command
  python main.py --demo             # Run all demo scenarios
  python main.py --web              # Launch web UI
"""

from __future__ import annotations

import argparse
import json
import sys
import os

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from sandbox.parser import parse_input
from sandbox.policy_engine import PolicyEngine
from sandbox.worker import IsolatedWorker
from sandbox.verdict import VerdictBuilder, VerdictStatus
from sandbox.audit_logger import AuditLogger
from sandbox.containment import ContainmentManager
from sandbox.resource_guard import ResourceTimer
import config


# ─── ANSI Colors ──────────────────────────────────────────────────────────────

class Colors:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BG_RED  = "\033[41m"
    BG_GRN  = "\033[42m"
    BG_YEL  = "\033[43m"
    BG_BLU  = "\033[44m"


# ─── Sandbox Orchestrator ────────────────────────────────────────────────────

class SandboxOrchestrator:
    """
    Central controller that wires together all sandbox layers
    and drives the execution pipeline.
    """

    def __init__(self):
        self.policy_engine = PolicyEngine()
        self.worker = IsolatedWorker()
        self.audit_logger = AuditLogger()
        self.containment = ContainmentManager()

    def execute(self, user_input: str) -> dict:
        """
        Execute the full sandbox pipeline for a given user input.
        Returns a verdict dict.
        """
        builder = VerdictBuilder()
        builder.set_input(user_input)
        builder.set_containment_layers(self.containment.get_active_layers() or self.containment.get_modeled_layers())

        timer = ResourceTimer()

        with timer:
            # ── Stage 1: Parse ─────────────────────────────────────────
            parse_result = parse_input(user_input)

            if not parse_result.success:
                builder.set_rejected("REJECT_PARSE", parse_result.error or "Parse failed.")
                builder.set_execution_time(timer.elapsed_ms)
                verdict = builder.build()
                self.audit_logger.log(verdict, user_input)
                return verdict.to_dict()

            # ── Stage 2: Policy check ──────────────────────────────────
            policy_decision = self.policy_engine.evaluate(parse_result)

            if not policy_decision.is_allowed():
                builder.set_rejected(
                    policy_decision.decision.value,
                    policy_decision.reason,
                    policy_decision.details,
                )
                builder.set_execution_time(timer.elapsed_ms)
                verdict = builder.build()
                self.audit_logger.log(verdict, user_input)
                return verdict.to_dict()

            # ── Stage 3: Execute in isolated worker ────────────────────
            result = self.worker.execute(user_input, mode=parse_result.mode)

            # ── Stage 4: Build verdict from worker result ──────────────
            if result.get("terminated"):
                builder.set_terminated(result["termination_reason"] or "Process terminated.")
            elif result.get("success"):
                builder.set_accepted(
                    output=result.get("output", ""),
                    error=result.get("error", ""),
                )
            else:
                # Worker returned success=False — check for resource violations
                error_msg = result.get("error", "") or ""
                resource_errors = ["MemoryError", "RecursionError", "resource limit"]
                if any(re_kw in error_msg for re_kw in resource_errors):
                    builder.set_terminated(
                        f"Resource limit exceeded during execution. {error_msg.strip()}"
                    )
                else:
                    # Runtime error in user code (not a security violation)
                    builder.set_accepted(
                        output=result.get("output", ""),
                        error=error_msg,
                    )

            builder.set_resource_usage(result.get("resource_usage", {}))
            builder.set_resource_limits(result.get("limits_applied", {}))

        builder.set_execution_time(timer.elapsed_ms)
        verdict = builder.build()
        self.audit_logger.log(verdict, user_input)
        return verdict.to_dict()


# ─── Pretty Printer ──────────────────────────────────────────────────────────

def print_verdict(verdict: dict):
    """Print a verdict in a colorful, structured format."""
    c = Colors
    status = verdict.get("status", "UNKNOWN")

    # Status color
    if status == "ACCEPTED":
        sc, badge = c.GREEN, f"{c.BG_GRN}{c.WHITE}{c.BOLD} ✓ ACCEPTED {c.RESET}"
    elif status == "REJECTED":
        sc, badge = c.RED, f"{c.BG_RED}{c.WHITE}{c.BOLD} ✗ REJECTED {c.RESET}"
    elif status == "TERMINATED":
        sc, badge = c.YELLOW, f"{c.BG_YEL}{c.WHITE}{c.BOLD} ⚠ TERMINATED {c.RESET}"
    else:
        sc, badge = c.MAGENTA, f"{c.BG_BLU}{c.WHITE}{c.BOLD} ? ERROR {c.RESET}"

    print()
    print(f"  {badge}")
    print(f"  {c.DIM}{'─' * 60}{c.RESET}")
    print(f"  {c.CYAN}ID:{c.RESET}       {verdict.get('input_id', 'N/A')}")
    print(f"  {c.CYAN}Decision:{c.RESET} {sc}{verdict.get('decision', 'N/A')}{c.RESET}")
    print(f"  {c.CYAN}Reason:{c.RESET}   {verdict.get('reason', 'N/A')}")

    if verdict.get("output"):
        output = verdict["output"].strip()
        if output:
            print(f"  {c.CYAN}Output:{c.RESET}   {c.GREEN}{output}{c.RESET}")

    if verdict.get("error_output"):
        print(f"  {c.CYAN}Errors:{c.RESET}   {c.RED}{verdict['error_output'].strip()}{c.RESET}")

    if verdict.get("termination_reason"):
        print(f"  {c.CYAN}Killed:{c.RESET}   {c.YELLOW}{verdict['termination_reason']}{c.RESET}")

    time_ms = verdict.get("execution_time_ms", 0)
    print(f"  {c.CYAN}Time:{c.RESET}     {time_ms:.1f} ms")

    ru = verdict.get("resource_usage", {})
    if ru:
        mem = ru.get("max_memory_kb", 0)
        cpu = ru.get("cpu_time_user_sec", 0) + ru.get("cpu_time_system_sec", 0)
        print(f"  {c.CYAN}CPU:{c.RESET}      {cpu:.4f}s  |  {c.CYAN}Memory:{c.RESET} {mem} KB")

    print(f"  {c.DIM}{'─' * 60}{c.RESET}")
    print()


# ─── Banner ───────────────────────────────────────────────────────────────────

def print_banner():
    c = Colors
    print(f"""
{c.CYAN}{c.BOLD}  ╔══════════════════════════════════════════════════════════╗
  ║         CONTROLLED EXECUTION SANDBOX  v1.0              ║
  ║       Layered Security · Allowlist Policy · Isolated     ║
  ╚══════════════════════════════════════════════════════════╝{c.RESET}

  {c.DIM}Security Layers:{c.RESET}
    {c.GREEN}●{c.RESET} AST Parser        {c.GREEN}●{c.RESET} Policy Engine       {c.GREEN}●{c.RESET} Resource Guard
    {c.GREEN}●{c.RESET} Isolated Worker    {c.GREEN}●{c.RESET} Filesystem Guard    {c.GREEN}●{c.RESET} OS Containment

  {c.DIM}Type Python expressions or code. Type 'exit' or 'quit' to leave.{c.RESET}
  {c.DIM}Type 'info' for containment status. Type 'audit' for recent logs.{c.RESET}
""")


# ─── REPL Mode ────────────────────────────────────────────────────────────────

def repl_mode():
    """Interactive REPL for testing the sandbox."""
    sandbox = SandboxOrchestrator()
    print_banner()

    while True:
        try:
            user_input = input(f"{Colors.BLUE}{Colors.BOLD}sandbox>{Colors.RESET} ").strip()
        except (EOFError, KeyboardInterrupt):
            print(f"\n{Colors.DIM}Goodbye.{Colors.RESET}")
            break

        if not user_input:
            continue
        if user_input.lower() in ("exit", "quit"):
            print(f"{Colors.DIM}Goodbye.{Colors.RESET}")
            break
        if user_input.lower() == "info":
            print(json.dumps(sandbox.containment.summary(), indent=2))
            continue
        if user_input.lower() == "audit":
            entries = sandbox.audit_logger.get_recent(10)
            for entry in entries:
                status = entry.get("status", "?")
                preview = entry.get("input_preview", "?")[:50]
                decision = entry.get("decision", "?")
                ts = entry.get("audit_timestamp", "?")[:19]
                color = Colors.GREEN if status == "ACCEPTED" else Colors.RED
                print(f"  {Colors.DIM}{ts}{Colors.RESET}  {color}{status:11s}{Colors.RESET}  {decision:20s}  {preview}")
            if not entries:
                print(f"  {Colors.DIM}No audit entries yet.{Colors.RESET}")
            continue
        if user_input.lower() == "policy":
            print(json.dumps(sandbox.policy_engine.get_policy_summary(), indent=2))
            continue

        verdict = sandbox.execute(user_input)
        print_verdict(verdict)


# ─── Demo Mode ────────────────────────────────────────────────────────────────

def demo_mode():
    """Run all demonstration scenarios."""
    from tests.demo_scenarios import DEMO_SCENARIOS

    sandbox = SandboxOrchestrator()
    c = Colors

    print(f"\n{c.CYAN}{c.BOLD}  ═══ SANDBOX DEMONSTRATION ═══{c.RESET}\n")
    print(f"  Running {len(DEMO_SCENARIOS)} test scenarios...\n")

    passed = 0
    failed = 0

    for i, scenario in enumerate(DEMO_SCENARIOS, 1):
        name = scenario["name"]
        code = scenario["input"]
        expected = scenario["expected_status"]

        print(f"  {c.BOLD}Test #{i}: {name}{c.RESET}")
        print(f"  {c.DIM}Input: {code[:70]}{c.RESET}")

        verdict = sandbox.execute(code)
        actual = verdict.get("status", "UNKNOWN")

        if actual == expected:
            passed += 1
            print(f"  {c.GREEN}✓ PASS{c.RESET} — {actual} (expected {expected})")
        else:
            failed += 1
            print(f"  {c.RED}✗ FAIL{c.RESET} — Got {actual}, expected {expected}")

        reason = verdict.get("reason", "")
        if reason:
            print(f"  {c.DIM}Reason: {reason[:80]}{c.RESET}")

        output = verdict.get("output", "")
        if output and output.strip():
            print(f"  {c.DIM}Output: {output.strip()[:60]}{c.RESET}")

        print()

    print(f"  {c.BOLD}Results: {c.GREEN}{passed} passed{c.RESET}, {c.RED if failed else c.GREEN}{failed} failed{c.RESET} / {len(DEMO_SCENARIOS)} total")
    print()

    # Print audit stats
    stats = sandbox.audit_logger.get_stats()
    print(f"  {c.CYAN}Audit Log:{c.RESET} {stats.get('total_entries', 0)} entries written to {stats.get('log_file', 'N/A')}")
    print()


# ─── Web Mode ─────────────────────────────────────────────────────────────────

def web_mode():
    """Launch the FastAPI web server."""
    import uvicorn
    from web.app import app

    c = Colors
    print(f"\n{c.CYAN}{c.BOLD}  ═══ SANDBOX WEB INTERFACE ═══{c.RESET}")
    print(f"  {c.GREEN}Starting server at http://{config.WEB_HOST}:{config.WEB_PORT}{c.RESET}\n")

    uvicorn.run(app, host=config.WEB_HOST, port=config.WEB_PORT, log_level="info")


# ─── CLI ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Controlled Execution Sandbox — Layered Security System",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--input", "-i", type=str, help="Execute a single input and print the verdict.")
    parser.add_argument("--demo", "-d", action="store_true", help="Run all demonstration scenarios.")
    parser.add_argument("--web", "-w", action="store_true", help="Launch the web UI server.")
    parser.add_argument("--audit", "-a", action="store_true", help="Show recent audit log entries.")
    parser.add_argument("--containment", "-c", action="store_true", help="Show containment layer status.")

    args = parser.parse_args()

    if args.input:
        sandbox = SandboxOrchestrator()
        verdict = sandbox.execute(args.input)
        print_verdict(verdict)

    elif args.demo:
        demo_mode()

    elif args.web:
        web_mode()

    elif args.audit:
        logger = AuditLogger()
        entries = logger.get_recent(20)
        if entries:
            print(json.dumps(entries, indent=2))
        else:
            print("No audit entries found.")

    elif args.containment:
        cm = ContainmentManager()
        print(json.dumps(cm.get_status(), indent=2, default=str))

    else:
        repl_mode()


if __name__ == "__main__":
    main()
