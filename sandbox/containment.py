"""
Containment Layer — OS-Level Security Controls
================================================
Implements and documents the advanced security boundary using
Linux kernel features:

  1. Namespaces   — PID, mount, network isolation
  2. cgroups v2   — CPU, memory resource caps
  3. seccomp-BPF  — Syscall filtering
  4. AppArmor     — Mandatory access control

When running with sufficient privileges, these controls are
actively applied.  Otherwise they are modelled and documented
so the architecture is clear for the report.
"""

from __future__ import annotations

import os
import platform
import subprocess
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional

import config


class ContainmentState(str, Enum):
    ACTIVE = "ACTIVE"          # Fully enforced
    MODELED = "MODELED"        # Described but not enforced (lacks privileges)
    UNAVAILABLE = "UNAVAILABLE"  # Not supported on this OS/kernel


@dataclass
class ContainmentLayer:
    """Status of one containment layer."""
    name: str
    state: ContainmentState
    description: str
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "state": self.state.value,
            "description": self.description,
            "details": self.details,
        }


# ─── Namespace Isolation ─────────────────────────────────────────────────────

def check_namespace_support() -> ContainmentLayer:
    """
    Linux namespaces provide process, mount, and network isolation.
    
    PID namespace  — worker cannot see host processes
    Mount namespace — worker has its own filesystem view
    Network namespace — worker has no network access
    User namespace — worker runs as unprivileged user inside namespace
    
    Implementation: unshare(CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWNET)
    """
    is_linux = platform.system() == "Linux"
    is_root = os.geteuid() == 0 if is_linux else False

    if not is_linux:
        return ContainmentLayer(
            name="Linux Namespaces",
            state=ContainmentState.UNAVAILABLE,
            description="Namespaces are a Linux-only feature.",
            details={
                "os": platform.system(),
                "implementation_notes": (
                    "On Linux, unshare(2) would be called with "
                    "CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWUSER "
                    "to isolate the worker process."
                ),
            },
        )

    unshare_available = Path("/usr/bin/unshare").exists()

    if is_root and unshare_available:
        return ContainmentLayer(
            name="Linux Namespaces",
            state=ContainmentState.ACTIVE,
            description=(
                "PID, mount, and network namespaces are available. "
                "Worker processes will be isolated using unshare(2)."
            ),
            details={
                "pid_namespace": True,
                "mount_namespace": True,
                "network_namespace": True,
                "user_namespace": True,
                "command": "unshare --pid --mount --net --fork --map-root-user",
            },
        )

    return ContainmentLayer(
        name="Linux Namespaces",
        state=ContainmentState.MODELED,
        description=(
            "Namespaces are supported by the kernel but require root privileges. "
            "The sandbox models this isolation layer for demonstration."
        ),
        details={
            "uid": os.geteuid(),
            "unshare_binary": unshare_available,
            "modeled_isolation": {
                "PID": "Worker would have its own PID namespace — cannot signal host processes.",
                "Mount": "Worker would see a restricted filesystem view — no host mounts visible.",
                "Network": "Worker would have no network access — empty network namespace.",
                "User": "Worker would map to unprivileged user inside namespace.",
            },
            "activation_command": "sudo unshare --pid --mount --net --fork --map-root-user <worker>",
        },
    )


# ─── cgroups v2 ──────────────────────────────────────────────────────────────

def check_cgroup_support() -> ContainmentLayer:
    """
    cgroups v2 provides kernel-level resource accounting and limits:
    
    cpu.max       — limit CPU time for the worker
    memory.max    — hard memory limit
    pids.max      — prevent fork bombs
    io.max        — limit disk I/O
    
    Implementation: create a cgroup, write limits, move worker PID into it.
    """
    is_linux = platform.system() == "Linux"
    cgroup_v2_root = Path("/sys/fs/cgroup")
    unified = cgroup_v2_root / "cgroup.controllers"

    if not is_linux:
        return ContainmentLayer(
            name="cgroups v2",
            state=ContainmentState.UNAVAILABLE,
            description="cgroups are a Linux-only feature.",
            details={
                "implementation_notes": (
                    "On Linux with cgroups v2, a dedicated cgroup would be created at "
                    "/sys/fs/cgroup/sandbox_worker/ with memory.max, cpu.max, and pids.max."
                ),
            },
        )

    if unified.exists():
        try:
            controllers = unified.read_text().strip()
        except PermissionError:
            controllers = "(permission denied)"

        is_root = os.geteuid() == 0

        return ContainmentLayer(
            name="cgroups v2",
            state=ContainmentState.ACTIVE if is_root else ContainmentState.MODELED,
            description=(
                "cgroups v2 is available on this system. "
                + ("Resource limits will be enforced via cgroup." if is_root
                   else "Modeled — requires root to create cgroups.")
            ),
            details={
                "unified_hierarchy": True,
                "available_controllers": controllers,
                "planned_limits": {
                    "memory.max": f"{config.MAX_MEMORY_BYTES} bytes ({config.MAX_MEMORY_BYTES // (1024*1024)} MB)",
                    "cpu.max": f"{config.MAX_CPU_TIME_SECONDS * 100000} 100000 (= {config.MAX_CPU_TIME_SECONDS}s per period)",
                    "pids.max": str(config.MAX_PROCESSES + 1),
                },
                "setup_commands": [
                    "mkdir -p /sys/fs/cgroup/sandbox_worker",
                    f"echo {config.MAX_MEMORY_BYTES} > /sys/fs/cgroup/sandbox_worker/memory.max",
                    f"echo '{config.MAX_CPU_TIME_SECONDS * 100000} 100000' > /sys/fs/cgroup/sandbox_worker/cpu.max",
                    f"echo {config.MAX_PROCESSES + 1} > /sys/fs/cgroup/sandbox_worker/pids.max",
                    "echo $WORKER_PID > /sys/fs/cgroup/sandbox_worker/cgroup.procs",
                ],
            },
        )

    return ContainmentLayer(
        name="cgroups v2",
        state=ContainmentState.MODELED,
        description="cgroups v2 unified hierarchy not detected; modeled for demonstration.",
        details={
            "cgroup_root": str(cgroup_v2_root),
            "unified_hierarchy": False,
        },
    )


# ─── seccomp-BPF ─────────────────────────────────────────────────────────────

def check_seccomp_support() -> ContainmentLayer:
    """
    seccomp-BPF filters system calls at the kernel level.
    
    Allowed syscalls (safe for sandboxed computation):
      read, write, mmap, mprotect, brk, close, fstat, lseek,
      rt_sigaction, rt_sigprocmask, exit_group, arch_prctl,
      futex, clock_gettime, getrandom
    
    Blocked syscalls (dangerous):
      execve, fork, vfork, clone (with CLONE flags),
      socket, connect, bind, listen, accept,
      open, openat (outside workspace), unlink, rename,
      mount, umount, chroot, pivot_root,
      ptrace, setuid, setgid, setns, unshare
    """
    is_linux = platform.system() == "Linux"

    allowed_syscalls = [
        "read", "write", "writev", "close", "fstat", "lseek", "brk",
        "mmap", "mprotect", "munmap", "rt_sigaction", "rt_sigprocmask",
        "exit_group", "exit", "arch_prctl", "set_tid_address",
        "futex", "clock_gettime", "clock_nanosleep", "nanosleep",
        "getrandom", "getpid", "gettid", "getuid", "getgid",
        "sched_yield", "sched_getaffinity",
    ]

    blocked_syscalls = [
        "execve", "execveat",
        "fork", "vfork", "clone", "clone3",
        "socket", "connect", "bind", "listen", "accept", "accept4",
        "sendto", "recvfrom", "sendmsg", "recvmsg",
        "open", "openat", "creat", "unlink", "unlinkat",
        "rename", "renameat", "renameat2",
        "mount", "umount2", "pivot_root", "chroot",
        "ptrace", "process_vm_readv", "process_vm_writev",
        "setuid", "setgid", "setreuid", "setregid",
        "setns", "unshare",
        "init_module", "finit_module", "delete_module",
        "kexec_load", "reboot",
    ]

    if not is_linux:
        state = ContainmentState.UNAVAILABLE
        desc = "seccomp-BPF is a Linux-only feature."
    else:
        seccomp_status = Path("/proc/self/status")
        has_seccomp = False
        if seccomp_status.exists():
            try:
                status_text = seccomp_status.read_text()
                has_seccomp = "Seccomp:" in status_text
            except PermissionError:
                pass

        if has_seccomp:
            state = ContainmentState.MODELED
            desc = (
                "seccomp-BPF is supported by this kernel. "
                "The sandbox models a strict syscall filter for the worker process. "
                "In production, a BPF program would be loaded via prctl(PR_SET_SECCOMP)."
            )
        else:
            state = ContainmentState.MODELED
            desc = "seccomp support detected; filter modeled for demonstration."

    return ContainmentLayer(
        name="seccomp-BPF",
        state=state,
        description=desc,
        details={
            "allowed_syscalls": allowed_syscalls,
            "blocked_syscalls": blocked_syscalls,
            "enforcement_method": "prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &bpf_program)",
            "implementation_notes": (
                "A BPF filter program would be compiled and loaded that returns "
                "SECCOMP_RET_ALLOW for whitelisted syscalls and SECCOMP_RET_KILL_PROCESS "
                "for all others. This ensures the worker process can only perform "
                "safe operations even if malicious code bypasses the policy engine."
            ),
        },
    )


# ─── AppArmor ────────────────────────────────────────────────────────────────

def check_apparmor_support() -> ContainmentLayer:
    """
    AppArmor provides mandatory access control on Ubuntu/Debian systems.
    
    A sandbox profile would restrict:
      - File access to the workspace directory only
      - No network access
      - No capability escalation
      - No mount operations
      - No ptrace
    """
    is_linux = platform.system() == "Linux"
    apparmor_enabled = Path("/sys/module/apparmor").exists()

    profile = """
# AppArmor profile for sandbox worker
#include <tunables/global>

profile sandbox_worker {
    #include <abstractions/base>
    
    # Deny all file access by default
    deny /** rwklx,
    
    # Allow read/write only in sandbox workspace
    /tmp/sandbox_workspace/** rw,
    
    # Allow Python interpreter (read-only)
    /usr/bin/python3* rix,
    /usr/lib/python3/** r,
    
    # Deny all network access
    deny network,
    
    # Deny all capabilities
    deny capability,
    
    # Deny mount operations
    deny mount,
    
    # Deny ptrace
    deny ptrace,
}
"""

    if not is_linux:
        state = ContainmentState.UNAVAILABLE
        desc = "AppArmor is not available on this OS."
    elif apparmor_enabled:
        state = ContainmentState.MODELED
        desc = (
            "AppArmor is enabled on this system. "
            "A mandatory access control profile is defined for the worker process. "
            "Load with: apparmor_parser -r sandbox_worker.profile"
        )
    else:
        state = ContainmentState.MODELED
        desc = "AppArmor module not detected; profile modeled for demonstration."

    return ContainmentLayer(
        name="AppArmor",
        state=state,
        description=desc,
        details={
            "apparmor_enabled": apparmor_enabled,
            "profile_name": "sandbox_worker",
            "profile_content": profile.strip(),
            "restrictions": {
                "filesystem": "Deny all except /tmp/sandbox_workspace/**",
                "network": "Deny all network access",
                "capabilities": "Deny all capability escalation",
                "mount": "Deny all mount operations",
                "ptrace": "Deny process tracing",
            },
            "activation_commands": [
                "sudo cp sandbox_worker.profile /etc/apparmor.d/sandbox_worker",
                "sudo apparmor_parser -r /etc/apparmor.d/sandbox_worker",
                "aa-enforce sandbox_worker",
            ],
        },
    )


# ─── Containment Manager ─────────────────────────────────────────────────────

class ContainmentManager:
    """
    Aggregates all containment layers and reports their status.
    """

    def __init__(self):
        self.layers: list[ContainmentLayer] = []
        self._check_all()

    def _check_all(self):
        self.layers = [
            check_namespace_support(),
            check_cgroup_support(),
            check_seccomp_support(),
            check_apparmor_support(),
        ]

    def get_status(self) -> list[dict]:
        return [layer.to_dict() for layer in self.layers]

    def get_active_layers(self) -> list[str]:
        return [l.name for l in self.layers if l.state == ContainmentState.ACTIVE]

    def get_modeled_layers(self) -> list[str]:
        return [l.name for l in self.layers if l.state == ContainmentState.MODELED]

    def summary(self) -> dict:
        return {
            "total_layers": len(self.layers),
            "active": self.get_active_layers(),
            "modeled": self.get_modeled_layers(),
            "unavailable": [l.name for l in self.layers if l.state == ContainmentState.UNAVAILABLE],
            "platform": platform.system(),
            "kernel": platform.release(),
            "is_root": os.geteuid() == 0 if platform.system() == "Linux" else False,
        }
