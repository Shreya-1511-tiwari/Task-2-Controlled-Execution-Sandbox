"""
Controlled Execution Sandbox — Central Configuration
=====================================================
All tuneable parameters for the sandbox security system.
Environment variable overrides are supported for deployment flexibility.
"""

import os
from pathlib import Path

# ─── Paths ────────────────────────────────────────────────────────────────────
BASE_DIR = Path(__file__).resolve().parent
SANDBOX_WORKSPACE = Path(os.getenv("SANDBOX_WORKSPACE", "/tmp/sandbox_workspace"))
AUDIT_LOG_PATH = BASE_DIR / "audit_log.jsonl"

# ─── Execution Limits ────────────────────────────────────────────────────────
MAX_CPU_TIME_SECONDS = int(os.getenv("SANDBOX_CPU_LIMIT", "5"))
MAX_WALL_CLOCK_SECONDS = int(os.getenv("SANDBOX_WALL_LIMIT", "10"))
MAX_MEMORY_BYTES = int(os.getenv("SANDBOX_MEM_LIMIT", str(128 * 1024 * 1024)))  # 128 MB
MAX_FILE_SIZE_BYTES = int(os.getenv("SANDBOX_FILE_LIMIT", str(1 * 1024 * 1024)))  # 1 MB
MAX_PROCESSES = int(os.getenv("SANDBOX_PROC_LIMIT", "1"))  # minimal: worker itself only
MAX_OPEN_FILES = int(os.getenv("SANDBOX_FD_LIMIT", "16"))
MAX_OUTPUT_LENGTH = int(os.getenv("SANDBOX_OUTPUT_LIMIT", "10000"))  # chars

# ─── Allowed Built-in Functions ───────────────────────────────────────────────
ALLOWED_BUILTINS = {
    # Math / conversion
    "abs", "round", "pow", "divmod", "min", "max", "sum",
    "int", "float", "complex", "bool",
    # String / repr
    "str", "repr", "chr", "ord", "format", "ascii",
    # Collections
    "list", "dict", "tuple", "set", "frozenset",
    "len", "sorted", "reversed", "enumerate", "zip", "map", "filter",
    "range", "iter", "next", "slice",
    # Type checking
    "type", "isinstance", "issubclass", "callable", "hash", "id",
    # I/O (safe)
    "print", "input",
    # Misc
    "all", "any", "bin", "hex", "oct",
}

# ─── Blocked Function Names (always reject even if they appear as Name nodes) ─
BLOCKED_NAMES = {
    "exec", "eval", "compile", "__import__",
    "open", "file",
    "getattr", "setattr", "delattr",
    "globals", "locals", "vars", "dir",
    "breakpoint", "exit", "quit",
    "memoryview", "bytearray",
    "classmethod", "staticmethod", "property",
    "super",
    "__builtins__", "__loader__", "__spec__",
}

# ─── Blocked Module Names ────────────────────────────────────────────────────
BLOCKED_MODULES = {
    "os", "sys", "subprocess", "shutil", "shlex",
    "socket", "http", "urllib", "requests", "ftplib", "smtplib",
    "ctypes", "cffi", "signal",
    "importlib", "pkgutil",
    "pickle", "shelve", "marshal",
    "code", "codeop", "compileall",
    "multiprocessing", "threading", "concurrent",
    "resource", "gc", "tracemalloc",
    "pathlib", "tempfile", "glob", "fnmatch",
    "io", "builtins", "_thread",
    "webbrowser", "antigravity",
}

# ─── Blocked Attribute Names ─────────────────────────────────────────────────
BLOCKED_ATTRIBUTES = {
    "__subclasses__", "__bases__", "__mro__", "__class__",
    "__globals__", "__code__", "__closure__",
    "__dict__", "__init_subclass__", "__set_name__",
    "system", "popen", "exec", "spawn",
    "environ", "path",
}

# ─── Dangerous Shell Commands ────────────────────────────────────────────────
BLOCKED_COMMANDS = {
    "rm", "dd", "mkfs", "fdisk", "mount", "umount",
    "chmod", "chown", "chgrp", "chroot",
    "kill", "killall", "pkill",
    "nc", "ncat", "netcat", "nmap", "curl", "wget",
    "ssh", "scp", "sftp", "telnet", "ftp",
    "sudo", "su", "doas", "passwd",
    "iptables", "ip6tables", "nft",
    "reboot", "shutdown", "halt", "poweroff", "init",
    "insmod", "modprobe", "rmmod",
    "cat", "head", "tail", "less", "more",  # reading files
    "cp", "mv", "ln",  # file manipulation
    "bash", "sh", "zsh", "dash", "csh", "fish",  # shells
    "python", "python3", "perl", "ruby", "node",  # interpreters
}

# ─── Sensitive Filesystem Paths ──────────────────────────────────────────────
SENSITIVE_PATHS = {
    "/etc", "/root", "/home", "/var", "/proc", "/sys",
    "/dev", "/boot", "/usr", "/sbin", "/bin",
    "/lib", "/lib64", "/opt", "/srv", "/run",
    "/snap", "/mnt", "/media",
}

# ─── Web Server ──────────────────────────────────────────────────────────────
WEB_HOST = os.getenv("SANDBOX_HOST", "0.0.0.0")
WEB_PORT = int(os.getenv("SANDBOX_PORT", "8000"))
