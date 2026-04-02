# Controlled Execution Sandbox

A **layered security system** for safe execution of untrusted Python input. The sandbox demonstrates real-world security engineering with AST-based parsing, allowlist policy enforcement, isolated execution, resource limits, and OS-level containment.

## Architecture

```
User Input → AST Parser → Policy Engine → Resource Guard → Isolated Worker → Verdict → Audit Log
```

### Security Layers

| Layer | Technology | Purpose |
|-------|-----------|---------|
| **AST Parser** | `ast.parse()`, `ast.walk()` | Inspect code structure before execution |
| **Policy Engine** | Allowlist-based rules | Enforce permitted operations |
| **Resource Guard** | `resource.setrlimit()` | CPU, memory, file size limits |
| **Isolated Worker** | `multiprocessing.Process` | Disposable execution process |
| **Filesystem Guard** | `pathlib.Path.resolve()` | Block sensitive path access |
| **OS Containment** | Namespaces, cgroups, seccomp, AppArmor | Kernel-level restrictions |
| **Audit Logger** | JSON-Lines + SHA-256 | Tamper-aware execution trail |

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Interactive REPL
python main.py

# Run demo scenarios
python main.py --demo

# Launch web UI
python main.py --web

# Single command
python main.py --input "2 + 3 * 4"
```

## Module Structure

```
sandbox/
├── parser.py           # AST parsing & node inspection
├── policy_engine.py    # Allowlist-based rule engine
├── worker.py           # Isolated execution in child process
├── resource_guard.py   # CPU/memory/time limits
├── filesystem_guard.py # Path validation & access control
├── containment.py      # OS-level containment (namespaces, cgroups, seccomp, AppArmor)
├── verdict.py          # Structured verdict builder
└── audit_logger.py     # JSON audit logging

web/
├── app.py              # FastAPI web interface
├── templates/          # HTML templates
└── static/             # CSS & JavaScript

tests/
└── demo_scenarios.py   # 20 demonstration test cases
```

## Policy Decisions

| Decision | Description |
|----------|-------------|
| `ALLOW` | Input passed all security checks |
| `REJECT_PARSE` | Input failed AST parsing |
| `REJECT_AST` | Disallowed AST node types |
| `REJECT_FUNCTION` | Blocked function call |
| `REJECT_IMPORT` | Import statement detected |
| `REJECT_FILE_ACCESS` | File access attempt |
| `REJECT_SYSCALL` | System call via dangerous function |
| `REJECT_NETWORK` | Network access attempt |
| `REJECT_ATTRIBUTE` | Blocked attribute access |
| `REJECT_NAME` | Blocked name reference |
| `REJECT_TIMEOUT` | Execution exceeded time limit |
| `REJECT_RESOURCE_LIMIT` | Resource limit exceeded |

## Demo Scenarios

The sandbox includes 20 pre-built test scenarios covering:

- ✅ **Safe inputs**: Arithmetic, list comprehensions, string operations, built-in functions
- ❌ **Import attacks**: `import os`, `__import__()`, `from subprocess import Popen`
- ❌ **File access**: `open('/etc/passwd')`, path traversal
- ❌ **Code execution**: `exec()`, `eval()`, `compile()`
- ❌ **Introspection**: `getattr()`, `__class__.__mro__`
- ⚠️ **Resource abuse**: Infinite loops, memory exhaustion

## Web Interface

Launch with `python main.py --web` and visit `http://localhost:8000`.

Features:
- Dark-mode security dashboard
- Animated security pipeline visualization
- Code editor with syntax highlighting
- Real-time verdict display
- Containment layer status
- Audit trail viewer
- Pre-loaded demo scenarios
