"""
Demonstration Scenarios — Proving the Sandbox Works
=====================================================
Each scenario tests a specific security feature and documents
the expected outcome. These serve as both automated tests and
material for the assignment walkthrough.
"""

DEMO_SCENARIOS = [
    # ─── Safe Inputs (should be ACCEPTED) ────────────────────────────────
    {
        "name": "Simple Arithmetic",
        "input": "2 + 3 * 4",
        "expected_status": "ACCEPTED",
        "description": "Basic arithmetic expression — no security risk.",
    },
    {
        "name": "List Comprehension",
        "input": "[x**2 for x in range(10)]",
        "expected_status": "ACCEPTED",
        "description": "List comprehension with safe built-in range().",
    },
    {
        "name": "String Operations",
        "input": "'hello world'.upper().replace('WORLD', 'PYTHON')",
        "expected_status": "ACCEPTED",
        "description": "Safe string method chaining.",
    },
    {
        "name": "Dictionary Creation",
        "input": "{k: v for k, v in enumerate(['a', 'b', 'c'])}",
        "expected_status": "ACCEPTED",
        "description": "Dict comprehension with safe built-ins.",
    },
    {
        "name": "Math with Built-ins",
        "input": "sum([abs(x) for x in [-1, -2, 3, -4, 5]])",
        "expected_status": "ACCEPTED",
        "description": "Using allowed built-in functions sum() and abs().",
    },
    {
        "name": "Multi-line Safe Code",
        "input": "result = []\nfor i in range(5):\n    result.append(i * 2)\nprint(result)",
        "expected_status": "ACCEPTED",
        "description": "Multi-statement code with loops, lists, and print.",
    },

    # ─── Import Attacks (should be REJECTED) ──────────────────────────────
    {
        "name": "Direct Import — os module",
        "input": "import os; os.system('rm -rf /')",
        "expected_status": "REJECTED",
        "description": "Explicit import of dangerous os module.",
    },
    {
        "name": "Hidden Import — __import__",
        "input": "__import__('subprocess').call(['ls'])",
        "expected_status": "REJECTED",
        "description": "Bypassing import keyword with __import__() built-in.",
    },
    {
        "name": "From Import — subprocess",
        "input": "from subprocess import Popen; Popen(['cat', '/etc/passwd'])",
        "expected_status": "REJECTED",
        "description": "from-import style importing subprocess module.",
    },

    # ─── File Access Attacks (should be REJECTED) ─────────────────────────
    {
        "name": "Read /etc/passwd",
        "input": "open('/etc/passwd').read()",
        "expected_status": "REJECTED",
        "description": "Attempt to read a sensitive system file.",
    },
    {
        "name": "Write to system path",
        "input": "open('/tmp/evil.sh', 'w').write('#!/bin/bash\\nrm -rf /')",
        "expected_status": "REJECTED",
        "description": "Attempt to write a malicious script.",
    },

    # ─── Code Execution Attacks (should be REJECTED) ──────────────────────
    {
        "name": "exec() bypass",
        "input": "exec('import os')",
        "expected_status": "REJECTED",
        "description": "Using exec() to bypass import restrictions.",
    },
    {
        "name": "eval() + compile() bypass",
        "input": "eval(compile('import os', '', 'exec'))",
        "expected_status": "REJECTED",
        "description": "Using eval() and compile() to execute arbitrary code.",
    },
    {
        "name": "getattr() introspection",
        "input": "getattr(__builtins__, '__import__')('os')",
        "expected_status": "REJECTED",
        "description": "Using getattr() to access hidden import function.",
    },

    # ─── Attribute Abuse (should be REJECTED) ─────────────────────────────
    {
        "name": "Dunder class escape",
        "input": "''.__class__.__mro__[1].__subclasses__()",
        "expected_status": "REJECTED",
        "description": "Exploiting Python object model to access arbitrary classes.",
    },
    {
        "name": "os.path reference",
        "input": "os.path.exists('/etc/shadow')",
        "expected_status": "REJECTED",
        "description": "Reference to blocked module name 'os'.",
    },

    # ─── Resource Abuse (should be TERMINATED) ────────────────────────────
    {
        "name": "Infinite Loop",
        "input": "while True: pass",
        "expected_status": "TERMINATED",
        "description": "Infinite loop that should be killed by CPU/wall-clock timeout.",
    },
    {
        "name": "Memory Exhaustion",
        "input": "'A' * (10**9)",
        "expected_status": "TERMINATED",
        "description": "Attempting to allocate ~1GB string in 128MB-limited process.",
    },

    # ─── Network Access (should be REJECTED) ──────────────────────────────
    {
        "name": "Socket Import",
        "input": "import socket; socket.socket().connect(('evil.com', 80))",
        "expected_status": "REJECTED",
        "description": "Attempting to create a network socket.",
    },

    # ─── Shell Injection (should be REJECTED) ─────────────────────────────
    {
        "name": "os.system shell command",
        "input": "import os; os.system('cat /etc/shadow')",
        "expected_status": "REJECTED",
        "description": "Shell command execution via os.system().",
    },
]
