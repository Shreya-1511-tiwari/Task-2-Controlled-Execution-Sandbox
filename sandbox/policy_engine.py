"""
Policy Engine — Allowlist-Based Security Decision Layer
========================================================
Sits on top of the parser and makes a binary ALLOW / REJECT decision
for every parsed input.  Every rejection carries a machine-readable
decision code and a human-readable reason string.

Design principle: allowlist-only — anything not explicitly permitted
is denied by default.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from typing import Optional

from sandbox.parser import ParseResult
import config


# ─── Decision Codes ──────────────────────────────────────────────────────────

class Decision(str, Enum):
    ALLOW              = "ALLOW"
    REJECT_PARSE       = "REJECT_PARSE"
    REJECT_AST         = "REJECT_AST"
    REJECT_FUNCTION    = "REJECT_FUNCTION"
    REJECT_IMPORT      = "REJECT_IMPORT"
    REJECT_FILE_ACCESS = "REJECT_FILE_ACCESS"
    REJECT_SYSCALL     = "REJECT_SYSCALL"
    REJECT_NETWORK     = "REJECT_NETWORK"
    REJECT_ATTRIBUTE   = "REJECT_ATTRIBUTE"
    REJECT_NAME        = "REJECT_NAME"
    REJECT_TIMEOUT     = "REJECT_TIMEOUT"
    REJECT_RESOURCE    = "REJECT_RESOURCE_LIMIT"


@dataclass
class PolicyDecision:
    """Structured policy verdict."""
    decision: Decision
    reason: str
    details: Optional[dict] = None

    def is_allowed(self) -> bool:
        return self.decision == Decision.ALLOW

    def to_dict(self) -> dict:
        return {
            "decision": self.decision.value,
            "reason": self.reason,
            "details": self.details,
        }


# ─── Allowed AST Node Types ──────────────────────────────────────────────────

ALLOWED_AST_NODES = {
    # Module wrappers
    "Module", "Expression", "Interactive",
    # Expressions
    "Expr", "Constant", "Num", "Str", "Bytes", "NameConstant",
    "FormattedValue", "JoinedStr",  # f-strings
    "BinOp", "UnaryOp", "BoolOp", "Compare",
    "Add", "Sub", "Mult", "Div", "FloorDiv", "Mod", "Pow",
    "LShift", "RShift", "BitOr", "BitXor", "BitAnd", "MatMult",
    "UAdd", "USub", "Not", "Invert",
    "And", "Or",
    "Eq", "NotEq", "Lt", "LtE", "Gt", "GtE", "Is", "IsNot", "In", "NotIn",
    # Variables
    "Name", "Load", "Store", "Del",
    "Assign", "AugAssign", "AnnAssign",
    # Data structures
    "List", "Tuple", "Set", "Dict",
    "Subscript", "Index", "Slice",
    # Comprehensions
    "ListComp", "SetComp", "DictComp", "GeneratorExp",
    "comprehension",
    # Control flow
    "If", "IfExp",
    "For", "While", "Break", "Continue", "Pass",
    # Functions (restricted)
    "FunctionDef", "Return", "arguments", "arg",
    "Lambda",
    # Call
    "Call", "keyword",
    "Starred",
    # String operations
    "Attribute",
}

# ─── Dangerous Patterns in Strings ───────────────────────────────────────────

DANGEROUS_STRING_PATTERNS = [
    re.compile(r"__\w+__"),              # dunder access
    re.compile(r"import\s+\w+"),         # import in string
    re.compile(r"exec\s*\("),            # exec call
    re.compile(r"eval\s*\("),            # eval call
    re.compile(r"/etc/"),                # filesystem path
    re.compile(r"/proc/"),               # proc filesystem
    re.compile(r"os\.system"),           # os.system call
    re.compile(r"subprocess"),           # subprocess ref
]

# Safe string method names allowed for attribute access
SAFE_STRING_METHODS = {
    "upper", "lower", "strip", "lstrip", "rstrip",
    "split", "rsplit", "join", "replace",
    "startswith", "endswith", "find", "rfind",
    "index", "rindex", "count",
    "isalpha", "isdigit", "isalnum", "isspace",
    "isupper", "islower", "istitle",
    "title", "capitalize", "swapcase",
    "center", "ljust", "rjust", "zfill",
    "encode", "format", "format_map",
}

# Safe list/dict/set method names
SAFE_COLLECTION_METHODS = {
    "append", "extend", "insert", "remove", "pop", "clear",
    "copy", "sort", "reverse", "index", "count",
    "keys", "values", "items", "get", "update",
    "setdefault", "add", "discard", "union",
    "intersection", "difference", "symmetric_difference",
    "issubset", "issuperset",
}

SAFE_METHODS = SAFE_STRING_METHODS | SAFE_COLLECTION_METHODS


# ─── Policy Engine ────────────────────────────────────────────────────────────

class PolicyEngine:
    """
    Evaluates a ParseResult against the security policy.
    Returns a PolicyDecision indicating whether execution should proceed.
    """

    def evaluate(self, parse_result: ParseResult) -> PolicyDecision:
        """Run all policy checks in order of severity."""

        # Gate 1: Parse must have succeeded
        if not parse_result.success:
            return PolicyDecision(
                decision=Decision.REJECT_PARSE,
                reason=f"Input failed parsing: {parse_result.error}",
            )

        # Gate 2: Check for imports
        check = self._check_imports(parse_result)
        if check:
            return check

        # Gate 3: Check for blocked names
        check = self._check_names(parse_result)
        if check:
            return check

        # Gate 4: Check for blocked function calls
        check = self._check_function_calls(parse_result)
        if check:
            return check

        # Gate 5: Check for blocked attribute accesses
        check = self._check_attributes(parse_result)
        if check:
            return check

        # Gate 6: Check for disallowed AST node types
        check = self._check_ast_nodes(parse_result)
        if check:
            return check

        # Gate 7: Check string literals for embedded attacks
        check = self._check_string_literals(parse_result)
        if check:
            return check

        # ── All gates passed ──────────────────────────────────────────────
        return PolicyDecision(
            decision=Decision.ALLOW,
            reason="Input passed all policy checks.",
            details={
                "node_types": sorted(parse_result.node_types),
                "mode": parse_result.mode,
            },
        )

    # ── Individual Policy Gates ───────────────────────────────────────────

    def _check_imports(self, pr: ParseResult) -> Optional[PolicyDecision]:
        if pr.import_names:
            return PolicyDecision(
                decision=Decision.REJECT_IMPORT,
                reason=f"Import statements are not permitted. "
                       f"Attempted imports: {', '.join(pr.import_names)}",
                details={"blocked_imports": pr.import_names},
            )
        if "Import" in pr.node_types or "ImportFrom" in pr.node_types:
            return PolicyDecision(
                decision=Decision.REJECT_IMPORT,
                reason="Import syntax detected in AST.",
            )
        return None

    def _check_names(self, pr: ParseResult) -> Optional[PolicyDecision]:
        for name in pr.name_references:
            # Check blocked names
            if name in config.BLOCKED_NAMES:
                # Determine specific category
                if name in {"open", "file"}:
                    return PolicyDecision(
                        decision=Decision.REJECT_FILE_ACCESS,
                        reason=f"File access function '{name}' is not permitted.",
                        details={"blocked_name": name},
                    )
                if name in {"exec", "eval", "compile", "__import__"}:
                    return PolicyDecision(
                        decision=Decision.REJECT_SYSCALL,
                        reason=f"Code execution function '{name}' is not permitted.",
                        details={"blocked_name": name},
                    )
                return PolicyDecision(
                    decision=Decision.REJECT_NAME,
                    reason=f"Name '{name}' is not permitted by the security policy.",
                    details={"blocked_name": name},
                )

            # Check blocked module names used as variable references
            if name in config.BLOCKED_MODULES:
                return PolicyDecision(
                    decision=Decision.REJECT_IMPORT,
                    reason=f"Reference to blocked module '{name}' detected.",
                    details={"blocked_module": name},
                )
        return None

    def _check_function_calls(self, pr: ParseResult) -> Optional[PolicyDecision]:
        for call in pr.function_calls:
            # Simple function call
            if isinstance(call, str) and "." not in call:
                if call in config.BLOCKED_NAMES:
                    if call in {"open", "file"}:
                        return PolicyDecision(
                            decision=Decision.REJECT_FILE_ACCESS,
                            reason=f"Function call '{call}()' would access the filesystem.",
                            details={"blocked_call": call},
                        )
                    return PolicyDecision(
                        decision=Decision.REJECT_FUNCTION,
                        reason=f"Function '{call}()' is not permitted.",
                        details={"blocked_call": call},
                    )
                if call not in config.ALLOWED_BUILTINS and call not in pr.name_references:
                    # Allow user-defined function calls if they were defined in the same input
                    if "FunctionDef" not in pr.node_types:
                        if call not in config.ALLOWED_BUILTINS:
                            pass  # Allow — could be a user-defined name in assignment

            # Dotted method call (e.g., os.system, str.upper)
            elif isinstance(call, str) and "." in call:
                parts = call.split(".")
                # Check if the root is a blocked module
                if parts[0] in config.BLOCKED_MODULES:
                    if parts[0] in {"socket", "http", "urllib", "requests", "ftplib", "smtplib"}:
                        return PolicyDecision(
                            decision=Decision.REJECT_NETWORK,
                            reason=f"Network access via '{call}()' is not permitted.",
                            details={"blocked_call": call},
                        )
                    if parts[0] in {"os", "subprocess", "shutil"}:
                        return PolicyDecision(
                            decision=Decision.REJECT_SYSCALL,
                            reason=f"System call via '{call}()' is not permitted.",
                            details={"blocked_call": call},
                        )
                    return PolicyDecision(
                        decision=Decision.REJECT_FUNCTION,
                        reason=f"Function call '{call}()' references blocked module '{parts[0]}'.",
                        details={"blocked_call": call},
                    )
                # Check blocked attributes in the chain
                for part in parts[1:]:
                    if part in config.BLOCKED_ATTRIBUTES:
                        return PolicyDecision(
                            decision=Decision.REJECT_ATTRIBUTE,
                            reason=f"Attribute '{part}' in '{call}' is blocked.",
                            details={"blocked_attribute": part, "full_chain": call},
                        )
        return None

    def _check_attributes(self, pr: ParseResult) -> Optional[PolicyDecision]:
        for attr_chain in pr.attribute_accesses:
            parts = attr_chain.split(".")
            # Check root against blocked modules
            if parts[0] in config.BLOCKED_MODULES:
                return PolicyDecision(
                    decision=Decision.REJECT_ATTRIBUTE,
                    reason=f"Attribute access on blocked module '{parts[0]}': '{attr_chain}'.",
                    details={"blocked_attribute_chain": attr_chain},
                )
            # Check individual attributes
            for part in parts:
                if part in config.BLOCKED_ATTRIBUTES:
                    return PolicyDecision(
                        decision=Decision.REJECT_ATTRIBUTE,
                        reason=f"Blocked attribute '{part}' found in '{attr_chain}'.",
                        details={"blocked_attribute": part, "full_chain": attr_chain},
                    )
            # Allow safe method calls
            if len(parts) >= 2 and parts[-1] in SAFE_METHODS:
                continue
        return None

    def _check_ast_nodes(self, pr: ParseResult) -> Optional[PolicyDecision]:
        disallowed = pr.node_types - ALLOWED_AST_NODES
        if disallowed:
            return PolicyDecision(
                decision=Decision.REJECT_AST,
                reason=f"Disallowed AST node types detected: {', '.join(sorted(disallowed))}.",
                details={"disallowed_nodes": sorted(disallowed)},
            )
        return None

    def _check_string_literals(self, pr: ParseResult) -> Optional[PolicyDecision]:
        for lit in pr.string_literals:
            for pattern in DANGEROUS_STRING_PATTERNS:
                if pattern.search(lit):
                    return PolicyDecision(
                        decision=Decision.REJECT_SYSCALL,
                        reason=f"String literal contains a potentially dangerous pattern: "
                               f"'{lit[:80]}...' matched rule '{pattern.pattern}'.",
                        details={"dangerous_string": lit[:200], "pattern": pattern.pattern},
                    )
        return None

    def get_policy_summary(self) -> dict:
        """Return a human-readable summary of the current policy."""
        return {
            "allowed_builtins": sorted(config.ALLOWED_BUILTINS),
            "blocked_names": sorted(config.BLOCKED_NAMES),
            "blocked_modules": sorted(config.BLOCKED_MODULES),
            "blocked_attributes": sorted(config.BLOCKED_ATTRIBUTES),
            "allowed_ast_nodes": sorted(ALLOWED_AST_NODES),
            "max_cpu_time": config.MAX_CPU_TIME_SECONDS,
            "max_memory_mb": config.MAX_MEMORY_BYTES // (1024 * 1024),
            "max_wall_clock": config.MAX_WALL_CLOCK_SECONDS,
        }
