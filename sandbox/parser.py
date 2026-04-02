"""
Parser Layer — AST-Based Input Analysis
========================================
Converts raw user input into an abstract syntax tree and inspects
every node BEFORE any execution occurs. This is the first security
gate: if the input cannot be safely parsed, it never reaches the
policy engine or the worker.

Design principle: parser-first — never execute raw input.
"""

import ast
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class ParseResult:
    """Structured output of the parsing layer."""
    success: bool
    tree: Optional[ast.AST] = None
    mode: str = "exec"                        # "exec" or "eval"
    source: str = ""
    node_types: set = field(default_factory=set)
    function_calls: list = field(default_factory=list)
    name_references: set = field(default_factory=set)
    attribute_accesses: list = field(default_factory=list)
    import_names: list = field(default_factory=list)
    string_literals: list = field(default_factory=list)
    error: Optional[str] = None

    def summary(self) -> dict:
        return {
            "success": self.success,
            "mode": self.mode,
            "node_types": sorted(self.node_types),
            "function_calls": self.function_calls,
            "name_references": sorted(self.name_references),
            "attribute_accesses": self.attribute_accesses,
            "import_names": self.import_names,
            "error": self.error,
        }


class ASTInspector(ast.NodeVisitor):
    """
    Walks the AST and catalogues every node, function call,
    name reference, attribute access, and import statement
    found in the user input.
    """

    def __init__(self):
        self.node_types: set = set()
        self.function_calls: list = []
        self.name_references: set = set()
        self.attribute_accesses: list = []
        self.import_names: list = []
        self.string_literals: list = []

    def generic_visit(self, node: ast.AST):
        self.node_types.add(type(node).__name__)
        super().generic_visit(node)

    def visit_Call(self, node: ast.Call):
        # Direct function call:  func(...)
        if isinstance(node.func, ast.Name):
            self.function_calls.append(node.func.id)
        # Method / attribute call:  obj.method(...)
        elif isinstance(node.func, ast.Attribute):
            chain = self._resolve_attribute_chain(node.func)
            self.function_calls.append(chain)
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name):
        self.name_references.add(node.id)
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute):
        chain = self._resolve_attribute_chain(node)
        self.attribute_accesses.append(chain)
        self.generic_visit(node)

    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            self.import_names.append(alias.name)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom):
        module = node.module or ""
        for alias in node.names:
            self.import_names.append(f"{module}.{alias.name}")
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant):
        if isinstance(node.value, str):
            self.string_literals.append(node.value)
        self.generic_visit(node)

    # Legacy Python 3.7 fallback
    def visit_Str(self, node: ast.Str):
        self.string_literals.append(node.s)
        self.generic_visit(node)

    @staticmethod
    def _resolve_attribute_chain(node: ast.Attribute) -> str:
        """Reconstruct dotted names like 'os.path.join'."""
        parts = [node.attr]
        current = node.value
        while isinstance(current, ast.Attribute):
            parts.append(current.attr)
            current = current.value
        if isinstance(current, ast.Name):
            parts.append(current.id)
        return ".".join(reversed(parts))


def parse_input(source: str) -> ParseResult:
    """
    Parse user input into an AST and extract security-relevant metadata.
    Tries 'eval' mode first (single expression), falls back to 'exec' mode.
    """
    if not source or not source.strip():
        return ParseResult(
            success=False,
            source=source,
            error="Empty input provided.",
        )

    source = source.strip()

    # ── Try eval mode first (single expression) ──────────────────────────
    for mode in ("eval", "exec"):
        try:
            tree = ast.parse(source, filename="<sandbox>", mode=mode)
            inspector = ASTInspector()
            inspector.visit(tree)

            return ParseResult(
                success=True,
                tree=tree,
                mode=mode,
                source=source,
                node_types=inspector.node_types,
                function_calls=inspector.function_calls,
                name_references=inspector.name_references,
                attribute_accesses=inspector.attribute_accesses,
                import_names=inspector.import_names,
                string_literals=inspector.string_literals,
            )
        except SyntaxError:
            continue

    # ── Both modes failed ─────────────────────────────────────────────────
    return ParseResult(
        success=False,
        source=source,
        error="Syntax error: input could not be parsed as valid Python.",
    )


def is_literal_safe(source: str) -> bool:
    """Check if input is a safe literal (string, number, tuple, list, dict, set, bool, None)."""
    try:
        ast.literal_eval(source)
        return True
    except (ValueError, SyntaxError):
        return False
