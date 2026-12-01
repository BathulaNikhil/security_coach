"""Python AST parser (stdlib only — never executes code)."""

from __future__ import annotations

import ast
from typing import Any

from .base import ParseResult


def parse_python(rel_path: str, text: str) -> ParseResult:
    try:
        tree = ast.parse(text, filename=rel_path)
    except SyntaxError as exc:
        return ParseResult(
            path=rel_path,
            language="python",
            ok=False,
            errors=[f"syntax_error: {exc.msg} line={exc.lineno}"],
        )

    functions: list[dict[str, Any]] = []
    imports: list[str] = []
    expressions: list[dict[str, Any]] = []

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            functions.append(
                {
                    "name": node.name,
                    "lineno": getattr(node, "lineno", None),
                    "end_lineno": getattr(node, "end_lineno", None),
                }
            )
        elif isinstance(node, ast.Import):
            for alias in node.names:
                imports.append(alias.name)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for alias in node.names:
                imports.append(f"{mod}.{alias.name}" if mod else alias.name)
        elif isinstance(node, ast.Call):
            expressions.append(
                {
                    "kind": "call",
                    "lineno": getattr(node, "lineno", None),
                    "func": _call_name(node),
                }
            )
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            expressions.append(
                {
                    "kind": "string_add",
                    "lineno": getattr(node, "lineno", None),
                }
            )

    return ParseResult(
        path=rel_path,
        language="python",
        ok=True,
        tree=tree,
        functions=functions,
        imports=imports,
        expressions=expressions,
        meta={"parser": "ast"},
    )


def _call_name(node: ast.Call) -> str:
    f = node.func
    if isinstance(f, ast.Name):
        return f.id
    if isinstance(f, ast.Attribute):
        parts: list[str] = []
        cur: Any = f
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return type(f).__name__
