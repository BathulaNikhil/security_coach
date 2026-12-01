"""Lightweight JS/TS structural extract — no code execution.

Full ESTree AST requires optional deps; this parser extracts imports, functions,
and high-signal call patterns with line numbers for rule engines.
"""

from __future__ import annotations

import re
from typing import Any

from .base import ParseResult

_IMPORT = re.compile(
    r"""(?m)^\s*(?:import\s+.+?\s+from\s+['"]([^'"]+)['"]|require\(\s*['"]([^'"]+)['"]\s*\))"""
)
_FUNC = re.compile(
    r"""(?m)^\s*(?:async\s+)?function\s+(\w+)|(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?\("""
)
_CALL = re.compile(
    r"""\b(eval|Function|execSync|exec|spawn|innerHTML|document\.write|query|execute|readFileSync|jwt\.(?:sign|verify))\s*\("""
)


def parse_javascript(rel_path: str, text: str, *, language: str = "javascript") -> ParseResult:
    imports: list[str] = []
    functions: list[dict[str, Any]] = []
    expressions: list[dict[str, Any]] = []
    errors: list[str] = []

    # Unbalanced braces note — not a hard failure
    if text.count("{") != text.count("}"):
        errors.append("brace_mismatch_heuristic")

    for m in _IMPORT.finditer(text):
        imports.append(m.group(1) or m.group(2) or "")

    for m in _FUNC.finditer(text):
        name = m.group(1) or m.group(2) or ""
        line = text.count("\n", 0, m.start()) + 1
        functions.append({"name": name, "lineno": line})

    for m in _CALL.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        expressions.append({"kind": "call", "func": m.group(1), "lineno": line})

    return ParseResult(
        path=rel_path,
        language=language,
        ok=True,
        functions=functions,
        imports=imports,
        expressions=expressions,
        errors=errors,
        meta={"parser": "js_lite", "limitation": "Not a full ESTree AST"},
    )
