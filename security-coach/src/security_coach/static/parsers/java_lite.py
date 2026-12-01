"""Lightweight Java structural extract — heuristic, not a full Java parser."""

from __future__ import annotations

import re
from typing import Any

from .base import ParseResult

_IMPORT = re.compile(r"(?m)^\s*import\s+([\w.]+)\s*;")
_METHOD = re.compile(r"(?m)^\s*(?:public|private|protected)?\s*(?:static\s+)?[\w<>\[\]]+\s+(\w+)\s*\(")
_CALL = re.compile(
    r"\b(executeQuery|executeUpdate|createStatement|readObject|MessageDigest\.getInstance|Cipher\.getInstance)\s*\("
)


def parse_java(rel_path: str, text: str) -> ParseResult:
    imports = [m.group(1) for m in _IMPORT.finditer(text)]
    functions = []
    for m in _METHOD.finditer(text):
        functions.append({"name": m.group(1), "lineno": text.count("\n", 0, m.start()) + 1})
    expressions = []
    for m in _CALL.finditer(text):
        expressions.append(
            {
                "kind": "call",
                "func": m.group(1),
                "lineno": text.count("\n", 0, m.start()) + 1,
            }
        )
    return ParseResult(
        path=rel_path,
        language="java",
        ok=True,
        functions=functions,
        imports=imports,
        expressions=expressions,
        meta={"parser": "java_lite", "limitation": "Heuristic extract only"},
    )
