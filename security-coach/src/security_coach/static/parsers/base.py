"""Shared parser interface — failures never crash the assessment."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class ParseResult:
    path: str
    language: str
    ok: bool
    tree: Any = None
    functions: list[dict[str, Any]] = field(default_factory=list)
    imports: list[str] = field(default_factory=list)
    expressions: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "language": self.language,
            "ok": self.ok,
            "functions": self.functions,
            "imports": self.imports,
            "expressions": self.expressions,
            "errors": self.errors,
            "meta": self.meta,
            "has_tree": self.tree is not None,
        }


def detect_language(path: str) -> str:
    p = Path(path)
    suf = p.suffix.lower()
    name = p.name.lower()
    if suf in {".py", ".pyi"}:
        return "python"
    if suf in {".js", ".jsx", ".mjs", ".cjs"}:
        return "javascript"
    if suf in {".ts", ".tsx"}:
        return "typescript"
    if suf == ".java":
        return "java"
    if name == "dockerfile" or name.startswith("dockerfile."):
        return "dockerfile"
    return "unknown"


def parse_file(rel_path: str, text: str) -> ParseResult:
    lang = detect_language(rel_path)
    try:
        if lang == "python":
            from .python_ast import parse_python

            return parse_python(rel_path, text)
        if lang in {"javascript", "typescript"}:
            from .javascript import parse_javascript

            return parse_javascript(rel_path, text, language=lang)
        if lang == "java":
            from .java_lite import parse_java

            return parse_java(rel_path, text)
        return ParseResult(path=rel_path, language=lang, ok=True, meta={"parser": "none"})
    except Exception as exc:  # noqa: BLE001
        return ParseResult(
            path=rel_path,
            language=lang,
            ok=False,
            errors=[f"parse_exception: {exc}"[:200]],
        )
