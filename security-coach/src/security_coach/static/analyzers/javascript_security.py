"""JavaScript/TypeScript security heuristics (no code execution)."""

from __future__ import annotations

import re
from typing import Any, Iterable

from security_coach.models import ExecutionMode, Finding, Severity, Status

from ..fingerprint import finding_fingerprint
from ..snippet_redact import redact_snippet

_RULES = {
    "static.js.sql_injection": re.compile(
        r"""(?i)(query|execute)\s*\(\s*[`'"].*\+|query\s*\(\s*`[^`]*\$\{"""
    ),
    "static.js.command_injection": re.compile(
        r"""(?:execSync|exec|spawn)\s*\(\s*[^'"`\n]+(?:,|\))|execSync\s*\(\s*`[^`]*\$\{"""
    ),
    "static.js.xss_innerhtml": re.compile(
        r"""\.innerHTML\s*=|document\.write\s*\(|dangerouslySetInnerHTML"""
    ),
    "static.js.eval": re.compile(r"""\beval\s*\(|\bnew\s+Function\s*\("""),
    "static.js.jwt_none": re.compile(
        r"""(?i)algorithms?\s*:\s*\[\s*['"]none['"]|jwt\.verify\([^)]*\)\s*(?!.*algorithms)"""
    ),
    "static.js.path_traversal": re.compile(
        r"""(?:readFileSync|createReadStream|writeFileSync)\s*\(\s*(?:req\.|path\.join\([^)]*req\.)"""
    ),
}


def analyze_javascript_security(
    files: Iterable[dict[str, Any]], *, rule_ids: set[str] | None = None
) -> list[Finding]:
    out: list[Finding] = []
    for item in files:
        rel = str(item.get("rel_path") or "")
        text = item.get("text")
        if not isinstance(text, str):
            continue
        if not rel.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")):
            continue
        for rule_id, pat in _RULES.items():
            if rule_ids is not None and rule_id not in rule_ids:
                continue
            for m in pat.finditer(text):
                line = text.count("\n", 0, m.start()) + 1
                snip = text[m.start() : m.start() + 80].replace("\n", " ")
                out.append(
                    Finding(
                        check_id=rule_id,
                        title=rule_id.split(".")[-1].replace("_", " "),
                        status=Status.FAIL,
                        severity=Severity.HIGH
                        if "injection" in rule_id or "xss" in rule_id or "eval" in rule_id
                        else Severity.MEDIUM,
                        detail=f"Pattern match for {rule_id} (heuristic — confirm sink/source).",
                        evidence={
                            "path": rel,
                            "line": line,
                            "line_start": line,
                            "snippet_redacted": redact_snippet(snip, limit=160),
                            "confidence": "MEDIUM",
                            "fingerprint": finding_fingerprint(
                                rule_id=rule_id, rel_path=rel, snippet=snip
                            ),
                            "engine": "static",
                            "analysis": "js_heuristic",
                            "limitation": "Not full data-flow confirmation",
                        },
                        checklist_ids=[19] if "xss" in rule_id or "eval" in rule_id else [16, 17][:1],
                        remediation_id=rule_id,
                        execution_mode=ExecutionMode.AUTOMATED.value,
                        affected=f"{rel}:{line}",
                        remediation="Replace unsafe sink with parameterized/safe API; encode output.",
                        verification="Re-run assess-repo; fingerprint should resolve.",
                    )
                )
                if len(out) >= 200:
                    return out
    return out
