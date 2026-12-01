"""Java / Spring security heuristics."""

from __future__ import annotations

import re
from typing import Any, Iterable

from security_coach.models import ExecutionMode, Finding, Severity, Status

from ..fingerprint import finding_fingerprint
from ..snippet_redact import redact_snippet

_PATTERNS = {
    "static.java.sql_injection": (
        re.compile(r"""\.execute(?:Query|Update)?\s*\(\s*".*"\s*\+|Statement\s+\w+\s*=.*\+"""),
        Severity.HIGH,
        "CWE-89",
    ),
    "static.java.unsafe_deserialize": (
        re.compile(r"""ObjectInputStream[\s\S]{0,80}readObject\s*\("""),
        Severity.HIGH,
        "CWE-502",
    ),
    "static.java.actuator_exposure": (
        re.compile(r"""(?i)management\.endpoints\.web\.exposure\.include\s*=\s*\*|exposure\.include:\s*['\"]?\*"""),
        Severity.MEDIUM,
        "CWE-200",
    ),
    "static.java.weak_crypto": (
        re.compile(r"""(?:getInstance|getInstanceStrong)\s*\(\s*"(?:DES|RC4|MD5|SHA-?1)"\s*\)"""),
        Severity.MEDIUM,
        "CWE-327",
    ),
}


def analyze_java_security(
    files: Iterable[dict[str, Any]], *, rule_ids: set[str] | None = None
) -> list[Finding]:
    out: list[Finding] = []
    for item in files:
        rel = str(item.get("rel_path") or "")
        text = item.get("text")
        if not isinstance(text, str):
            continue
        if not (rel.endswith(".java") or rel.endswith((".yml", ".yaml", ".properties"))):
            continue
        for rule_id, (pat, sev, cwe) in _PATTERNS.items():
            if rule_ids is not None and rule_id not in rule_ids:
                continue
            # actuator/properties rules apply to config; sql/deserialize to java
            if rule_id.startswith("static.java.sql") or rule_id.startswith("static.java.unsafe"):
                if not rel.endswith(".java"):
                    continue
            for m in pat.finditer(text):
                line = text.count("\n", 0, m.start()) + 1
                snip = text[m.start() : m.start() + 100].replace("\n", " ")
                out.append(
                    Finding(
                        check_id=rule_id,
                        title=rule_id.split(".")[-1].replace("_", " "),
                        status=Status.FAIL,
                        severity=sev,
                        detail=f"Java/Spring heuristic ({cwe}); confirm manually.",
                        evidence={
                            "path": rel,
                            "line": line,
                            "line_start": line,
                            "snippet_redacted": redact_snippet(snip, limit=160),
                            "confidence": "LOW",
                            "cwe": cwe,
                            "fingerprint": finding_fingerprint(
                                rule_id=rule_id, rel_path=rel, snippet=snip
                            ),
                            "engine": "static",
                            "analysis": "java_heuristic",
                        },
                        remediation_id=rule_id,
                        execution_mode=ExecutionMode.AUTOMATED.value,
                        affected=f"{rel}:{line}",
                    )
                )
    return out[:100]
