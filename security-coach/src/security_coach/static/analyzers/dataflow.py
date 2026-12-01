"""Incremental heuristic taint analysis — reports confidence and limitations."""

from __future__ import annotations

import re
from typing import Any, Iterable

from security_coach.models import ExecutionMode, Finding, Severity, Status

from ..fingerprint import finding_fingerprint

# Very small intra-file SOURCE → SINK patterns (heuristic, not confirmed DFG)
_FLOWS = [
    {
        "id": "http_to_sql",
        "source": re.compile(r"(?i)\b(req\.|request\.|request\.args|request\.GET|request\.query)"),
        "sink": re.compile(r"(?i)(execute\(|cursor\.execute|query\(|CREATE STATEMENT)"),
        "label": "HTTP input → SQL sink",
    },
    {
        "id": "http_to_shell",
        "source": re.compile(r"(?i)\b(req\.|request\.|sys\.argv)"),
        "sink": re.compile(r"(?i)(os\.system|subprocess\.|execSync|exec\()"),
        "label": "HTTP/argv → command sink",
    },
    {
        "id": "http_to_path",
        "source": re.compile(r"(?i)\b(req\.|request\.|filename|user_path)"),
        "sink": re.compile(r"(?i)(open\(|readFileSync|createReadStream|Path\()"),
        "label": "User path → filesystem sink",
    },
    {
        "id": "http_to_html",
        "source": re.compile(r"(?i)\b(req\.|request\.|user_input)"),
        "sink": re.compile(r"(?i)(innerHTML|document\.write|dangerouslySetInnerHTML)"),
        "label": "User input → HTML sink",
    },
    {
        "id": "http_to_url",
        "source": re.compile(r"(?i)\b(req\.|request\.|target_url|user_url)"),
        "sink": re.compile(r"(?i)(urlopen|requests\.(get|post)|fetch\(|httpx\.)"),
        "label": "User URL → outbound HTTP",
    },
]


def analyze_taint_flows(
    files: Iterable[dict[str, Any]], *, rule_ids: set[str] | None = None
) -> list[Finding]:
    if rule_ids is not None and "static.taint.http_to_sink" not in rule_ids:
        return []
    out: list[Finding] = []
    for item in files:
        rel = str(item.get("rel_path") or "")
        text = item.get("text")
        if not isinstance(text, str) or not rel:
            continue
        if not rel.endswith((".py", ".js", ".jsx", ".ts", ".tsx", ".java")):
            continue
        for flow in _FLOWS:
            if not flow["source"].search(text):
                continue
            sm = flow["sink"].search(text)
            if not sm:
                continue
            # Same-file co-occurrence only — incomplete interprocedural graph
            line = text.count("\n", 0, sm.start()) + 1
            out.append(
                Finding(
                    check_id="static.taint.http_to_sink",
                    title=f"Taint heuristic: {flow['label']}",
                    status=Status.FAIL,
                    # Heuristic co-occurrence is LOW confidence — do not overstate severity.
                    severity=Severity.MEDIUM,
                    detail=(
                        f"Same-file SOURCE and SINK co-occurrence for {flow['id']}. "
                        "Not a confirmed interprocedural flow — treat as potential."
                    ),
                    evidence={
                        "path": rel,
                        "line": line,
                        "flow_id": flow["id"],
                        "label": flow["label"],
                        "confidence": "LOW",
                        "confirmed": False,
                        "limitation": "Intra-file heuristic only; no full CFG/DFG",
                        "fingerprint": finding_fingerprint(
                            rule_id="static.taint.http_to_sink",
                            rel_path=rel,
                            snippet=flow["id"],
                        ),
                        "engine": "static",
                        "analysis": "taint_heuristic",
                    },
                    remediation_id="static.taint.http_to_sink",
                    execution_mode=ExecutionMode.AUTOMATED.value,
                    affected=f"{rel}:{line}",
                    remediation="Validate/encode at trust boundary; use parameterized sinks.",
                    verification="Confirm whether data actually reaches the sink; re-assess.",
                )
            )
            if len(out) >= 50:
                return out
    return out
