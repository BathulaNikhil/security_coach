"""Central static analysis engine — orchestrates parsers, rules, analyzers."""

from __future__ import annotations

import logging
from typing import Any

from security_coach.models import Finding

from .analyzers.config_hygiene import analyze_config_hygiene
from .analyzers.dataflow import analyze_taint_flows
from .analyzers.dependency_manifest import analyze_dependency_manifests
from .analyzers.dependency_sca import analyze_dependency_advisories
from .analyzers.java_security import analyze_java_security
from .analyzers.javascript_security import analyze_javascript_security
from .analyzers.python_security import analyze_python_security
from .analyzers.secrets import analyze_secrets
from .fingerprint import attach_fingerprint
from .rules import rule_ids_for_profile

log = logging.getLogger("security_coach.static")


def run_static_analyzers(
    files: list[dict[str, Any]],
    *,
    profile: str = "comprehensive",
    rule_ids: list[str] | None = None,
) -> tuple[list[Finding], dict[str, Any]]:
    """
    Run selected analyzers. Never executes repository code.
    One analyzer failure does not abort the rest.
    """
    wanted = set(rule_ids) if rule_ids is not None else set(rule_ids_for_profile(profile))
    findings: list[Finding] = []
    errors: list[str] = []

    def _run(name: str, fn) -> None:  # noqa: ANN001
        try:
            rows = fn()
            findings.extend(rows or [])
        except Exception as exc:  # noqa: BLE001
            log.exception("static analyzer %s failed", name)
            errors.append(f"{name}: {exc}"[:200])

    # Core hygiene — always for any profile
    _run("secrets", lambda: analyze_secrets(files))
    _run("config_hygiene", lambda: analyze_config_hygiene(files))
    _run("dependency_manifest", lambda: analyze_dependency_manifests(files))

    if "static.deps.advisory_match" in wanted:
        _run("dependency_sca", lambda: analyze_dependency_advisories(files, rule_ids=wanted))

    if any(r.startswith("static.python.") for r in wanted):
        _run("python_security", lambda: analyze_python_security(files, rule_ids=wanted))

    if any(r.startswith("static.js.") for r in wanted):
        _run(
            "javascript_security",
            lambda: analyze_javascript_security(files, rule_ids=wanted),
        )

    if any(r.startswith("static.java.") for r in wanted):
        _run("java_security", lambda: analyze_java_security(files, rule_ids=wanted))

    if "static.taint.http_to_sink" in wanted:
        _run("dataflow", lambda: analyze_taint_flows(files, rule_ids=wanted))

    for f in findings:
        if not f.evidence:
            f.evidence = {}
        f.evidence.setdefault("source", "static")
        f.evidence.setdefault("engine", "static")
        d = f.to_dict()
        attach_fingerprint(d)
        f.evidence = d.get("evidence") or f.evidence

    meta = {
        "analyzers_errors": errors,
        "rules_selected": sorted(wanted),
        "findings_emitted": len(findings),
        "executes_code": False,
        "installs_dependencies": False,
    }
    return findings, meta
