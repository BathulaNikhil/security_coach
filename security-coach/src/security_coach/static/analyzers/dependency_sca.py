"""Offline dependency advisory matching — never fabricates when DB missing."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable

from security_coach.catalog import resolve_data_dir
from security_coach.models import ExecutionMode, Finding, Severity, Status

from ..fingerprint import finding_fingerprint

# Outcome vocabulary
VULNERABLE = "VULNERABLE"
NOT_AFFECTED = "NOT_AFFECTED"
UNKNOWN = "UNKNOWN"
ADVISORY_UNAVAILABLE = "ADVISORY_UNAVAILABLE"


def _load_advisory_pack() -> dict[str, Any]:
    # Same data root as catalogs (SECURITY_COACH_DATA override, else bundled package data).
    path = resolve_data_dir() / "advisories-offline.json"
    if not path.is_file():
        return {"_status": ADVISORY_UNAVAILABLE, "advisories": []}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"_status": ADVISORY_UNAVAILABLE, "advisories": []}
    if not isinstance(raw, dict):
        return {"_status": ADVISORY_UNAVAILABLE, "advisories": []}
    raw.setdefault("_status", "ok")
    return raw


def _parse_requirements(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^([A-Za-z0-9_.-]+)\s*==\s*([0-9][^\s;]+)", line)
        if m:
            out.append((m.group(1).lower(), m.group(2)))
    return out


def _parse_package_lock_simple(text: str) -> list[tuple[str, str]]:
    """Minimal package-lock v2/v3 packages map reader (no npm install)."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    out: list[tuple[str, str]] = []
    packages = data.get("packages") if isinstance(data, dict) else None
    if isinstance(packages, dict):
        for key, meta in packages.items():
            if not key or key == "":
                continue
            name = key.split("node_modules/")[-1].lower()
            ver = (meta or {}).get("version")
            if name and ver:
                out.append((name, str(ver)))
    deps = data.get("dependencies") if isinstance(data, dict) else None
    if isinstance(deps, dict):
        for name, meta in deps.items():
            ver = (meta or {}).get("version")
            if name and ver:
                out.append((name.lower(), str(ver)))
    return out


def _version_in_range(version: str, affected: str) -> bool:
    """Very small matcher: exact version or '<=x.y.z' / '<x.y.z'."""
    version = version.strip()
    affected = affected.strip()
    if affected.startswith("==") or re.match(r"^\d", affected):
        return version == affected.lstrip("=")
    if affected.startswith("<="):
        return _cmp(version, affected[2:]) <= 0
    if affected.startswith("<"):
        return _cmp(version, affected[1:]) < 0
    if affected.startswith(">="):
        return _cmp(version, affected[2:]) >= 0
    return version == affected


def _cmp(a: str, b: str) -> int:
    def parts(v: str) -> list[int]:
        out = []
        for p in re.split(r"[^\d]+", v):
            if p.isdigit():
                out.append(int(p))
        return out or [0]

    pa, pb = parts(a), parts(b)
    n = max(len(pa), len(pb))
    pa += [0] * (n - len(pa))
    pb += [0] * (n - len(pb))
    return (pa > pb) - (pa < pb)


def analyze_dependency_advisories(
    files: Iterable[dict[str, Any]], *, rule_ids: set[str] | None = None
) -> list[Finding]:
    if rule_ids is not None and "static.deps.advisory_match" not in rule_ids:
        return []

    pack = _load_advisory_pack()
    if pack.get("_status") == ADVISORY_UNAVAILABLE:
        return [
            Finding(
                check_id="static.deps.advisory_match",
                title="Dependency advisory database unavailable",
                status=Status.MANUAL,
                severity=Severity.INFO,
                detail="Offline advisory pack missing — cannot claim VULNERABLE or secure.",
                evidence={
                    "outcome": ADVISORY_UNAVAILABLE,
                    "confidence": "n/a",
                    "note": "Packages without advisories are NOT guaranteed secure",
                },
                execution_mode=ExecutionMode.AUTOMATED.value,
            )
        ]

    advisories = pack.get("advisories") or []
    installed: list[tuple[str, str, str]] = []  # name, ver, path
    for item in files:
        rel = str(item.get("rel_path") or "")
        text = item.get("text")
        if not isinstance(text, str):
            continue
        base = Path(rel).name.lower()
        if base == "requirements.txt":
            for name, ver in _parse_requirements(text):
                installed.append((name, ver, rel))
        elif base in {"package-lock.json"}:
            for name, ver in _parse_package_lock_simple(text):
                installed.append((name, ver, rel))

    findings: list[Finding] = []
    for name, ver, rel in installed:
        matched = False
        for adv in advisories:
            if str(adv.get("package", "")).lower() != name:
                continue
            affected = str(adv.get("affected") or "")
            if _version_in_range(ver, affected):
                matched = True
                findings.append(
                    Finding(
                        check_id="static.deps.advisory_match",
                        title=f"Advisory {adv.get('id')} — {name}@{ver}",
                        status=Status.FAIL,
                        severity=Severity.HIGH
                        if str(adv.get("severity", "")).lower() in {"high", "critical"}
                        else Severity.MEDIUM,
                        detail=str(adv.get("summary") or "Known vulnerable version range"),
                        evidence={
                            "outcome": VULNERABLE,
                            "package": name,
                            "installed_version": ver,
                            "affected": affected,
                            "fixed": adv.get("fixed"),
                            "advisory_id": adv.get("id"),
                            "advisory_source": adv.get("source") or "offline-pack",
                            "advisory_timestamp": adv.get("published"),
                            "data_freshness": pack.get("generated_at") or "unknown",
                            "confidence": "MEDIUM",
                            "path": rel,
                            "fingerprint": finding_fingerprint(
                                rule_id="static.deps.advisory_match",
                                rel_path=rel,
                                snippet=f"{name}@{ver}:{adv.get('id')}",
                            ),
                        },
                        remediation_id="static.deps.advisory_match",
                        execution_mode=ExecutionMode.AUTOMATED.value,
                        affected=f"{name}@{ver}",
                        remediation=f"Upgrade to {adv.get('fixed') or 'a fixed release'}.",
                        verification="Update lockfile and re-run assess-repo.",
                    )
                )
        if not matched and advisories:
            # Explicit: no match ≠ secure — recorded below if nothing matched overall.
            pass

    if not installed:
        findings.append(
            Finding(
                check_id="static.deps.advisory_match",
                title="No pinned dependencies parsed",
                status=Status.MANUAL,
                severity=Severity.INFO,
                detail="No requirements.txt / package-lock.json versions parsed for SCA.",
                evidence={"outcome": UNKNOWN},
                execution_mode=ExecutionMode.AUTOMATED.value,
            )
        )
    elif not findings:
        # Scanned pins with zero pack matches — emit explicit non-guarantee outcome.
        findings.append(
            Finding(
                check_id="static.deps.advisory_match",
                title="Offline advisory scan — no pack matches",
                status=Status.MANUAL,
                severity=Severity.INFO,
                detail=(
                    f"Parsed {len(installed)} pinned package(s); none matched the offline "
                    "advisory pack. This is NOT proof packages are secure — pack coverage is limited."
                ),
                evidence={
                    "outcome": NOT_AFFECTED,
                    "packages_scanned": len(installed),
                    "advisory_source": pack.get("source") or "offline-pack",
                    "data_freshness": pack.get("generated_at") or "unknown",
                    "confidence": "LOW",
                    "limitation": "No match ≠ secure; offline demo pack is not a full CVE database",
                },
                execution_mode=ExecutionMode.AUTOMATED.value,
                remediation="Run ecosystem SCA (pip-audit / npm audit / OSV) against live feeds.",
                verification="Confirm current advisories via package-manager audit tooling.",
            )
        )
    return findings[:100]
