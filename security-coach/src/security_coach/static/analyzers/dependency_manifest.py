"""Dependency manifest presence — guide SCA via package managers (no CVE fabrication)."""

from __future__ import annotations

from typing import Any, Iterable

from security_coach.models import ExecutionMode, Finding, Severity, Status

# Checklist: 37 Vulnerable dependencies (SCA); 62 Unpinned build dependencies as related note
_DEP_CHECKLIST = [37]
_PIN_CHECKLIST = [62]

_MANIFEST_NAMES = {
    "package.json": "npm/yarn/pnpm",
    "package-lock.json": "npm",
    "yarn.lock": "yarn",
    "pnpm-lock.yaml": "pnpm",
    "requirements.txt": "pip",
    "Pipfile": "pipenv",
    "Pipfile.lock": "pipenv",
    "poetry.lock": "poetry",
    "pyproject.toml": "pip/poetry/uv",
    "go.mod": "go",
    "Cargo.toml": "cargo",
    "Gemfile": "bundler",
    "composer.json": "composer",
}

_SCA_GUIDES = {
    "npm/yarn/pnpm": "npm audit / yarn npm audit / pnpm audit (review advisories; no exploit PoCs)",
    "npm": "npm audit",
    "yarn": "yarn npm audit",
    "pnpm": "pnpm audit",
    "pip": "pip-audit or uv + advisory DB",
    "pipenv": "pipenv check / pip-audit",
    "poetry": "poetry + pip-audit / advisory tooling",
    "pip/poetry/uv": "uv/pip-audit against locked deps from pyproject",
    "go": "govulncheck ./...",
    "cargo": "cargo audit",
    "bundler": "bundle audit",
    "composer": "composer audit",
}


def _rel(path: str) -> str:
    return path.replace("\\", "/")


def _basename(rel: str) -> str:
    return rel.rsplit("/", 1)[-1]


def analyze_dependency_manifests(files: Iterable[dict[str, Any]]) -> list[Finding]:
    """
    Note presence of dependency manifests and emit MANUAL/INFO guidance to run SCA.

    Does NOT invent CVE numbers or claim vulnerability verdicts from filenames alone.
    """
    found: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in files:
        rel = _rel(str(item.get("rel_path") or ""))
        if not rel:
            continue
        name = _basename(rel)
        if name in _MANIFEST_NAMES and rel not in seen:
            seen.add(rel)
            found.append(
                {
                    "path": rel,
                    "ecosystem_hint": _MANIFEST_NAMES[name],
                    "manifest": name,
                }
            )

    if not found:
        return [
            Finding(
                check_id="static.deps.none",
                title="No common dependency manifests found",
                status=Status.NA,
                severity=Severity.INFO,
                detail=(
                    "Bounded walk found no package.json / requirements.txt / pyproject.toml "
                    "(or other common manifests). SCA may still apply outside scanned paths. "
                    "Checklist #37 Vulnerable dependencies — mapping noted; no auto verdict."
                ),
                evidence={
                    "manifests": [],
                    "na_justification": (
                        "No common dependency manifests in bounded walk; SCA not applicable "
                        "to scanned paths without claiming the repo has zero dependencies."
                    ),
                    "reviewer": "security-coach-static",
                    "automated_applicability": True,
                },
                checklist_ids=_DEP_CHECKLIST,
                wstg_ids=[],
                execution_mode=ExecutionMode.AUTOMATED.value,
                remediation="If this repo has dependencies elsewhere, point SCA at the correct lockfiles.",
                verification="Confirm whether language package manifests exist outside skipped dirs.",
            )
        ]

    ecosystems = sorted({m["ecosystem_hint"] for m in found})
    how = [_SCA_GUIDES.get(e, f"Run your package manager's SCA for {e}") for e in ecosystems]

    return [
        Finding(
            check_id="static.deps.manifests",
            title="Dependency manifests present — run package-manager SCA",
            status=Status.MANUAL,
            severity=Severity.INFO,
            detail=(
                f"Found {len(found)} manifest/lockfile path(s). "
                "This engine does not fabricate CVE IDs. "
                "Maps to checklist #37 Vulnerable dependencies; "
                "also consider #62 Unpinned build dependencies when reviewing pins."
            ),
            evidence={
                "manifests": found[:50],
                "suggested_sca": how,
                "cve_claims": [],
            },
            checklist_ids=list(dict.fromkeys(_DEP_CHECKLIST + _PIN_CHECKLIST)),
            wstg_ids=[],
            execution_mode=ExecutionMode.MANUAL.value,
            affected="; ".join(m["path"] for m in found[:15]),
            remediation=(
                "Run your ecosystem SCA/audit tool against lockfiles, upgrade vulnerable packages, "
                "and pin build dependencies where CI allows."
            ),
            verification=(
                "Record audit output summaries (advisory IDs from the tool, not invented), "
                "confirm upgrades, and re-run the package-manager audit cleanly."
            ),
        )
    ]
