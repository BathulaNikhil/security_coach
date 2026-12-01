"""Validate patch proposals without executing untrusted project scripts."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from security_coach.remediation.patch.safety import (
    detect_stale_context,
    parse_unified_diff_paths,
    read_repo_file,
    validate_diff_bounds,
)
from security_coach.remediation.states import VALIDATION_FAILED, VALIDATION_PASSED, VALIDATION_PENDING


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def validate_patch_proposal(
    patch: dict[str, Any],
    *,
    repo_path: str | None,
    rca: dict[str, Any] | None = None,
    allow_run_tests: bool = False,
) -> dict[str, Any]:
    """Static patch validation. Never marks findings FIXED. Never runs repo hooks by default."""
    validation_id = str(uuid4())
    checks: list[dict[str, Any]] = []
    ok = True

    diff = patch.get("unified_diff")
    if not diff:
        checks.append(
            {
                "name": "diff_presence",
                "ok": True,
                "detail": "guidance_only_no_diff",
            }
        )
        return {
            "ok": True,
            "validation_id": validation_id,
            "patch_id": patch.get("patch_id"),
            "outcome": VALIDATION_PASSED,
            "checks": checks,
            "limitations": [
                "Guidance-only proposal — syntax validation N/A",
                "Validation success does not establish a security fix",
            ],
            "finding_fixed": False,
            "created_at": _now(),
        }

    bounds = validate_diff_bounds(diff)
    checks.append({"name": "diff_syntax_headers", "ok": bounds.get("ok"), "detail": bounds})
    if not bounds.get("ok"):
        ok = False

    if repo_path:
        source = (rca or {}).get("source") or {}
        for rel in parse_unified_diff_paths(diff):
            loaded = read_repo_file(repo_path, rel)
            file_ok = bool(loaded.get("ok"))
            checks.append({"name": f"file_boundary:{rel}", "ok": file_ok, "detail": loaded.get("error")})
            if not file_ok:
                ok = False
                continue
            needle = source.get("snippet_redacted") if source.get("path") == rel else None
            stale = detect_stale_context(
                loaded["text"],
                line=int(source["line"]) if source.get("line") else None,
                needle=needle,
            )
            checks.append({"name": f"stale_context:{rel}", "ok": not stale.get("stale"), "detail": stale})
            if stale.get("stale") and needle:
                ok = False
    else:
        checks.append(
            {
                "name": "repo_context",
                "ok": False,
                "detail": "repo_path_not_provided — path/stale checks skipped",
            }
        )
        # Still allow syntax-only pass if headers OK, but mark partial

    if allow_run_tests:
        checks.append(
            {
                "name": "project_tests",
                "ok": False,
                "detail": "refused_unsafe_test_execution",
                "limitation": "Phase 19 does not execute repository test scripts on the host",
            }
        )
        # Refusal is recorded; does not alone fail syntax validation

    outcome = VALIDATION_PASSED if ok else VALIDATION_FAILED
    # If repo missing, treat as pending-quality partial
    if not repo_path and ok:
        outcome = VALIDATION_PENDING
        checks.append({"name": "partial_validation", "ok": True, "detail": "syntax_only"})

    return {
        "ok": ok if repo_path else bool(bounds.get("ok")),
        "validation_id": validation_id,
        "patch_id": patch.get("patch_id"),
        "outcome": outcome,
        "checks": checks,
        "limitations": [
            "Static validation only",
            "Does not execute package managers, hooks, or build scripts",
            "Passing validation ≠ vulnerability fixed",
            "Use Phase 18 scenario replay after developer applies changes",
        ],
        "finding_fixed": False,
        "created_at": _now(),
    }
