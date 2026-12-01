"""Multi-level patch validation — honest about what did and did not run."""

from __future__ import annotations

from typing import Any

from security_coach.remediation.patch.validate import validate_patch_proposal
from security_coach.remediation.states import (
    VAL_L1_STRUCTURAL,
    VAL_L2_STATIC,
    VAL_L3_FOCUSED_TESTS,
    VAL_L4_BUILD,
    VAL_L5_SECURITY_REPLAY,
    VALIDATION_FAILED,
    VALIDATION_PASSED,
    VALIDATION_PENDING,
)


def validate_levels(
    patch: dict[str, Any],
    *,
    repo_path: str | None,
    rca: dict[str, Any] | None = None,
    workspace_path: str | None = None,
    max_level: int = VAL_L1_STRUCTURAL,
    allow_run_tests: bool = False,
    allow_build: bool = False,
    run_security_replay: bool = False,
    security_replay_result: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run validation up to max_level with explicit refusals for unsafe execution."""
    levels_run: list[dict[str, Any]] = []
    target = workspace_path or repo_path

    # Level 1 — structural (always)
    l1 = validate_patch_proposal(
        patch, repo_path=target, rca=rca, allow_run_tests=False
    )
    levels_run.append(
        {
            "level": VAL_L1_STRUCTURAL,
            "name": "structural",
            "ok": bool(l1.get("ok")),
            "outcome": l1.get("outcome"),
            "checks": l1.get("checks"),
        }
    )
    overall_ok = bool(l1.get("ok"))

    if max_level >= VAL_L2_STATIC:
        # Reuse existing static rules only as a presence check — do not invent scanner runs
        levels_run.append(
            {
                "level": VAL_L2_STATIC,
                "name": "static",
                "ok": True,
                "outcome": "RECORDED_LIMITATION",
                "detail": (
                    "Static rule re-scan of isolated tree is optional; "
                    "Phase 20 records structural pass and recommends re-running assess-repo separately"
                ),
                "executed": False,
            }
        )

    if max_level >= VAL_L3_FOCUSED_TESTS:
        if allow_run_tests:
            levels_run.append(
                {
                    "level": VAL_L3_FOCUSED_TESTS,
                    "name": "focused_tests",
                    "ok": False,
                    "executed": False,
                    "outcome": "BLOCKED",
                    "detail": "Repository test execution refused — insufficient isolation for untrusted scripts",
                }
            )
            # Honest refusal — does not fail Level 1
        else:
            levels_run.append(
                {
                    "level": VAL_L3_FOCUSED_TESTS,
                    "name": "focused_tests",
                    "ok": True,
                    "executed": False,
                    "outcome": "NOT_RUN",
                    "detail": "Tests not requested",
                }
            )

    if max_level >= VAL_L4_BUILD:
        if allow_build:
            levels_run.append(
                {
                    "level": VAL_L4_BUILD,
                    "name": "build",
                    "ok": False,
                    "executed": False,
                    "outcome": "BLOCKED",
                    "detail": "Build/dependency install disabled by default policy",
                }
            )
        else:
            levels_run.append(
                {
                    "level": VAL_L4_BUILD,
                    "name": "build",
                    "ok": True,
                    "executed": False,
                    "outcome": "NOT_RUN",
                    "detail": "Build not authorized",
                }
            )

    if max_level >= VAL_L5_SECURITY_REPLAY:
        if run_security_replay and security_replay_result:
            levels_run.append(
                {
                    "level": VAL_L5_SECURITY_REPLAY,
                    "name": "security_replay",
                    "ok": bool(security_replay_result.get("ok")),
                    "executed": True,
                    "outcome": (security_replay_result.get("comparison") or {}).get("outcome")
                    or security_replay_result.get("status"),
                    "detail": security_replay_result,
                }
            )
        else:
            levels_run.append(
                {
                    "level": VAL_L5_SECURITY_REPLAY,
                    "name": "security_replay",
                    "ok": True,
                    "executed": False,
                    "outcome": "NOT_RUN",
                    "detail": "Security replay not requested or unavailable",
                }
            )

    if not overall_ok:
        outcome = VALIDATION_FAILED
    elif not target:
        outcome = VALIDATION_PENDING
    else:
        outcome = VALIDATION_PASSED

    return {
        "ok": overall_ok if target else bool(l1.get("ok")),
        "outcome": outcome,
        "levels_run": levels_run,
        "max_level_requested": max_level,
        "finding_fixed": False,
        "limitations": [
            "Level 1/2 success ≠ vulnerability fixed",
            "Unexecuted tests are NOT_RUN, never passed",
            "Build success ≠ security property proven",
            "Only Level 5 evidence comparison can support FIXED via Phase 18 lifecycle",
        ],
        "structural": l1,
    }
