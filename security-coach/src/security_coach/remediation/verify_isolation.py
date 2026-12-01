"""Phase 18 replay integration after isolated apply — never invents FIXED."""

from __future__ import annotations

from typing import Any

from security_coach.remediation.states import APPLIED_IN_ISOLATION_NOT_LIVE_VERIFIED
from security_coach.store import get_assessment


def build_isolated_verification_report(
    *,
    assessment_id: str,
    remediation: dict[str, Any],
    patch: dict[str, Any],
    workspace: dict[str, Any] | None,
    replay_result: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Summarize remediaion→apply→replay without claiming live deployment."""
    a = get_assessment(assessment_id)
    applied = bool(workspace and workspace.get("status") == "APPLIED")
    comparison = (replay_result or {}).get("comparison") if replay_result else None
    outcome = (comparison or {}).get("outcome") if isinstance(comparison, dict) else None

    live_verified = False
    verified_fixed = outcome == "FIXED" and bool(replay_result and replay_result.get("ok"))

    status = APPLIED_IN_ISOLATION_NOT_LIVE_VERIFIED
    if not applied:
        status = "NOT_APPLIED"
    elif verified_fixed:
        # Even with FIXED comparison, live app may differ from workspace
        status = "ISOLATED_REPLAY_SUGGESTS_FIXED_NOT_LIVE_VERIFIED"
    elif outcome == "REGRESSED":
        status = "ISOLATED_REPLAY_REGRESSED"
    elif outcome in {"INCONCLUSIVE", "NOT_COMPARABLE", "CHANGED", "UNCHANGED"}:
        status = f"ISOLATED_REPLAY_{outcome}"

    return {
        "ok": True,
        "assessment_id": assessment_id,
        "finding_id": remediation.get("finding_id") or patch.get("finding_id"),
        "remediation_id": remediation.get("remediation_id"),
        "patch_id": patch.get("patch_id"),
        "workspace_id": (workspace or {}).get("workspace_id"),
        "workspace_status": (workspace or {}).get("status"),
        "applied_in_isolation": applied,
        "deployed": False,
        "live_verified": live_verified,
        "verified_fixed": False,  # never claim live verified FIXED from isolation alone
        "isolated_replay_outcome": outcome,
        "status": status,
        "scenario_refs": remediation.get("scenario_replay_refs") or [],
        "target_url": a.target_url if a else None,
        "not_sufficient_for_fixed": [
            "patch_generated",
            "patch_approved",
            "patch_applied_in_isolation",
            "unit_tests_passed",
            "build_succeeded",
            "finding_absent",
            "http_403",
            "browser_unavailable",
            "replay_blocked",
        ],
        "next_steps": [
            "Review isolated diff and validation levels",
            "Promote changes manually to the real branch if appropriate",
            "Re-assess the live/authorized target",
            "Run Phase 18 scenario replay against the authorized environment",
        ],
        "limitation": (
            "Isolated workspace results do not prove the production or live application is repaired"
        ),
    }


def attempt_scenario_replay_for_remediation(
    *,
    assessment_id: str,
    remediation: dict[str, Any],
    authorization_confirmed: bool,
    allow_browser: bool | None = None,
    allow_api_probes: bool | None = None,
    authorized_by: str = "remediate-verify",
) -> dict[str, Any]:
    """Optionally invoke Phase 18 replay for the originating check — credentials never restored."""
    from security_coach.verification.scenario_replay import list_scenarios, replay_scenario

    listed = list_scenarios(assessment_id)
    if not listed.get("ok"):
        return listed
    finding_id = remediation.get("finding_id") or remediation.get("check_id")
    match = None
    for s in listed.get("scenarios") or []:
        if s.get("check_id") == finding_id:
            match = s
            break
    if not match:
        return {
            "ok": False,
            "error": "no_linked_scenario",
            "detail": finding_id,
            "comparison": {
                "outcome": "INCONCLUSIVE",
                "explanation": "No Phase 18 scenario for finding — cannot establish FIXED",
            },
        }
    if not authorization_confirmed:
        return {
            "ok": False,
            "error": "authorization_not_confirmed",
            "comparison": {
                "outcome": "NOT_COMPARABLE",
                "explanation": "Replay requires explicit authorization_confirmed",
            },
        }
    return replay_scenario(
        assessment_id,
        match.get("scenario_id") or finding_id,
        authorized_by=authorized_by,
        authorization_confirmed=True,
        override_allow_browser=allow_browser,
        override_allow_api_probes=allow_api_probes,
    )
