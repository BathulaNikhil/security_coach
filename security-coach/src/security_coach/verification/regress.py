"""Regression detection across assessments / verification runs (Phase 7)."""

from __future__ import annotations

from typing import Any

from security_coach.core.comparison import compare_assessments, finding_identity
from security_coach.models import Assessment, Finding, Status
from security_coach.verification.limits import MAX_REGRESSIONS


def detect_regressions(
    baseline: Assessment,
    current: Assessment,
    *,
    risk_old: dict[str, Any] | None = None,
    risk_new: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Detect security regressions without treating scope/profile gaps as fixes.
    Uses fingerprint-aware core.comparison + risk snapshot deltas when present.
    """
    cmp = compare_assessments(baseline.to_dict(), current.to_dict())
    regressions: list[dict[str, Any]] = []

    for row in cmp.get("reopened_findings") or []:
        regressions.append(
            {
                "kind": "reopened_finding",
                "finding": row,
                "explanation": "Previously closed finding appears open again",
            }
        )

    # Previously Pass control/finding now Fail
    base_by = {finding_identity(f.to_dict()): f for f in baseline.findings}
    cur_by = {finding_identity(f.to_dict()): f for f in current.findings}
    for key, bf in base_by.items():
        cf = cur_by.get(key)
        if not cf:
            continue
        if bf.status == Status.PASS and cf.status == Status.FAIL:
            regressions.append(
                {
                    "kind": "pass_to_fail",
                    "finding_id": cf.check_id,
                    "identity": key,
                    "explanation": "Previously passing finding is now Fail",
                }
            )

    # Same check_id Fail under different fingerprint (moved equivalent)
    base_fail_checks = {f.check_id for f in baseline.findings if f.status == Status.PASS}
    for cf in current.findings:
        if cf.status != Status.FAIL:
            continue
        if cf.check_id in base_fail_checks:
            # had a Pass for same check — already covered; also catch verified history
            bid = finding_identity(cf.to_dict())
            if bid not in base_by:
                regressions.append(
                    {
                        "kind": "equivalent_under_new_fingerprint",
                        "finding_id": cf.check_id,
                        "identity": bid,
                        "explanation": (
                            "Fail for a check that previously passed, possibly moved locus/fingerprint"
                        ),
                    }
                )

    # Risk score increase
    if (current.risk_score or 0) > (baseline.risk_score or 0):
        regressions.append(
            {
                "kind": "risk_score_increase",
                "from": baseline.risk_score,
                "to": current.risk_score,
                "explanation": "Assessment risk_score increased",
            }
        )

    if risk_old and risk_new:
        old_avg = ((risk_old.get("summary") or {}).get("avg_score")) or 0
        new_avg = ((risk_new.get("summary") or {}).get("avg_score")) or 0
        if new_avg > old_avg:
            regressions.append(
                {
                    "kind": "risk_v1_avg_increase",
                    "from": old_avg,
                    "to": new_avg,
                    "explanation": "risk-v1 average finding score increased",
                }
            )

    # Filter false friends: absent_not_resolved is NOT a regression of "fixed then back"
    false_positive_guards = {
        "absent_not_resolved_count": len(cmp.get("absent_not_resolved") or []),
        "note": (
            "Findings missing from current without a successful recheck are absent_not_resolved, "
            "not regressions"
        ),
    }

    return {
        "ok": True,
        "regression_count": len(regressions[:MAX_REGRESSIONS]),
        "regressions": regressions[:MAX_REGRESSIONS],
        "finding_comparison": {
            "new": len(cmp.get("new_findings") or []),
            "resolved": len(cmp.get("resolved_findings") or []),
            "persistent": len(cmp.get("persistent_findings") or []),
            "reopened": len(cmp.get("reopened_findings") or []),
            "absent_not_resolved": len(cmp.get("absent_not_resolved") or []),
        },
        "false_positive_guards": false_positive_guards,
        "scope_meta": {
            "baseline_profile": (baseline.meta or {}).get("profile"),
            "current_profile": (current.meta or {}).get("profile"),
            "baseline_kind": (baseline.meta or {}).get("kind"),
            "current_kind": (current.meta or {}).get("kind"),
        },
    }
