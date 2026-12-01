"""Evidence-aware verification decisions (Phase 7).

Missing findings are never automatically FIXED unless the check ran.
"""

from __future__ import annotations

from typing import Any

from security_coach.core.comparison import finding_identity
from security_coach.models import Finding, Status

FIXED = "FIXED"
STILL_PRESENT = "STILL_PRESENT"
REGRESSION = "REGRESSION"
PARTIALLY_FIXED = "PARTIALLY_FIXED"
INCONCLUSIVE = "INCONCLUSIVE"
NOT_REASSESSED = "NOT_REASSESSED"
BLOCKED = "BLOCKED"


def _ev(f: Finding | None) -> dict[str, Any]:
    if not f or not isinstance(f.evidence, dict):
        return {}
    return f.evidence


def _to_dict(f: Finding) -> dict[str, Any]:
    return f.to_dict()


def match_fresh_finding(
    original: Finding,
    fresh_findings: list[Finding],
) -> Finding | None:
    """Prefer fingerprint identity, then check_id + locus, then check_id."""
    oid = finding_identity(_to_dict(original))
    by_id = {finding_identity(_to_dict(f)): f for f in fresh_findings}
    if oid and oid in by_id:
        return by_id[oid]
    # Same check_id + compatible path/endpoint
    o_path = str(_ev(original).get("path") or _ev(original).get("file_path") or "")
    o_ep = str(_ev(original).get("url") or _ev(original).get("endpoint") or "")
    for f in fresh_findings:
        if f.check_id != original.check_id:
            continue
        f_path = str(_ev(f).get("path") or _ev(f).get("file_path") or "")
        f_ep = str(_ev(f).get("url") or _ev(f).get("endpoint") or "")
        if o_path and f_path and o_path.replace("\\", "/") == f_path.replace("\\", "/"):
            return f
        if o_ep and f_ep and o_ep == f_ep:
            return f
        if not o_path and not o_ep:
            return f
    # Equivalent vulnerability moved: same check_id, different path — still a match candidate
    same_check = [f for f in fresh_findings if f.check_id == original.check_id]
    if len(same_check) == 1:
        return same_check[0]
    return None


def compare_evidence(
    original: Finding,
    *,
    fresh: Finding | None,
    check_ran: bool,
    check_blocked: bool = False,
    scope_changed: bool = False,
    profile_changed: bool = False,
    previously_passed: bool = False,
) -> dict[str, Any]:
    limitations: list[str] = []
    if scope_changed:
        limitations.append("Assessment scope changed vs original")
    if profile_changed:
        limitations.append("Assessment profile changed vs original")

    if check_blocked:
        return {
            "decision": BLOCKED,
            "confidence": "HIGH",
            "explanation": "Required verification check could not complete",
            "limitations": limitations,
            "matched_finding_id": fresh.check_id if fresh else None,
        }

    if not check_ran:
        return {
            "decision": NOT_REASSESSED,
            "confidence": "HIGH",
            "explanation": "Relevant check did not run — missing finding is not treated as FIXED",
            "limitations": limitations + ["absent_not_resolved"],
            "matched_finding_id": None,
        }

    if fresh is None:
        # Check ran but no matching finding — likely FIXED for Fail originals
        if original.status == Status.FAIL:
            return {
                "decision": FIXED,
                "confidence": "MEDIUM",
                "explanation": (
                    "Check ran successfully and no equivalent Fail finding matched "
                    "fingerprint/locus/check_id"
                ),
                "limitations": limitations
                + [
                    "Confirm the check covered the original locus; file deletion alone is not proof"
                ],
                "matched_finding_id": None,
            }
        return {
            "decision": INCONCLUSIVE,
            "confidence": "LOW",
            "explanation": "No fresh match; original was not an open Fail",
            "limitations": limitations,
            "matched_finding_id": None,
        }

    # Fresh finding present
    if fresh.status in (Status.BLOCKED, Status.ERROR):
        return {
            "decision": BLOCKED,
            "confidence": "HIGH",
            "explanation": f"Fresh check returned {fresh.status.value}",
            "limitations": limitations,
            "matched_finding_id": fresh.check_id,
        }

    if fresh.status == Status.FAIL:
        if previously_passed or original.status == Status.PASS:
            return {
                "decision": REGRESSION,
                "confidence": "HIGH",
                "explanation": "Previously passing/fixed issue appears again as Fail",
                "limitations": limitations,
                "matched_finding_id": fresh.check_id,
            }
        # Same weakness — maybe severity dropped
        if fresh.severity.value != original.severity.value and original.status == Status.FAIL:
            return {
                "decision": PARTIALLY_FIXED,
                "confidence": "MEDIUM",
                "explanation": (
                    f"Still Fail but severity changed {original.severity.value}→{fresh.severity.value}"
                ),
                "limitations": limitations,
                "matched_finding_id": fresh.check_id,
            }
        return {
            "decision": STILL_PRESENT,
            "confidence": "HIGH",
            "explanation": "Equivalent finding still demonstrates the weakness",
            "limitations": limitations,
            "matched_finding_id": fresh.check_id,
        }

    if fresh.status in (Status.PASS, Status.NA):
        return {
            "decision": FIXED,
            "confidence": "HIGH",
            "explanation": f"Fresh status is {fresh.status.value} with check executed",
            "limitations": limitations,
            "matched_finding_id": fresh.check_id,
        }

    if fresh.status == Status.MANUAL:
        return {
            "decision": INCONCLUSIVE,
            "confidence": "MEDIUM",
            "explanation": "Fresh result awaits manual confirmation",
            "limitations": limitations,
            "matched_finding_id": fresh.check_id,
        }

    return {
        "decision": INCONCLUSIVE,
        "confidence": "LOW",
        "explanation": f"Unhandled fresh status {fresh.status.value}",
        "limitations": limitations,
        "matched_finding_id": fresh.check_id,
    }
