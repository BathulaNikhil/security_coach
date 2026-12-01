"""Manual assessment workflow states (Phase 5).

PENDING → IN_REVIEW → SUBMITTED → VERIFIED
Supports rejection / resubmission without silently overwriting history.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from security_coach.catalog_matrix import procedure_for_checklist, procedure_for_wstg
from security_coach.catalog import checklist_items, wstg_cases
from security_coach.core.control_intelligence import get_control
from security_coach.models import Assessment, Status
from security_coach.result_policy import finding_has_evidence, validate_finding_status
from security_coach.secured import refresh_assessment_meta
from security_coach.store import get_assessment, save_assessment

PENDING = "PENDING"
IN_REVIEW = "IN_REVIEW"
SUBMITTED = "SUBMITTED"
VERIFIED = "VERIFIED"
REJECTED = "REJECTED"

_ALLOWED_STATUS = {
    "pass": Status.PASS,
    "fail": Status.FAIL,
    "na": Status.NA,
    "n/a": Status.NA,
    "blocked": Status.BLOCKED,
    "manual": Status.MANUAL,
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _history(assessment: Assessment) -> list[dict[str, Any]]:
    meta = assessment.meta or {}
    hist = meta.get("manual_history")
    if not isinstance(hist, list):
        hist = []
        meta["manual_history"] = hist
        assessment.meta = meta
    return hist


def _workflow_state(finding_evidence: dict[str, Any] | None) -> str:
    ev = finding_evidence or {}
    return str(ev.get("workflow_state") or PENDING)


def enrich_manual_procedure(control_id: str) -> dict[str, Any]:
    """Structured manual procedure for MANUAL/PARTIAL controls."""
    ctrl = get_control(control_id)
    if not ctrl:
        return {"ok": False, "error": "control_not_found", "control_id": control_id}

    # Base from existing catalog_matrix templates
    base: dict[str, Any] = {}
    if ctrl["source_catalog"] == "checklist-70":
        cid = int(ctrl["source_reference"])
        item = next((i for i in checklist_items() if int(i.get("id")) == cid), None)
        if item:
            base = procedure_for_checklist(item)
    else:
        wid = str(ctrl["source_reference"]).upper()
        case = next((c for c in wstg_cases() if str(c.get("id")).upper() == wid), None)
        if case:
            base = procedure_for_wstg(case)

    title = ctrl.get("title") or base.get("title") or control_id
    procedure = {
        "ok": True,
        "control_id": control_id,
        "automation_level": ctrl.get("automation_level"),
        "mapping_confidence": ctrl.get("mapping_confidence"),
        "purpose": f"Assess whether '{title}' meets the secure baseline for this project.",
        "security_risk": (
            f"If '{title}' is weak or missing, attackers may abuse the related trust boundary."
        ),
        "attacker_scenario_defensive": (
            "Think like a defender: identify how a misuse of this control would expand access "
            "or leak data, then verify the prevention exists. Do not run exploit chains."
        ),
        "preconditions": list(base.get("prerequisites") or ["Authorized assessment scope"]),
        "required_permissions": [
            "Explicit authorization for the target",
            "Read access to relevant config/code as needed",
            "Test accounts only when authentication review is in scope",
        ],
        "steps": str(base.get("steps") or "Inspect the control surface and collect evidence."),
        "expected_secure_behavior": (
            f"'{title}' is enforced server-side / at the trust boundary with verifiable evidence."
        ),
        "insecure_behavior_indicators": [
            "Control missing or optional",
            "Client-only enforcement",
            "No evidence of monitoring or failure handling",
        ],
        "evidence_to_collect": list(base.get("expected_evidence") or ["config or code evidence"]),
        "pass_criteria": [
            "Positive evidence demonstrates the secure behavior",
            "Evidence is fresh and attributable to this assessment",
        ],
        "fail_criteria": [
            "Negative evidence shows missing or bypassable control",
        ],
        "blocked_criteria": [
            "Authorized access insufficient to inspect the control",
            "Dependency or environment prevents inspection",
        ],
        "remediation_guidance": str(base.get("remediation") or ctrl.get("remediation_reference") or ""),
        "verification_steps": str(base.get("verification") or "Re-check after remediation with new evidence."),
        "limitations": list(ctrl.get("limitations") or []),
        "workflow_states": [PENDING, IN_REVIEW, SUBMITTED, VERIFIED, REJECTED],
        "safety": "Non-destructive. Authorized scope only. No exploit payloads.",
    }
    return procedure


def list_manual_workflow(assessment_id: str) -> dict[str, Any]:
    a = get_assessment(assessment_id)
    if not a:
        raise KeyError(f"assessment not found: {assessment_id}")
    rows = []
    for f in a.findings:
        if not str(f.check_id).startswith("manual."):
            continue
        ev = f.evidence or {}
        rows.append(
            {
                "check_id": f.check_id,
                "title": f.title,
                "status": f.status.value,
                "workflow_state": _workflow_state(ev),
                "reviewer": ev.get("reviewer") or (ev.get("manual_submission") or {}).get("by"),
                "updated_at": (ev.get("manual_submission") or {}).get("at"),
            }
        )
    return {
        "ok": True,
        "assessment_id": assessment_id,
        "count": len(rows),
        "items": rows,
    }


def start_manual_review(assessment_id: str, check_id: str, *, reviewer: str) -> Assessment:
    a = get_assessment(assessment_id)
    if not a:
        raise KeyError(f"assessment not found: {assessment_id}")
    for f in a.findings:
        if f.check_id != check_id:
            continue
        prior_state = _workflow_state(f.evidence)
        f.evidence = {
            **(f.evidence or {}),
            "workflow_state": IN_REVIEW,
            "reviewer": reviewer,
        }
        _history(a).append(
            {
                "at": _now(),
                "check_id": check_id,
                "event": "start_review",
                "from": prior_state,
                "to": IN_REVIEW,
                "by": reviewer,
            }
        )
        save_assessment(a)
        return a
    raise KeyError(f"finding not found: {check_id}")


def submit_manual_workflow(
    assessment_id: str,
    check_id: str,
    status: str,
    *,
    evidence: str = "",
    notes: str = "",
    submitted_by: str = "cli",
) -> Assessment:
    """Submit manual result with workflow transition + history preservation."""
    a = get_assessment(assessment_id)
    if not a:
        raise KeyError(f"assessment not found: {assessment_id}")
    key = status.strip().lower()
    if key not in _ALLOWED_STATUS:
        raise ValueError(f"status must be one of {sorted(_ALLOWED_STATUS)}")
    new_status = _ALLOWED_STATUS[key]
    if new_status == Status.PASS and not (evidence or "").strip() and not (notes or "").strip():
        raise ValueError("PASS requires evidence or notes")
    if new_status == Status.NA and not (evidence or notes or "").strip():
        raise ValueError("N/A requires justification in evidence or notes")

    for f in a.findings:
        if f.check_id != check_id:
            continue
        prior = {
            "status": f.status.value,
            "evidence": dict(f.evidence or {}),
            "detail": f.detail,
        }
        prior_state = _workflow_state(f.evidence)
        f.status = new_status
        f.evidence = {
            **(f.evidence or {}),
            "manual_submission": {
                "by": submitted_by,
                "at": _now(),
                "evidence": evidence,
                "notes": notes,
            },
            "justification": evidence or notes,
            "reviewer": submitted_by,
            "workflow_state": SUBMITTED,
            # Preserve prior evidence snapshot (no silent overwrite of history)
            "prior_evidence_snapshot": prior.get("evidence"),
        }
        if notes:
            f.detail = notes
        elif evidence and new_status in (Status.PASS, Status.NA):
            f.detail = evidence
        violations = validate_finding_status(f)
        if new_status == Status.PASS and (violations or not finding_has_evidence(f)):
            raise ValueError("; ".join(violations) if violations else "PASS requires evidence")
        if new_status == Status.NA and violations:
            raise ValueError("; ".join(violations))
        _history(a).append(
            {
                "at": _now(),
                "check_id": check_id,
                "event": "submit",
                "from": prior_state,
                "to": SUBMITTED,
                "status": new_status.value,
                "by": submitted_by,
                "prior_status": prior["status"],
            }
        )
        a.compute_risk()
        refresh_assessment_meta(a)
        save_assessment(a)
        return a
    raise KeyError(f"finding not found: {check_id}")


def verify_manual_result(
    assessment_id: str,
    check_id: str,
    *,
    verifier: str,
    accept: bool = True,
    reason: str = "",
) -> Assessment:
    a = get_assessment(assessment_id)
    if not a:
        raise KeyError(f"assessment not found: {assessment_id}")
    for f in a.findings:
        if f.check_id != check_id:
            continue
        prior_state = _workflow_state(f.evidence)
        if accept:
            if f.status == Status.PASS and not finding_has_evidence(f):
                raise ValueError("Cannot verify PASS without evidence")
            f.evidence = {
                **(f.evidence or {}),
                "workflow_state": VERIFIED,
                "verified_by": verifier,
                "verified_at": _now(),
                "verification_reason": reason or "accepted",
            }
            new_state = VERIFIED
            event = "verify"
        else:
            f.status = Status.MANUAL
            f.evidence = {
                **(f.evidence or {}),
                "workflow_state": REJECTED,
                "rejected_by": verifier,
                "rejected_at": _now(),
                "rejection_reason": reason or "rejected",
            }
            new_state = REJECTED
            event = "reject"
        _history(a).append(
            {
                "at": _now(),
                "check_id": check_id,
                "event": event,
                "from": prior_state,
                "to": new_state,
                "by": verifier,
                "reason": reason,
            }
        )
        a.compute_risk()
        refresh_assessment_meta(a)
        save_assessment(a)
        return a
    raise KeyError(f"finding not found: {check_id}")
