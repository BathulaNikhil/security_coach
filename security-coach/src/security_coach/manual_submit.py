"""Submit Pass/Fail/N/A/Blocked results for guided manual catalog entries."""

from __future__ import annotations

from typing import Any

from .models import Assessment
from .store import get_assessment


def list_pending_manual(assessment_id: str) -> dict[str, Any]:
    """Manual findings still awaiting tester Pass/Fail submission."""
    from .models import Status

    a = get_assessment(assessment_id)
    if not a:
        raise KeyError(f"assessment not found: {assessment_id}")
    pending = [
        {
            "check_id": f.check_id,
            "title": f.title,
            "status": f.status.value,
            "checklist_ids": f.checklist_ids,
            "wstg_ids": f.wstg_ids,
            "detail": f.detail[:240],
            "execution_mode": f.execution_mode,
            "workflow_state": (f.evidence or {}).get("workflow_state") or "PENDING",
        }
        for f in a.findings
        if str(f.check_id).startswith("manual.") and f.status == Status.MANUAL
    ]
    return {
        "ok": True,
        "assessment_id": a.id,
        "pending_count": len(pending),
        "pending": pending,
    }


def submit_manual_result(
    assessment_id: str,
    check_id: str,
    status: str,
    *,
    evidence: str = "",
    notes: str = "",
    submitted_by: str = "cli",
) -> Assessment:
    """CLI-compatible entry — delegates to Phase 5 workflow (history preserved)."""
    from .manual_workflow import submit_manual_workflow

    return submit_manual_workflow(
        assessment_id,
        check_id,
        status,
        evidence=evidence,
        notes=notes,
        submitted_by=submitted_by,
    )


def compare_assessments(id_a: str, id_b: str) -> dict[str, Any]:
    a = get_assessment(id_a)
    b = get_assessment(id_b)
    if not a or not b:
        missing = []
        if not a:
            missing.append(id_a)
        if not b:
            missing.append(id_b)
        raise KeyError(f"assessment not found: {', '.join(missing)}")
    map_a = {f.check_id: f.status.value for f in a.findings}
    map_b = {f.check_id: f.status.value for f in b.findings}
    keys = sorted(set(map_a) | set(map_b))
    changed = []
    for k in keys:
        sa, sb = map_a.get(k), map_b.get(k)
        if sa != sb:
            changed.append({"check_id": k, "from": sa, "to": sb})
    risk_delta = int(b.risk_score or 0) - int(a.risk_score or 0)
    return {
        "ok": True,
        "assessment_a": id_a,
        "assessment_b": id_b,
        "risk_delta": risk_delta,
        "changed_count": len(changed),
        "changed": changed,
    }
