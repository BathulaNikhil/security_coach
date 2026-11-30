"""Submit Pass/Fail/N/A/Blocked results for guided manual catalog entries."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from .catalog_matrix import build_assessment_coverage
from .coverage import build_catalog_coverage
from .models import Assessment, Status
from .store import get_assessment, save_assessment

_ALLOWED = {
    "pass": Status.PASS,
    "fail": Status.FAIL,
    "na": Status.NA,
    "n/a": Status.NA,
    "blocked": Status.BLOCKED,
    "manual": Status.MANUAL,
}


def list_pending_manual(assessment_id: str) -> dict[str, Any]:
    """Manual findings still awaiting tester Pass/Fail submission."""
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
    a = get_assessment(assessment_id)
    if not a:
        raise KeyError(f"assessment not found: {assessment_id}")
    key = status.strip().lower()
    if key not in _ALLOWED:
        raise ValueError(f"status must be one of {sorted(_ALLOWED)}")
    new_status = _ALLOWED[key]
    found = False
    for f in a.findings:
        if f.check_id == check_id:
            f.status = new_status
            f.evidence = {
                **(f.evidence or {}),
                "manual_submission": {
                    "by": submitted_by,
                    "at": datetime.now(timezone.utc).isoformat(),
                    "evidence": evidence,
                    "notes": notes,
                },
            }
            if notes:
                f.detail = notes
            found = True
            break
    if not found:
        raise KeyError(f"finding not found: {check_id}")
    a.compute_risk()
    a.meta["catalog_coverage"] = build_catalog_coverage(a.findings)
    a.meta["coverage_matrix"] = build_assessment_coverage(a.findings)
    cm = a.meta["coverage_matrix"]
    a.meta["layers"] = {
        "mvp_probes": sum(1 for f in a.findings if not str(f.check_id).startswith("manual.")),
        "manual_guides": sum(1 for f in a.findings if str(f.check_id).startswith("manual.")),
        "checklist_70": cm["checklist_70"]["summary"]["total"],
        "wstg_136": cm["wstg_136"]["summary"]["total"],
    }
    save_assessment(a)
    return a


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
    return {
        "ok": True,
        "a": {"id": a.id, "risk": a.risk_score, "target": a.target_url},
        "b": {"id": b.id, "risk": b.risk_score, "target": b.target_url},
        "changed": changed,
        "risk_delta": b.risk_score - a.risk_score,
    }
