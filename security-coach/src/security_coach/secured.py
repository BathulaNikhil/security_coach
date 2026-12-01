"""Secured badge + fix-first queue for 206-point assessments."""

from __future__ import annotations

from typing import Any

from .catalog import load_remediation
from .catalog_matrix import build_assessment_coverage, build_implementation_matrix
from .coverage import build_catalog_coverage
from .models import Assessment, Finding, Status
from .remediate import remediation_for

# Closed rows count toward Secured. Pass = met; N/A = not applicable with evidence.
_CLOSED = {Status.PASS.value, Status.NA.value}
_OPEN = {
    Status.FAIL.value,
    Status.MANUAL.value,
    Status.BLOCKED.value,
    Status.ERROR.value,
}


def compute_secured_badge(
    coverage_matrix: dict[str, Any] | None,
    *,
    assessment_complete: bool = True,
    unresolved_errors: int = 0,
    blocked_checks: int = 0,
    manual_reviews: int = 0,
    stale_evidence: int = 0,
) -> dict[str, Any]:
    """
    Secured when every applicable catalog row is Pass or justified N/A,
    the assessment completed fully, and there are no unresolved errors,
    blocked checks, pending manual reviews, or stale evidence.

    Snapshot signal only — not a lifetime guarantee.
    """
    cm = coverage_matrix or {}
    c_sum = ((cm.get("checklist_70") or {}).get("summary")) or {}
    w_sum = ((cm.get("wstg_136") or {}).get("summary")) or {}
    c_items = list(((cm.get("checklist_70") or {}).get("items")) or [])
    w_items = list(((cm.get("wstg_136") or {}).get("items")) or [])

    c_total = int(c_sum.get("total") or len(c_items) or 0)
    w_total = int(w_sum.get("total") or len(w_items) or 0)
    total = c_total + w_total

    def _count(status: str) -> int:
        return int(c_sum.get(status) or 0) + int(w_sum.get(status) or 0)

    closed = _count(Status.PASS.value) + _count(Status.NA.value)
    open_n = sum(_count(s) for s in _OPEN)
    pass_n = _count(Status.PASS.value)
    fail_n = _count(Status.FAIL.value)
    manual_n = _count(Status.MANUAL.value)
    blocked_n = _count(Status.BLOCKED.value)
    error_n = _count(Status.ERROR.value)
    na_n = _count(Status.NA.value)

    # Prefer explicit counters when provided; otherwise fall back to matrix counts
    unresolved_errors = int(unresolved_errors if unresolved_errors else error_n)
    blocked_checks = int(blocked_checks if blocked_checks else blocked_n)
    manual_reviews = int(manual_reviews if manual_reviews else manual_n)
    stale_evidence = int(stale_evidence or 0)

    complete_catalog = total == 206 and c_total == 70 and w_total == 136
    gates_clear = (
        assessment_complete
        and unresolved_errors == 0
        and blocked_checks == 0
        and manual_reviews == 0
        and stale_evidence == 0
        and open_n == 0
    )
    secured = bool(complete_catalog and gates_clear and closed == total and total > 0)

    if secured:
        badge = "Secured"
        progress = "complete"
    elif not assessment_complete:
        badge = "Partial"
        progress = "partially_completed"
    elif fail_n or error_n or unresolved_errors:
        badge = "At risk"
        progress = "needs_fix"
    else:
        badge = "In progress"
        progress = "needs_manual_or_verify"

    return {
        "secured": secured,
        "badge": badge,
        "progress": progress,
        "assessment_complete": bool(assessment_complete),
        "total_206": total,
        "closed": closed,
        "open": open_n,
        "pass": pass_n,
        "na": na_n,
        "fail": fail_n,
        "manual": manual_n,
        "blocked": blocked_n,
        "error": error_n,
        "unresolved_errors": unresolved_errors,
        "blocked_checks": blocked_checks,
        "manual_reviews": manual_reviews,
        "stale_evidence": stale_evidence,
        "checklist_70_total": c_total,
        "wstg_136_total": w_total,
        "note": (
            "Secured means every checklist-70 + WSTG-136 row is Pass or justified N/A, "
            "the assessment completed fully, and there are no unresolved errors, "
            "blocked checks, pending manual reviews, or stale evidence."
        ),
    }


def compute_project_secured(
    coverage_matrix: dict[str, Any] | None,
    *,
    assessment_complete: bool = True,
    evidence_records: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Project-level Secured gate including evidence freshness."""
    stale = 0
    for ev in evidence_records or []:
        if str(ev.get("freshness") or "fresh").lower() == "stale":
            stale += 1
        if str(ev.get("verification_status") or "") == "failed":
            stale += 1
    return compute_secured_badge(
        coverage_matrix,
        assessment_complete=assessment_complete,
        stale_evidence=stale,
    )


def refresh_assessment_meta(assessment: Assessment) -> dict[str, Any]:
    """Rebuild catalog coverage, 206 matrix, layers, and Secured badge on the assessment."""
    assessment.meta = assessment.meta or {}
    assessment.meta["catalog_coverage"] = build_catalog_coverage(assessment.findings)
    assessment.meta["coverage_matrix"] = build_assessment_coverage(assessment.findings)
    cm = assessment.meta["coverage_matrix"]
    assessment.meta["layers"] = {
        "mvp_probes": sum(
            1 for f in assessment.findings if not str(f.check_id).startswith("manual.")
        ),
        "manual_guides": sum(
            1 for f in assessment.findings if str(f.check_id).startswith("manual.")
        ),
        "checklist_70": cm["checklist_70"]["summary"]["total"],
        "wstg_136": cm["wstg_136"]["summary"]["total"],
    }
    complete = assessment.meta.get("assessment_complete")
    if complete is None:
        complete = True
    badge = compute_project_secured(
        cm,
        assessment_complete=bool(complete),
        evidence_records=list(assessment.meta.get("evidence_records") or []),
    )
    assessment.meta["secured"] = badge
    return badge


def _finding_fix_payload(f: Finding) -> dict[str, Any]:
    rem = remediation_for(f.remediation_id or f.check_id) or {}
    proc = (f.evidence or {}).get("procedure") if isinstance(f.evidence, dict) else None
    how_to_fix = (
        f.remediation
        or rem.get("secure_pattern")
        or rem.get("why")
        or (proc or {}).get("remediation")
        or "Apply the secure baseline for this control; see get_procedure_tool."
    )
    verify = (
        f.verification
        or rem.get("verify")
        or (proc or {}).get("verification")
        or "Re-run assess/verify and confirm status becomes Pass (or justified N/A)."
    )
    return {
        "check_id": f.check_id,
        "title": f.title,
        "status": f.status.value,
        "severity": f.severity.value,
        "detail": (f.detail or "")[:400],
        "checklist_ids": f.checklist_ids,
        "wstg_ids": f.wstg_ids,
        "how_to_fix": how_to_fix,
        "verification": verify,
        "remediation_catalog": rem or None,
        "priority": {
            Status.FAIL.value: 0,
            Status.ERROR.value: 1,
            Status.BLOCKED.value: 2,
            Status.MANUAL.value: 3,
        }.get(f.status.value, 9),
    }


def build_fix_queue(assessment: Assessment, *, limit: int = 40) -> dict[str, Any]:
    """Ordered Fail → Error → Blocked → Manual items with fix guidance."""
    open_findings = [
        f
        for f in assessment.findings
        if f.status.value in _OPEN
    ]
    payloads = sorted(
        (_finding_fix_payload(f) for f in open_findings),
        key=lambda r: (r["priority"], r["check_id"]),
    )
    limit = max(1, min(int(limit), 200))
    badge = (assessment.meta or {}).get("secured") or compute_secured_badge(
        (assessment.meta or {}).get("coverage_matrix")
    )
    return {
        "ok": True,
        "assessment_id": assessment.id,
        "secured": badge,
        "open_count": len(payloads),
        "returned": min(limit, len(payloads)),
        "items": payloads[:limit],
        "hint": (
            "Fix top items → verify_assessment_tool for Fail probes → "
            "submit_manual_result_tool for Manual → goal badge Secured."
        ),
    }


def fix_guidance_for_ref(catalog_ref: str) -> dict[str, Any]:
    """Procedure + remediation for checklist.N / wstg.WSTG-… without an assessment."""
    ref = (catalog_ref or "").strip()
    matrix = build_implementation_matrix()
    row = None
    manual_id = None
    if ref.lower().startswith("checklist.") or ref.isdigit():
        cid = int(ref.split(".", 1)[-1] if "." in ref else ref)
        for r in matrix["checklist_70"]["items"]:
            if int(r["catalog_id"]) == cid:
                row = r
                manual_id = f"manual.checklist.{cid}"
                break
    else:
        wid = ref.split(".", 1)[-1].upper() if ref.lower().startswith("wstg.") else ref.upper()
        for r in matrix["wstg_136"]["items"]:
            if str(r["catalog_id"]).upper() == wid:
                row = r
                manual_id = f"manual.wstg.{r['catalog_id']}"
                break
    if not row:
        return {"ok": False, "error": "not_found", "detail": catalog_ref}

    proc = row.get("procedure") or {}
    auto_ids = list(row.get("automated_checks") or [])
    rem_items = []
    raw = load_remediation()
    catalog_items = raw.get("items") if isinstance(raw, dict) else None
    for aid in auto_ids:
        rem = remediation_for(aid)
        if rem:
            rem_items.append({"check_id": aid, "remediation": rem})
        elif isinstance(catalog_items, dict) and aid in catalog_items:
            rem_items.append({"check_id": aid, "remediation": catalog_items[aid]})

    return {
        "ok": True,
        "catalog_ref": proc.get("id") or catalog_ref,
        "title": row.get("title"),
        "workflow": row.get("workflow"),
        "has_automation": row.get("has_automation"),
        "automated_checks": auto_ids,
        "manual_check_id": manual_id,
        "how_to_fix": proc.get("remediation")
        or f"Implement and enforce '{row.get('title')}' per secure baseline.",
        "procedure_steps": proc.get("steps"),
        "verification": proc.get("verification"),
        "probe_remediations": rem_items,
        "next": (
            "Apply the fix on your site → re-assess or verify → "
            f"submit_manual_result_tool(..., '{manual_id}', 'pass'|'na', evidence=...) if Manual."
        ),
    }
