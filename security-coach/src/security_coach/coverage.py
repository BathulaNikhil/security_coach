"""Honest catalog coverage — MVP probes + guided Manual for unmapped entries."""

from __future__ import annotations

from typing import Any

from .catalog import checklist_items, load_check_map, wstg_cases
from .models import Finding, Status


def _check_map() -> dict[str, Any]:
    raw = load_check_map()
    if not isinstance(raw, dict) or raw.get("_error"):
        return {}
    return raw.get("checks") or {}


def _rollup(statuses: list[Status]) -> Status:
    if any(s == Status.FAIL for s in statuses):
        return Status.FAIL
    if any(s == Status.BLOCKED for s in statuses):
        return Status.BLOCKED
    if any(s == Status.ERROR for s in statuses):
        return Status.ERROR
    if any(s == Status.MANUAL for s in statuses):
        return Status.MANUAL
    if any(s == Status.PASS for s in statuses):
        return Status.PASS
    if statuses:
        return Status.NA
    return Status.NA


def _item_id(item: dict[str, Any]) -> int | None:
    for key in ("id", "checklist_id", "number", "num"):
        if key in item:
            try:
                return int(item[key])
            except (TypeError, ValueError):
                continue
    return None


def _wstg_id(case: dict[str, Any]) -> str:
    for key in ("id", "wstg_id", "case_id"):
        val = case.get(key)
        if val:
            return str(val)
    return ""


def build_catalog_coverage(findings: list[Finding]) -> dict[str, Any]:
    """
    Produce full checklist-70 + WSTG-136 rows.

    Automated probes drive Pass/Fail where mapped.
    Manual guide findings mark Manual.
    Unmapped rows without a Manual finding stay N/A (honest — not fabricated Pass).
    """
    cmap = _check_map()

    by_checklist: dict[int, list[Status]] = {}
    by_wstg: dict[str, list[Status]] = {}
    evidence_by_checklist: dict[int, list[str]] = {}
    evidence_by_wstg: dict[str, list[str]] = {}

    for f in findings:
        for cid in f.checklist_ids:
            by_checklist.setdefault(int(cid), []).append(f.status)
            evidence_by_checklist.setdefault(int(cid), []).append(f.check_id)
        for wid in f.wstg_ids:
            key = str(wid).upper()
            by_wstg.setdefault(key, []).append(f.status)
            evidence_by_wstg.setdefault(key, []).append(f.check_id)
        meta = cmap.get(f.check_id) or {}
        for cid in meta.get("checklist_ids") or []:
            by_checklist.setdefault(int(cid), []).append(f.status)
            evidence_by_checklist.setdefault(int(cid), []).append(f.check_id)
        for wid in meta.get("wstg_ids") or []:
            key = str(wid).upper()
            by_wstg.setdefault(key, []).append(f.status)
            evidence_by_wstg.setdefault(key, []).append(f.check_id)

    checklist_rows: list[dict[str, Any]] = []
    for item in checklist_items():
        cid = _item_id(item)
        if cid is None:
            continue
        statuses = by_checklist.get(cid) or []
        status = _rollup(statuses) if statuses else Status.NA
        title = (
            item.get("title")
            or item.get("name")
            or item.get("item")
            or f"Checklist #{cid}"
        )
        automated = any(
            not str(c).startswith("manual.") for c in (evidence_by_checklist.get(cid) or [])
        )
        checklist_rows.append(
            {
                "id": cid,
                "title": title,
                "week": item.get("week"),
                "status": status.value,
                "automated": automated,
                "from_checks": sorted(set(evidence_by_checklist.get(cid) or [])),
                "detail": (
                    "Derived from automated probes"
                    if automated and status not in (Status.MANUAL, Status.NA)
                    else (
                        "Guided manual procedure"
                        if status == Status.MANUAL
                        else "Not covered by automated probes — manual / coaching"
                    )
                ),
            }
        )

    wstg_rows: list[dict[str, Any]] = []
    for case in wstg_cases():
        wid = _wstg_id(case)
        if not wid:
            continue
        key = wid.upper()
        statuses = by_wstg.get(key) or []
        status = _rollup(statuses) if statuses else Status.NA
        title = case.get("title") or case.get("name") or wid
        automated = any(
            not str(c).startswith("manual.") for c in (evidence_by_wstg.get(key) or [])
        )
        wstg_rows.append(
            {
                "id": wid,
                "title": title,
                "category": case.get("category"),
                "status": status.value,
                "automated": automated,
                "from_checks": sorted(set(evidence_by_wstg.get(key) or [])),
                "detail": (
                    "Derived from automated probes"
                    if automated and status not in (Status.MANUAL, Status.NA)
                    else (
                        "Guided manual procedure"
                        if status == Status.MANUAL
                        else "Not covered by automated probes — manual / coaching"
                    )
                ),
            }
        )

    def _summary(rows: list[dict[str, Any]]) -> dict[str, int]:
        return {
            "pass": sum(1 for r in rows if r["status"] == Status.PASS.value),
            "fail": sum(1 for r in rows if r["status"] == Status.FAIL.value),
            "na": sum(1 for r in rows if r["status"] == Status.NA.value),
            "manual": sum(1 for r in rows if r["status"] == Status.MANUAL.value),
            "blocked": sum(1 for r in rows if r["status"] == Status.BLOCKED.value),
            "error": sum(1 for r in rows if r["status"] == Status.ERROR.value),
            "total": len(rows),
            "automated": sum(1 for r in rows if r.get("automated")),
        }

    auto_n = sum(1 for f in findings if not str(f.check_id).startswith("manual."))
    man_n = sum(1 for f in findings if str(f.check_id).startswith("manual."))
    return {
        "mvp_probes": {
            "total": auto_n,
            "pass": sum(
                1
                for f in findings
                if not str(f.check_id).startswith("manual.") and f.status == Status.PASS
            ),
            "fail": sum(
                1
                for f in findings
                if not str(f.check_id).startswith("manual.") and f.status == Status.FAIL
            ),
            "na": sum(
                1
                for f in findings
                if not str(f.check_id).startswith("manual.") and f.status == Status.NA
            ),
            "error": sum(
                1
                for f in findings
                if not str(f.check_id).startswith("manual.") and f.status == Status.ERROR
            ),
            "manual_guides": man_n,
        },
        "checklist_70": {
            "summary": _summary(checklist_rows),
            "items": checklist_rows,
        },
        "wstg_136": {
            "summary": _summary(wstg_rows),
            "items": wstg_rows,
        },
        "note": (
            "Automated probes produce live HTTP evidence. "
            "Checklist-70 and WSTG-136 include mapped probe status; "
            "unmapped entries are N/A (auto mode) or Manual with guided procedures (full mode). "
            "Never fabricated Pass."
        ),
    }
