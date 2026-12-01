"""Centralized per-control evaluation (Phase 5).

Never converts absent checks into Pass. One finding does not fail/pass unrelated controls.
Keeps assessment status separate from individual control results.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from security_coach.core.control_intelligence import (
    AUTOMATION_AUTOMATED,
    AUTOMATION_MANUAL,
    AUTOMATION_PARTIAL,
    AUTOMATION_UNSUPPORTED,
    get_control,
)
from security_coach.core.evaluation import evaluate_control_status
from security_coach.models import Finding, Status

_STALE_HOURS_DEFAULT = 168  # 7 days


def _parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def evidence_is_stale(
    collected_at: str | None,
    *,
    now: datetime | None = None,
    max_age_hours: int = _STALE_HOURS_DEFAULT,
) -> bool:
    ts = _parse_ts(collected_at)
    if ts is None:
        return False
    current = now or datetime.now(timezone.utc)
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    age_h = (current - ts).total_seconds() / 3600.0
    return age_h > max_age_hours


def _findings_for_control(control_id: str, findings: list[Finding]) -> list[Finding]:
    out: list[Finding] = []
    ctrl = get_control(control_id) or {}
    dyn = set(ctrl.get("dynamic_check_references") or [])
    static = set(ctrl.get("static_rule_references") or [])
    manual_id = ""
    if control_id.startswith("checklist."):
        cid = int(control_id.split(".", 1)[-1])
        manual_id = f"manual.checklist.{cid}"
        for f in findings:
            if f.check_id == manual_id or f.check_id in dyn or f.check_id in static:
                out.append(f)
                continue
            if cid in (f.checklist_ids or []):
                # Only accept if finding actually claims this control — avoid broad bleed
                if f.check_id in dyn or f.check_id in static or f.check_id == manual_id:
                    out.append(f)
    elif control_id.startswith("wstg."):
        wid = control_id.split(".", 1)[-1].upper()
        manual_id = f"manual.wstg.{wid}"
        for f in findings:
            if f.check_id == manual_id or f.check_id in dyn or f.check_id in static:
                out.append(f)
                continue
            ids = [str(x).upper() for x in (f.wstg_ids or [])]
            if wid in ids and (f.check_id in dyn or f.check_id in static or f.check_id == manual_id):
                out.append(f)
    # Deduplicate by check_id preserving order
    seen: set[str] = set()
    uniq: list[Finding] = []
    for f in out:
        if f.check_id in seen:
            continue
        seen.add(f.check_id)
        uniq.append(f)
    return uniq


def _probe_dicts(findings: list[Finding], ctrl: dict[str, Any]) -> list[dict[str, Any]]:
    conf = str(ctrl.get("mapping_confidence") or "PARTIAL")
    rows: list[dict[str, Any]] = []
    for f in findings:
        if str(f.check_id).startswith("manual."):
            continue
        collected = None
        ev = f.evidence or {}
        if isinstance(ev, dict):
            collected = ev.get("collected_at") or ev.get("timestamp")
            ms = ev.get("manual_submission") if isinstance(ev.get("manual_submission"), dict) else {}
            collected = collected or (ms or {}).get("at")
        stale = evidence_is_stale(collected) if collected else False
        rows.append(
            {
                "probe_id": f.check_id,
                "status": f.status.value if stale and f.status == Status.PASS else f.status.value,
                "confidence": conf,
                "has_evidence": bool(f.evidence) or bool((f.detail or "").strip()),
                "evidence": f.evidence or {},
                "detail": f.detail,
                "stale": stale,
                "_raw_status": f.status.value,
            }
        )
        if stale and f.status == Status.PASS:
            rows[-1]["status"] = Status.MANUAL.value
            rows[-1]["detail"] = (f.detail or "") + " [stale evidence — not current Pass]"
    return rows


def evaluate_control(
    control_id: str,
    *,
    findings: list[Finding] | None = None,
    assessment_context: dict[str, Any] | None = None,
    applicability: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate one control against available findings + intelligence metadata."""
    ctrl = get_control(control_id)
    if not ctrl:
        return {
            "ok": False,
            "error": "control_not_found",
            "control_id": control_id,
        }

    ctx = assessment_context or {}
    appl = applicability or {"decision": "unknown", "justification": "not evaluated"}
    level = ctrl.get("automation_level") or AUTOMATION_MANUAL
    conf = ctrl.get("mapping_confidence") or "UNSUPPORTED"
    findings = findings or []
    related = _findings_for_control(control_id, findings)

    if appl.get("decision") == "not_applicable":
        return {
            "ok": True,
            "control_id": control_id,
            "control_result": Status.NA.value,
            "automation_classification": level,
            "mapping_confidence": conf,
            "evidence_references": [],
            "confidence": conf,
            "limitations": list(ctrl.get("limitations") or [])
            + ["Marked not applicable with justification"],
            "evaluation_rationale": appl.get("justification") or "not_applicable",
            "applicability": appl,
            "assessment_context": {"assessment_id": ctx.get("assessment_id")},
        }

    manual = [f for f in related if str(f.check_id).startswith("manual.")]
    if manual:
        m = manual[0]
        return {
            "ok": True,
            "control_id": control_id,
            "control_result": m.status.value,
            "automation_classification": level,
            "mapping_confidence": conf,
            "evidence_references": [m.check_id],
            "confidence": conf,
            "limitations": list(ctrl.get("limitations") or []),
            "evaluation_rationale": "manual_result",
            "applicability": appl,
            "assessment_context": {"assessment_id": ctx.get("assessment_id")},
        }

    if level == AUTOMATION_UNSUPPORTED:
        return {
            "ok": True,
            "control_id": control_id,
            "control_result": Status.MANUAL.value,
            "automation_classification": level,
            "mapping_confidence": conf,
            "evidence_references": [f.check_id for f in related],
            "confidence": conf,
            "limitations": list(ctrl.get("limitations") or []),
            "evaluation_rationale": "UNSUPPORTED automation cannot Pass or Fail",
            "applicability": appl,
            "assessment_context": {"assessment_id": ctx.get("assessment_id")},
        }

    if level == AUTOMATION_MANUAL and not related:
        return {
            "ok": True,
            "control_id": control_id,
            "control_result": Status.MANUAL.value,
            "automation_classification": level,
            "mapping_confidence": conf,
            "evidence_references": [],
            "confidence": conf,
            "limitations": list(ctrl.get("limitations") or []),
            "evaluation_rationale": "no automated evidence; manual procedure required",
            "applicability": appl,
            "assessment_context": {"assessment_id": ctx.get("assessment_id")},
        }

    probes = _probe_dicts(related, ctrl)
    if not probes:
        return {
            "ok": True,
            "control_id": control_id,
            "control_result": Status.MANUAL.value,
            "automation_classification": level,
            "mapping_confidence": conf,
            "evidence_references": [],
            "confidence": conf,
            "limitations": list(ctrl.get("limitations") or [])
            + ["Missing evidence must never be interpreted as Pass"],
            "evaluation_rationale": "absent_check_is_not_pass",
            "applicability": appl,
            "assessment_context": {"assessment_id": ctx.get("assessment_id")},
        }

    # PARTIAL/INDIRECT never independently Pass unless sufficient_evidence explicitly set
    sufficient = bool(ctx.get("sufficient_evidence")) and level == AUTOMATION_PARTIAL
    if level == AUTOMATION_AUTOMATED and conf == "DIRECT":
        mapping_meta = {"confidence": "DIRECT", "sufficient_evidence": False}
    elif conf == "PARTIAL":
        mapping_meta = {"confidence": "PARTIAL", "sufficient_evidence": sufficient}
    elif conf == "INDIRECT":
        mapping_meta = {"confidence": "INDIRECT", "sufficient_evidence": False}
    else:
        mapping_meta = {"confidence": conf, "sufficient_evidence": False}

    rolled = evaluate_control_status(probes, mapping_meta)
    return {
        "ok": True,
        "control_id": control_id,
        "control_result": rolled.get("status"),
        "automation_classification": level,
        "mapping_confidence": rolled.get("mapping_confidence") or conf,
        "evidence_references": rolled.get("contributing_probes") or [f.check_id for f in related],
        "confidence": rolled.get("mapping_confidence") or conf,
        "limitations": list(ctrl.get("limitations") or []),
        "evaluation_rationale": rolled.get("reason") or "evaluated",
        "pass_eligible": rolled.get("pass_eligible"),
        "applicability": appl,
        "assessment_context": {"assessment_id": ctx.get("assessment_id")},
        "engine_detail": rolled,
    }


def evaluate_all_controls(
    findings: list[Finding],
    *,
    assessment_id: str | None = None,
    applicability_by_control: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    from security_coach.core.control_intelligence import all_controls

    appl_map = applicability_by_control or {}
    rows = []
    for ctrl in all_controls():
        cid = ctrl["control_id"]
        rows.append(
            evaluate_control(
                cid,
                findings=findings,
                assessment_context={"assessment_id": assessment_id},
                applicability=appl_map.get(cid),
            )
        )
    by_result: dict[str, int] = {}
    for r in rows:
        st = str(r.get("control_result") or "Manual")
        by_result[st] = by_result.get(st, 0) + 1
    return {
        "ok": True,
        "assessment_id": assessment_id,
        "total": len(rows),
        "by_result": by_result,
        "controls": rows,
        "note": "Assessment badge/status is separate from per-control results.",
    }
