"""Risk intelligence orchestration — consumes assessments only (Phase 6)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from security_coach.models import Assessment, Finding
from security_coach.risk.attack_path_intel import build_attack_paths
from security_coach.risk.confidence import evaluate_confidence
from security_coach.risk.correlation import correlate_findings
from security_coach.risk.duplicates import detect_duplicates
from security_coach.risk.limits import MAX_FINDINGS_PROCESSED, MAX_REPORT_FINDINGS
from security_coach.risk.prioritization import prioritize
from security_coach.risk.scoring import SCORING_MODEL_VERSION, score_finding
from security_coach.store import get_assessment, save_assessment


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def build_risk_intelligence(
    assessment: Assessment,
    *,
    env: dict[str, Any] | None = None,
    persist: bool = True,
    offset: int = 0,
    limit: int = 50,
) -> dict[str, Any]:
    """
    Full risk intelligence snapshot for an assessment.
    Deterministic given findings + env; does not scan or execute code.
    """
    findings = list(assessment.findings or [])[:MAX_FINDINGS_PROCESSED]
    truncated = len(assessment.findings or []) > len(findings)

    confidences: dict[str, dict[str, Any]] = {}
    finding_risks: list[dict[str, Any]] = []
    score_by_id: dict[str, dict[str, Any]] = {}

    for f in findings:
        conf = evaluate_confidence(f)
        confidences[f.check_id] = conf
        scored = score_finding(f, confidence=conf, env=env)
        score_by_id[f.check_id] = scored
        finding_risks.append(scored)

    corr = correlate_findings(findings)
    dups = detect_duplicates(findings)
    paths = build_attack_paths(findings, corr.get("correlations") or [])

    path_index: dict[str, list[str]] = {}
    for p in paths.get("paths") or []:
        pid = p.get("path_id")
        for fid in p.get("related_finding_ids") or []:
            path_index.setdefault(str(fid), []).append(str(pid))

    prio = prioritize(findings, score_by_id, attack_path_ids=path_index)

    # Paginate finding risks for response compactness
    off = max(0, int(offset))
    lim = max(1, min(int(limit), MAX_REPORT_FINDINGS))
    page = finding_risks[off : off + lim]

    summary = {
        "finding_count_processed": len(findings),
        "truncated": truncated,
        "avg_score": round(
            sum(int(r["final_score"]) for r in finding_risks) / max(1, len(finding_risks)), 2
        ),
        "open_fail_count": sum(1 for f in findings if f.status.value == "Fail"),
        "review_required_scores": sum(1 for r in finding_risks if r.get("review_required")),
        "correlation_count": corr.get("correlation_count"),
        "duplicate_group_count": dups.get("duplicate_group_count"),
        "attack_path_count": paths.get("attack_path_count"),
        "attack_paths_by_class": paths.get("by_classification"),
        "priority_buckets": prio.get("by_priority"),
    }

    snapshot = {
        "ok": True,
        "success": True,
        "snapshot_id": str(uuid4()),
        "assessment_id": assessment.id,
        "created_at": _now(),
        "scoring_model_version": SCORING_MODEL_VERSION,
        "summary": summary,
        "finding_risks": page,
        "finding_risks_total": len(finding_risks),
        "offset": off,
        "limit": lim,
        "has_more": off + lim < len(finding_risks),
        "correlations": (corr.get("correlations") or [])[:100],
        "duplicate_groups": dups.get("groups") or [],
        "attack_paths": paths.get("paths") or [],
        "remediation_priorities": (prio.get("items") or [])[:100],
        "confidences": {k: confidences[k] for k in list(confidences)[:200]},
        "limits": {
            "max_findings": MAX_FINDINGS_PROCESSED,
            "truncated": truncated,
        },
        "limitations": [
            "Scores are explainable technical risk — not proof of real-world exploitability",
            "Environmental dimension stays unknown unless supplied",
            "Attack paths are defensive relationship analysis, not exploit chains",
            "Duplicate groups never delete originals",
        ],
    }

    # Store compact snapshot on assessment meta (full lists may be large — keep summary + ids)
    if persist:
        meta = assessment.meta or {}
        history = list(meta.get("risk_snapshots") or [])
        history.append(
            {
                "snapshot_id": snapshot["snapshot_id"],
                "created_at": snapshot["created_at"],
                "scoring_model_version": SCORING_MODEL_VERSION,
                "summary": summary,
            }
        )
        meta["risk_snapshots"] = history[-20:]
        meta["risk_intelligence"] = {
            "snapshot_id": snapshot["snapshot_id"],
            "scoring_model_version": SCORING_MODEL_VERSION,
            "summary": summary,
            "finding_risks": finding_risks[:MAX_REPORT_FINDINGS],
            "correlations": snapshot["correlations"],
            "duplicate_groups": snapshot["duplicate_groups"],
            "attack_paths": snapshot["attack_paths"],
            "remediation_priorities": snapshot["remediation_priorities"],
            "created_at": snapshot["created_at"],
        }
        assessment.meta = meta
        save_assessment(assessment)

    return snapshot


def explain_finding_risk(assessment_id: str, finding_id: str) -> dict[str, Any]:
    a = get_assessment(assessment_id)
    if not a:
        return {"ok": False, "success": False, "error": "not_found", "detail": assessment_id}
    finding = next((f for f in a.findings if f.check_id == finding_id), None)
    if not finding:
        return {"ok": False, "success": False, "error": "finding_not_found", "detail": finding_id}
    conf = evaluate_confidence(finding)
    scored = score_finding(finding, confidence=conf)
    return {
        "ok": True,
        "success": True,
        "assessment_id": assessment_id,
        "finding_id": finding_id,
        "confidence": conf,
        "risk": scored,
    }


def get_risk_slice(
    assessment_id: str,
    *,
    slice_name: str,
    offset: int = 0,
    limit: int = 50,
    rebuild: bool = False,
) -> dict[str, Any]:
    a = get_assessment(assessment_id)
    if not a:
        return {"ok": False, "success": False, "error": "not_found", "detail": assessment_id}

    intel = (a.meta or {}).get("risk_intelligence")
    if rebuild or not intel:
        snap = build_risk_intelligence(a, persist=True, offset=0, limit=MAX_REPORT_FINDINGS)
        intel = (a.meta or {}).get("risk_intelligence") or snap

    key_map = {
        "overview": None,
        "findings": "finding_risks",
        "correlations": "correlations",
        "duplicates": "duplicate_groups",
        "attack_paths": "attack_paths",
        "fix_priority": "remediation_priorities",
        "priorities": "remediation_priorities",
    }
    if slice_name == "overview":
        return {
            "ok": True,
            "success": True,
            "assessment_id": assessment_id,
            "scoring_model_version": intel.get("scoring_model_version"),
            "summary": intel.get("summary"),
            "snapshot_id": intel.get("snapshot_id"),
            "created_at": intel.get("created_at"),
            "limitations": [
                "Not a penetration test",
                "Environmental risk may be unknown",
            ],
        }

    key = key_map.get(slice_name)
    if not key:
        return {
            "ok": False,
            "success": False,
            "error": "unsupported_slice",
            "detail": slice_name,
        }
    rows = list(intel.get(key) or [])
    off = max(0, int(offset))
    lim = max(1, min(int(limit), MAX_REPORT_FINDINGS))
    page = rows[off : off + lim]
    return {
        "ok": True,
        "success": True,
        "assessment_id": assessment_id,
        "slice": slice_name,
        "items": page,
        "total": len(rows),
        "offset": off,
        "limit": lim,
        "has_more": off + lim < len(rows),
        "scoring_model_version": intel.get("scoring_model_version"),
    }
