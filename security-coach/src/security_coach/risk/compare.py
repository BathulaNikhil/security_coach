"""Compare risk snapshots across assessments (Phase 6)."""

from __future__ import annotations

from typing import Any

from security_coach.core.comparison import compare_assessments as core_compare
from security_coach.risk.scoring import SCORING_MODEL_VERSION


def compare_risk_snapshots(
    old_snap: dict[str, Any],
    new_snap: dict[str, Any],
    *,
    old_assessment: dict[str, Any] | None = None,
    new_assessment: dict[str, Any] | None = None,
) -> dict[str, Any]:
    old_model = str((old_snap or {}).get("scoring_model_version") or "")
    new_model = str((new_snap or {}).get("scoring_model_version") or SCORING_MODEL_VERSION)
    model_mismatch = bool(old_model and new_model and old_model != new_model)

    old_scores = {
        r["finding_id"]: r
        for r in (old_snap.get("finding_risks") or [])
        if isinstance(r, dict) and r.get("finding_id")
    }
    new_scores = {
        r["finding_id"]: r
        for r in (new_snap.get("finding_risks") or [])
        if isinstance(r, dict) and r.get("finding_id")
    }

    all_ids = sorted(set(old_scores) | set(new_scores))
    score_changes = []
    confidence_changes = []
    for fid in all_ids:
        o, n = old_scores.get(fid), new_scores.get(fid)
        if o and n:
            if o.get("final_score") != n.get("final_score"):
                score_changes.append(
                    {
                        "finding_id": fid,
                        "from": o.get("final_score"),
                        "to": n.get("final_score"),
                        "comparable": not model_mismatch,
                    }
                )
            if o.get("confidence") != n.get("confidence"):
                confidence_changes.append(
                    {
                        "finding_id": fid,
                        "from": o.get("confidence"),
                        "to": n.get("confidence"),
                    }
                )

    old_corr = {c.get("correlation_id") for c in (old_snap.get("correlations") or []) if c.get("correlation_id")}
    new_corr = {c.get("correlation_id") for c in (new_snap.get("correlations") or []) if c.get("correlation_id")}
    # Correlation ids are UUIDs per run — compare by relationship signature instead
    def sig(c: dict[str, Any]) -> str:
        ids = tuple(sorted(c.get("finding_ids") or []))
        return f"{c.get('relationship_type')}:{ids}"

    old_sigs = {sig(c) for c in (old_snap.get("correlations") or [])}
    new_sigs = {sig(c) for c in (new_snap.get("correlations") or [])}

    old_paths = {
        (p.get("classification"), tuple(sorted(p.get("related_finding_ids") or [])))
        for p in (old_snap.get("attack_paths") or [])
    }
    new_paths = {
        (p.get("classification"), tuple(sorted(p.get("related_finding_ids") or [])))
        for p in (new_snap.get("attack_paths") or [])
    }

    finding_cmp = None
    if old_assessment and new_assessment:
        finding_cmp = core_compare(old_assessment, new_assessment)

    return {
        "ok": True,
        "scoring_model_old": old_model or None,
        "scoring_model_new": new_model,
        "model_mismatch": model_mismatch,
        "model_mismatch_warning": (
            "Scoring model versions differ — do not treat numeric score deltas as absolute"
            if model_mismatch
            else None
        ),
        "score_changes": score_changes[:200],
        "confidence_changes": confidence_changes[:200],
        "new_correlations": sorted(new_sigs - old_sigs)[:100],
        "removed_correlations": sorted(old_sigs - new_sigs)[:100],
        "new_attack_paths": [
            {"classification": c, "finding_ids": list(ids)}
            for (c, ids) in sorted(new_paths - old_paths)
        ][:50],
        "resolved_attack_paths": [
            {"classification": c, "finding_ids": list(ids)}
            for (c, ids) in sorted(old_paths - new_paths)
        ][:50],
        "finding_comparison": finding_cmp,
        "overview_delta": {
            "old_summary": (old_snap or {}).get("summary"),
            "new_summary": (new_snap or {}).get("summary"),
        },
        "note": (
            "Disappearing findings are not auto-resolved when checks were skipped, blocked, "
            "or profile/scope changed — see finding_comparison.absent_not_resolved"
        ),
    }
