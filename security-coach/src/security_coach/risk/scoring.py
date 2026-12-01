"""Explainable multi-dimension risk scoring — model risk-v1.

Dimensions stay separate; a bounded 0–100 composite is documented, not opaque.
Does not invent environmental/business data.
"""

from __future__ import annotations

from typing import Any

from security_coach.models import Finding, Severity, Status

SCORING_MODEL_VERSION = "risk-v1"

# A — technical severity (0–100)
_SEVERITY_SCORE = {
    Severity.INFO: 10,
    Severity.LOW: 25,
    Severity.MEDIUM: 50,
    Severity.HIGH: 75,
    Severity.CRITICAL: 95,
}

# Confidence multipliers applied only to composite (never inflate beyond evidence)
_CONF_FACTOR = {
    "HIGH": 1.0,
    "MEDIUM": 0.85,
    "LOW": 0.65,
    "INSUFFICIENT": 0.35,
}

# Status gates: Pass/N/A are not open risk; Blocked/Error/Manual capped
_STATUS_CAP = {
    Status.PASS: 0,
    Status.NA: 0,
    Status.MANUAL: 55,
    Status.BLOCKED: 40,
    Status.ERROR: 35,
    Status.FAIL: 100,
}


def technical_severity_score(finding: Finding) -> dict[str, Any]:
    raw = _SEVERITY_SCORE.get(finding.severity, 50)
    return {
        "dimension": "A_technical_severity",
        "score": raw,
        "severity": finding.severity.value,
        "rationale": f"Mapped severity '{finding.severity.value}' → {raw}/100",
    }


def environmental_risk(finding: Finding, *, env: dict[str, Any] | None = None) -> dict[str, Any]:
    """C — environmental. Unknown unless explicitly supplied (never invent)."""
    env = env or {}
    missing: list[str] = []
    factors: list[str] = []
    score: int | None = None

    criticality = env.get("asset_criticality") or env.get("business_impact")
    if criticality is None:
        missing.append("asset_criticality")
        missing.append("business_impact")
    else:
        factors.append(f"supplied_criticality={criticality}")
        # Only accept bounded 0–100 or known labels
        labels = {"critical": 90, "high": 70, "medium": 45, "low": 20, "info": 10}
        if isinstance(criticality, (int, float)):
            score = max(0, min(100, int(criticality)))
        else:
            score = labels.get(str(criticality).lower())

    exposure = env.get("exposure")  # e.g. internet-facing
    if exposure is None:
        # Infer only from evidence that explicitly states exposure
        ev = finding.evidence or {}
        if isinstance(ev, dict) and ev.get("exposure"):
            exposure = ev.get("exposure")
            factors.append(f"evidence.exposure={exposure}")
        else:
            missing.append("exposure")

    if score is None:
        return {
            "dimension": "C_environmental_risk",
            "score": None,
            "status": "unknown",
            "contributing_factors": factors,
            "missing_information": missing,
            "rationale": "Environmental risk unknown — not assigned an arbitrary value",
        }
    return {
        "dimension": "C_environmental_risk",
        "score": score,
        "status": "known",
        "contributing_factors": factors,
        "missing_information": missing,
        "rationale": "Environmental score from supplied assessment context only",
    }


def score_finding(
    finding: Finding,
    *,
    confidence: dict[str, Any],
    env: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Produce explainable score package.

    Composite (0–100) = technical_severity * conf_factor, capped by status.
    Environmental dimension reported separately and NOT silently folded in when unknown.
    """
    tech = technical_severity_score(finding)
    envi = environmental_risk(finding, env=env)
    conf_label = str(confidence.get("level") or "INSUFFICIENT")
    conf_factor = _CONF_FACTOR.get(conf_label, 0.35)

    status_cap = _STATUS_CAP.get(finding.status, 50)
    base = float(tech["score"]) * conf_factor
    composite = int(round(min(base, float(status_cap))))

    # Low confidence never presented as confirmed critical
    review_required = conf_label in ("LOW", "INSUFFICIENT") and finding.status == Status.FAIL

    factors = [
        f"technical={tech['score']}",
        f"confidence={conf_label}×{conf_factor}",
        f"status_cap={status_cap} ({finding.status.value})",
    ]
    missing = list(envi.get("missing_information") or [])
    if envi.get("status") == "unknown":
        factors.append("environmental=unknown (excluded from composite)")

    return {
        "model_version": SCORING_MODEL_VERSION,
        "finding_id": finding.check_id,
        "final_score": composite,
        "severity": finding.severity.value,
        "status": finding.status.value,
        "confidence": conf_label,
        "dimensions": {
            "A_technical_severity": tech,
            "B_evidence_confidence": {
                "dimension": "B_evidence_confidence",
                "level": conf_label,
                "factor": conf_factor,
                "detail": confidence,
            },
            "C_environmental_risk": envi,
            "D_remediation_priority": {
                "dimension": "D_remediation_priority",
                "note": "Assigned by prioritization service; not embedded in composite",
            },
        },
        "contributing_factors": factors,
        "missing_information": missing,
        "review_required": review_required,
        "scoring_rationale": (
            f"risk-v1: min(severity×confidence, status_cap) = "
            f"min({tech['score']}×{conf_factor}, {status_cap}) → {composite}. "
            "Environmental unknown values are never invented."
        ),
    }
