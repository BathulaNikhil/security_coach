"""Finding confidence — separate from severity (Phase 6)."""

from __future__ import annotations

from typing import Any

from security_coach.catalog import load_check_map
from security_coach.core.control_evaluator import evidence_is_stale
from security_coach.models import Finding, Status

CONF_HIGH = "HIGH"
CONF_MEDIUM = "MEDIUM"
CONF_LOW = "LOW"
CONF_INSUFFICIENT = "INSUFFICIENT"


def _mapping_confidence(check_id: str) -> str:
    raw = load_check_map()
    checks = raw.get("checks") if isinstance(raw, dict) else {}
    if not isinstance(checks, dict):
        return "PARTIAL"
    meta = checks.get(check_id) or {}
    # static rules often embed mapping in evidence
    return str(meta.get("confidence") or "PARTIAL").upper()


def _has_evidence(finding: Finding) -> bool:
    if finding.evidence:
        return True
    return bool((finding.detail or "").strip() or (finding.affected or "").strip())


def _collected_at(finding: Finding) -> str | None:
    ev = finding.evidence or {}
    if not isinstance(ev, dict):
        return None
    if ev.get("collected_at"):
        return str(ev["collected_at"])
    ms = ev.get("manual_submission") if isinstance(ev.get("manual_submission"), dict) else {}
    return str(ms["at"]) if ms.get("at") else None


def evaluate_confidence(finding: Finding) -> dict[str, Any]:
    """
    Classify finding confidence without conflating severity.

    Heuristic / indirect observations never auto-promote to HIGH.
    """
    factors: list[str] = []
    penalties: list[str] = []
    score = 50  # start medium band

    if not _has_evidence(finding):
        return {
            "level": CONF_INSUFFICIENT,
            "score": 0,
            "factors": ["missing_evidence"],
            "penalties": ["no evidence"],
            "rationale": "Missing evidence must not increase confidence",
            "mapping_confidence": _mapping_confidence(finding.check_id),
        }

    factors.append("evidence_present")

    map_conf = _mapping_confidence(finding.check_id)
    ev = finding.evidence if isinstance(finding.evidence, dict) else {}
    # Static rule mapping confidence if present
    if ev.get("mapping_confidence"):
        map_conf = str(ev.get("mapping_confidence")).upper()
    factors.append(f"mapping={map_conf}")

    if map_conf == "DIRECT":
        score += 25
    elif map_conf == "PARTIAL":
        score += 5
        penalties.append("partial_mapping")
    elif map_conf == "INDIRECT":
        score -= 20
        penalties.append("indirect_mapping")
    elif map_conf == "UNSUPPORTED":
        score -= 30
        penalties.append("unsupported_mapping")

    # Heuristic static findings: medium confidence ceiling unless manually verified
    engine = str(ev.get("engine") or "")
    if finding.check_id.startswith("static.") or engine == "static":
        factors.append("static_heuristic")
        score = min(score, 70)  # cannot be HIGH from heuristic alone
        penalties.append("heuristic_observation_not_auto_high")

    # Manual reviewer confirmation
    ms = ev.get("manual_submission") if isinstance(ev.get("manual_submission"), dict) else {}
    workflow = str(ev.get("workflow_state") or "")
    if ms.get("by") or workflow == "VERIFIED":
        factors.append("manual_reviewer_provenance")
        score += 20
        if workflow == "VERIFIED":
            factors.append("verified_workflow")
            score += 10

    # Freshness
    if evidence_is_stale(_collected_at(finding)):
        penalties.append("stale_evidence")
        score -= 25

    # Contradictory: Pass signal mixed with Fail on same check unlikely; look for flag
    if ev.get("contradictory") or ev.get("contradiction"):
        penalties.append("contradictory_evidence")
        score -= 30

    # FP indicators
    if ev.get("false_positive_likely") or ev.get("fp_indicator"):
        penalties.append("false_positive_indicator")
        score -= 20

    # Status nuances
    if finding.status in (Status.BLOCKED, Status.ERROR):
        penalties.append(f"status_{finding.status.value}")
        score -= 15
    if finding.status == Status.MANUAL and not ms:
        penalties.append("awaiting_manual")
        score -= 10

    score = max(0, min(100, score))

    if score >= 80 and "heuristic_observation_not_auto_high" not in penalties:
        level = CONF_HIGH
    elif score >= 80 and "heuristic_observation_not_auto_high" in penalties:
        level = CONF_MEDIUM  # hard ceiling for heuristics
        penalties.append("capped_below_high_for_heuristic")
    elif score >= 55:
        level = CONF_MEDIUM
    elif score >= 30:
        level = CONF_LOW
    else:
        level = CONF_INSUFFICIENT

    # Indirect never "confirmed control failure" at HIGH
    if map_conf == "INDIRECT" and level == CONF_HIGH:
        level = CONF_MEDIUM
        penalties.append("indirect_cannot_be_high")

    return {
        "level": level,
        "score": score,
        "factors": factors,
        "penalties": penalties,
        "rationale": (
            f"Confidence {level} from evidence quality, mapping={map_conf}, "
            f"penalties={penalties or ['none']}"
        ),
        "mapping_confidence": map_conf,
        "reviewer": ms.get("by") or ev.get("reviewer"),
    }
