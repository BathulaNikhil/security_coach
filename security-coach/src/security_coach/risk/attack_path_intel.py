"""Defensive attack-path relationship analysis (Phase 6).

Never executes exploits. Never claims CONFIRMED without complete evidence.
Reuses narrative templates from attack_paths.py for remediation wording.
"""

from __future__ import annotations

from typing import Any
from uuid import uuid4

from security_coach.attack_paths import explain_finding
from security_coach.models import Finding, Status
from security_coach.risk.correlation import (
    REL_POTENTIAL_CHAIN,
    REL_SAME_ENDPOINT,
    REL_SAME_FILE,
    REL_SUPPORTING_EVIDENCE,
)
from security_coach.risk.limits import MAX_ATTACK_PATH_DEPTH, MAX_ATTACK_PATHS

CONFIRMED = "CONFIRMED_RELATIONSHIP"
SUPPORTED = "SUPPORTED_POTENTIAL_PATH"
HYPOTHETICAL = "HYPOTHETICAL_PATH"
INSUFFICIENT = "INSUFFICIENT_EVIDENCE"


def _finding_map(findings: list[Finding]) -> dict[str, Finding]:
    return {f.check_id: f for f in findings}


def build_attack_paths(
    findings: list[Finding],
    correlations: list[dict[str, Any]],
) -> dict[str, Any]:
    paths: list[dict[str, Any]] = []
    fmap = _finding_map(findings)

    # Only Fail/Manual/Blocked participate as open weaknesses
    open_ids = {
        f.check_id
        for f in findings
        if f.status in (Status.FAIL, Status.MANUAL, Status.BLOCKED, Status.ERROR)
    }

    for corr in correlations:
        if len(paths) >= MAX_ATTACK_PATHS:
            break
        rel = corr.get("relationship_type")
        ids = [i for i in (corr.get("finding_ids") or []) if i in open_ids]
        if len(ids) < 2:
            continue

        # Depth bound: we only emit 2-node paths here (depth 1 edge); no unbounded BFS
        if MAX_ATTACK_PATH_DEPTH < 1:
            continue

        members = [fmap[i] for i in ids if i in fmap]
        if len(members) < 2:
            continue

        evidence_ok = bool(corr.get("evidence_references"))
        conf = str(corr.get("confidence") or "LOW")

        if rel in (REL_SAME_FILE, REL_SAME_ENDPOINT, REL_SUPPORTING_EVIDENCE) and evidence_ok and conf in (
            "HIGH",
            "MEDIUM",
        ):
            # Still not a confirmed *exploit* path — confirmed relationship between findings only
            classification = CONFIRMED if conf == "HIGH" and evidence_ok else SUPPORTED
            unverified = [
                "Does not prove exploitability end-to-end",
                "Compensating controls not automatically verified",
            ]
        elif rel == REL_POTENTIAL_CHAIN:
            classification = HYPOTHETICAL if evidence_ok else INSUFFICIENT
            unverified = [
                "Chain pattern is heuristic",
                "Dataflow/authz preconditions not proven",
            ]
        else:
            classification = INSUFFICIENT
            unverified = ["Insufficient evidence to support a defensive attack-path narrative"]

        # Never upgrade to CONFIRMED for POTENTIAL_CHAIN
        if rel == REL_POTENTIAL_CHAIN and classification == CONFIRMED:
            classification = HYPOTHETICAL

        narratives = []
        for m in members[:3]:
            narratives.append(explain_finding(m))

        rem_order = sorted(
            members,
            key=lambda f: {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(
                f.severity.value, 5
            ),
        )

        paths.append(
            {
                "path_id": str(uuid4()),
                "classification": classification,
                "related_finding_ids": ids,
                "relationship_sequence": ids,
                "relationship_type": rel,
                "preconditions": [
                    "Authorized assessment scope",
                    "Findings remain open (Fail/Manual/Blocked/Error)",
                ],
                "evidence_supporting_relationships": corr.get("evidence_references") or [],
                "confidence": conf,
                "potential_impact": (
                    narratives[0].get("impact")
                    if narratives
                    else "Impact depends on reachable trust boundaries — not asserted as exploited"
                ),
                "unverified_assumptions": unverified,
                "defensive_explanation": (
                    corr.get("explanation")
                    or "Related weaknesses may increase combined risk if preconditions hold"
                ),
                "recommended_remediation_order": [f.check_id for f in rem_order],
                "verification_requirements": [
                    n.get("verify") for n in narratives if n.get("verify")
                ][:5],
                "correlation_id": corr.get("correlation_id"),
            }
        )

    # Single-finding narrative paths are NOT multi-hop attack paths — omit unless insufficient
    return {
        "ok": True,
        "attack_path_count": len(paths),
        "paths": paths,
        "by_classification": _count_class(paths),
        "limits": {
            "max_paths": MAX_ATTACK_PATHS,
            "max_depth": MAX_ATTACK_PATH_DEPTH,
            "note": "No graph expansion beyond pairwise correlations; no exploit execution",
        },
    }


def _count_class(paths: list[dict[str, Any]]) -> dict[str, int]:
    out: dict[str, int] = {}
    for p in paths:
        c = str(p.get("classification"))
        out[c] = out.get(c, 0) + 1
    return out
