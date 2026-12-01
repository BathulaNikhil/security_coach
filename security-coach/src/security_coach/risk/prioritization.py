"""Remediation prioritization — explainable buckets (Phase 6)."""

from __future__ import annotations

from typing import Any

from security_coach.models import Finding, Status
from security_coach.remediate import remediation_for

CRITICAL = "CRITICAL"
HIGH = "HIGH"
MEDIUM = "MEDIUM"
LOW = "LOW"
REVIEW_REQUIRED = "REVIEW_REQUIRED"


def prioritize(
    findings: list[Finding],
    scores: dict[str, dict[str, Any]],
    *,
    attack_path_ids: dict[str, list[str]] | None = None,
) -> dict[str, Any]:
    """
    Rank remediation work. Low-confidence findings → REVIEW_REQUIRED, not silent CRITICAL.
    """
    attack_path_ids = attack_path_ids or {}
    items: list[dict[str, Any]] = []

    for f in findings:
        if f.status in (Status.PASS, Status.NA):
            continue
        sc = scores.get(f.check_id) or {}
        conf = str(sc.get("confidence") or "INSUFFICIENT")
        final = int(sc.get("final_score") or 0)
        review = bool(sc.get("review_required")) or conf in ("LOW", "INSUFFICIENT")

        in_paths = attack_path_ids.get(f.check_id) or []
        rem = remediation_for(f.check_id) or {}

        if review and f.status == Status.FAIL:
            bucket = REVIEW_REQUIRED
            reason = "Open finding with insufficient/low confidence — do not treat as confirmed critical"
        elif f.status in (Status.BLOCKED, Status.ERROR, Status.MANUAL) and conf != "HIGH":
            bucket = REVIEW_REQUIRED
            reason = f"Status {f.status.value} requires review before priority elevation"
        elif final >= 85 or f.severity.value == "critical":
            bucket = CRITICAL
            reason = f"High composite score ({final}) or critical severity"
        elif final >= 65 or f.severity.value == "high":
            bucket = HIGH
            reason = f"Elevated score ({final}) or high severity"
        elif final >= 40 or f.severity.value == "medium":
            bucket = MEDIUM
            reason = f"Moderate score ({final})"
        else:
            bucket = LOW
            reason = f"Lower score ({final})"

        if in_paths and bucket != REVIEW_REQUIRED:
            reason += f"; involved in {len(in_paths)} attack-path candidate(s)"

        items.append(
            {
                "finding_id": f.check_id,
                "priority": bucket,
                "priority_rank": _rank(bucket, final),
                "reason": reason,
                "final_score": final,
                "confidence": conf,
                "severity": f.severity.value,
                "status": f.status.value,
                "related_controls": [
                    *[f"checklist.{c}" for c in (f.checklist_ids or [])],
                    *[f"wstg.{w}" for w in (f.wstg_ids or [])],
                ],
                "suggested_remediation": (
                    rem.get("secure_pattern")
                    or rem.get("title")
                    or f.remediation
                    or ""
                )[:500],
                "dependencies": [],
                "estimated_effort": None,  # never invent
                "verification_procedure": f.verification or rem.get("verify") or "",
                "attack_path_ids": in_paths,
            }
        )

    order = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, REVIEW_REQUIRED: 4}
    items.sort(key=lambda x: (order.get(x["priority"], 9), -int(x["final_score"]), x["finding_id"]))
    for i, row in enumerate(items, start=1):
        row["priority_rank"] = i

    by_bucket: dict[str, int] = {}
    for row in items:
        by_bucket[row["priority"]] = by_bucket.get(row["priority"], 0) + 1

    return {
        "ok": True,
        "items": items,
        "by_priority": by_bucket,
        "note": (
            "Estimated effort omitted unless reliable data exists. "
            "REVIEW_REQUIRED prevents low-confidence items from looking like confirmed critical vulns."
        ),
    }


def _rank(bucket: str, score: int) -> int:
    base = {CRITICAL: 0, HIGH: 100, MEDIUM: 200, LOW: 300, REVIEW_REQUIRED: 400}
    return base.get(bucket, 500) + (100 - score)
