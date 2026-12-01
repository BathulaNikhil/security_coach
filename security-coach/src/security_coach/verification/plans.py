"""Verification plan generation per finding (Phase 7)."""

from __future__ import annotations

from typing import Any

from security_coach.models import Finding
from security_coach.remediate import remediation_for
from security_coach.verification.limits import MAX_PLAN_STEPS


def _engine_for(finding: Finding) -> str:
    ev = finding.evidence if isinstance(finding.evidence, dict) else {}
    eng = ev.get("engine")
    if eng:
        return str(eng)
    if str(finding.check_id).startswith("manual."):
        return "manual"
    if str(finding.check_id).startswith("static."):
        return "static"
    return "dynamic"


def _method_for(engine: str) -> str:
    return {
        "dynamic": "dynamic_recheck",
        "static": "static_reinspect",
        "manual": "manual_review",
    }.get(engine, "combined_recheck")


def build_verification_plan(
    finding: Finding,
    *,
    assessment_id: str,
    target_url: str = "",
    repo_path: str | None = None,
    profile: str = "comprehensive",
) -> dict[str, Any]:
    engine = _engine_for(finding)
    method = _method_for(engine)
    rem = remediation_for(finding.check_id) or {}
    ev = finding.evidence if isinstance(finding.evidence, dict) else {}
    controls = [
        *[f"checklist.{c}" for c in (finding.checklist_ids or [])],
        *[f"wstg.{w}" for w in (finding.wstg_ids or [])],
    ]
    steps = [
        "Confirm authorized scope for this verification run",
        "Collect fresh evidence with the required engine only",
        "Compare fresh evidence to original using fingerprints/locus",
        "Decide FIXED / STILL_PRESENT / BLOCKED / INCONCLUSIVE — never invent Pass",
    ]
    if engine == "manual":
        steps = [
            "Reviewer follows structured manual procedure",
            "Submit PASS only with adequate evidence",
            "N/A requires justification + reviewer identity",
        ]

    return {
        "ok": True,
        "finding_id": finding.check_id,
        "original_assessment_id": assessment_id,
        "affected_control_ids": controls[:20],
        "original_evidence_references": {
            "fingerprint": ev.get("fingerprint"),
            "path": ev.get("path") or ev.get("file_path"),
            "endpoint": ev.get("url") or ev.get("endpoint"),
            "keys": sorted(ev.keys())[:MAX_PLAN_STEPS],
        },
        "remediation_reference": finding.remediation_id or rem.get("title") or finding.check_id,
        "verification_method": method,
        "required_engine": engine,
        "required_scope": {
            "target_url": target_url or None,
            "repository_path": repo_path or (ev.get("repo_path")),
            "profile": profile,
            "check_ids": [finding.check_id] if engine != "manual" else [],
        },
        "expected_secure_behavior": (
            rem.get("secure_pattern")
            or finding.remediation
            or "Control enforced with verifiable evidence; finding no longer Fail"
        ),
        "expected_insecure_behavior": (
            "Original weakness still observable via the same check/fingerprint family"
        ),
        "preconditions": [
            "Valid authorization for the target/repo",
            "Same or disclosed scope/profile vs original assessment",
            "Non-destructive checks only",
        ],
        "evidence_requirements": [
            "Fresh timestamped observation",
            "Fingerprint or locus match attempt",
            "Engine provenance recorded",
        ],
        "verification_steps": steps[:MAX_PLAN_STEPS],
        "verification_limitations": [
            "Missing finding ≠ FIXED unless the check ran successfully",
            "File deletion alone does not prove remediation",
            "Authorization is not perpetual — confirm for this run",
            "Line-number drift must not create false regressions",
        ],
        "original_status": finding.status.value,
        "original_severity": finding.severity.value,
    }
