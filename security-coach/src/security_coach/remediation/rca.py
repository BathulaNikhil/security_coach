"""Evidence-driven root-cause analysis — no invented application behavior."""

from __future__ import annotations

from typing import Any

from security_coach.core.evidence import redact_secrets
from security_coach.models import Assessment, Finding, Status
from security_coach.remediation.knowledge import investigation_checklist, knowledge_for
from security_coach.remediation.states import HIGH, INSUFFICIENT_EVIDENCE, LOW, MEDIUM


def _finding_id(f: Finding) -> str:
    return str(f.check_id)


def _source_from_evidence(ev: dict[str, Any]) -> dict[str, Any]:
    path = ev.get("path") or ev.get("rel_path")
    line = ev.get("line") or ev.get("line_start")
    snippet = ev.get("snippet_redacted") or ev.get("snippet")
    return {
        "path": path,
        "line": line,
        "snippet_redacted": redact_secrets(str(snippet)[:200]) if snippet else None,
        "confirmed_in_repo": False,  # set by caller when repo checked
    }


def analyze_root_cause(
    assessment: Assessment,
    finding: Finding,
    *,
    repo_path: str | None = None,
    source_confirmed: bool | None = None,
) -> dict[str, Any]:
    """Answer the Phase 19 RCA questions with honest confidence."""
    ev = finding.evidence if isinstance(finding.evidence, dict) else {}
    knowledge = knowledge_for(finding.check_id, stack=assessment.stack)
    source = _source_from_evidence(ev)
    gaps: list[str] = []

    observed = redact_secrets(finding.detail or finding.title or finding.check_id)[:400]
    control_ids = [f"checklist.{i}" for i in (finding.checklist_ids or [])] + list(
        finding.wstg_ids or []
    )
    family = knowledge["family"]

    has_source = bool(source.get("path"))
    if source_confirmed is None and repo_path and has_source:
        from pathlib import Path

        try:
            root = Path(repo_path).expanduser().resolve()
            candidate = (root / str(source["path"])).resolve()
            try:
                candidate.relative_to(root)
                source_confirmed = candidate.is_file()
            except ValueError:
                source_confirmed = False
        except OSError:
            source_confirmed = False
    if source_confirmed is not None:
        source["confirmed_in_repo"] = bool(source_confirmed)

    if finding.status not in {Status.FAIL, Status.MANUAL, Status.BLOCKED}:
        gaps.append("finding_not_actionable_status")

    if not ev:
        gaps.append("missing_evidence_object")

    dynamic_only = not has_source and not str(finding.check_id).startswith("static.")
    if dynamic_only:
        gaps.append("no_source_location_for_dynamic_finding")

    if has_source and source_confirmed is False:
        gaps.append("source_path_not_confirmed_in_repo")
        source["attribution"] = "unconfirmed"
    elif has_source and source_confirmed:
        source["attribution"] = "confirmed"
    elif has_source:
        source["attribution"] = "unconfirmed"
    else:
        source["attribution"] = "absent"

    # Confidence policy — never HIGH solely from narrative
    if gaps and "missing_evidence_object" in gaps:
        confidence = INSUFFICIENT_EVIDENCE
    elif has_source and source.get("attribution") == "confirmed" and finding.status == Status.FAIL:
        confidence = HIGH if family in {"injection", "static", "headers", "authn"} else MEDIUM
    elif finding.status == Status.FAIL and ev:
        confidence = MEDIUM if not dynamic_only else LOW
    elif finding.status == Status.MANUAL:
        confidence = LOW
    else:
        confidence = INSUFFICIENT_EVIDENCE

    can_propose = confidence in {HIGH, MEDIUM, LOW} and finding.status in {
        Status.FAIL,
        Status.MANUAL,
        Status.BLOCKED,
    }
    can_patch = (
        can_propose
        and source.get("attribution") == "confirmed"
        and knowledge.get("patch_mode_default") == "DETERMINISTIC"
    )

    replay_refs = []
    hist = (assessment.meta or {}).get("scenario_replay_history") or []
    for row in hist:
        if isinstance(row, dict) and row.get("check_id") == finding.check_id:
            replay_refs.append(
                {
                    "scenario_id": row.get("scenario_id"),
                    "replay_id": row.get("replay_id"),
                    "comparison": (row.get("comparison") or {}).get("outcome"),
                }
            )

    missing = list(gaps)
    if confidence == INSUFFICIENT_EVIDENCE:
        can_propose = False
        can_patch = False

    return {
        "finding_id": _finding_id(finding),
        "check_id": finding.check_id,
        "observed_behavior": observed,
        "control_ids": control_ids,
        "family": family,
        "evidence_keys": sorted(ev.keys()) if ev else [],
        "evidence_summary": {
            k: redact_secrets(str(ev.get(k))[:120])
            for k in (
                "fingerprint",
                "gate",
                "limitation",
                "confidence",
                "path",
                "line",
                "line_start",
                "http_status",
                "backend",
            )
            if k in ev
        },
        "likely_root_cause": (
            knowledge["catalog"].get("why")
            or knowledge["recommended_fix"]
            or "See catalog secure pattern; root cause not fully localized."
        ),
        "root_cause_in_available_source": bool(source.get("attribution") == "confirmed"),
        "source_location_reliable": bool(source.get("attribution") == "confirmed"),
        "source": source,
        "missing_information": missing,
        "can_propose_remediation": can_propose,
        "can_generate_patch": can_patch,
        "validation_approach": knowledge["regression_requirements"],
        "confidence": confidence,
        "confidence_rationale": (
            "HIGH requires confirmed source + Fail + strong family evidence; "
            "LLM output never elevates confidence alone"
        ),
        "investigation_checklist": investigation_checklist(finding.check_id, missing)
        if confidence == INSUFFICIENT_EVIDENCE or not can_patch
        else [],
        "scenario_replay_refs": replay_refs[-10:],
        "knowledge": knowledge,
    }
