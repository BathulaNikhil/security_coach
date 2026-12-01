"""Shared assessment lifecycle used by CLI / MCP / dynamic / static paths."""

from __future__ import annotations

from typing import Any, Callable

from ..models import Assessment, Finding
from ..result_policy import mapping_confidence_for
from .evidence import EvidenceRecord, validate_evidence
from .findings import CanonicalFinding
from .lifecycle import AssessmentPhase, AssessmentRecord


def _source_engine(assessment: Assessment) -> str:
    kind = (assessment.meta or {}).get("kind") or "url"
    engine = (assessment.meta or {}).get("engine") or "dynamic"
    if kind == "project" or engine == "combined":
        return "combined"
    if kind == "repo" or engine == "static":
        return "static"
    return "dynamic"


def findings_to_canonical(assessment: Assessment) -> list[CanonicalFinding]:
    engine = _source_engine(assessment)
    out: list[CanonicalFinding] = []
    for f in assessment.findings:
        conf = mapping_confidence_for(f.check_id)
        out.append(
            CanonicalFinding.from_legacy_finding(
                f, source_engine=engine, confidence=conf
            )
        )
    return out


def collect_evidence_from_findings(
    assessment_id: str,
    findings: list[Finding],
    canonical: list[CanonicalFinding],
) -> list[EvidenceRecord]:
    records: list[EvidenceRecord] = []
    for legacy, canon in zip(findings, canonical):
        content_parts = []
        if legacy.detail:
            content_parts.append(str(legacy.detail))
        if legacy.evidence:
            content_parts.append(str(legacy.evidence))
        if not content_parts:
            continue
        try:
            ev = EvidenceRecord.create(
                assessment_id=assessment_id,
                association=canon.finding_id,
                source=canon.source_engine,
                evidence_type="probe_result",
                content="\n".join(content_parts),
                meta={"rule_id": canon.rule_id, "status": canon.status},
            )
        except ValueError:
            continue
        if validate_evidence(ev):
            continue
        canon.evidence_ids.append(ev.evidence_id)
        records.append(ev)
    return records


def attach_lifecycle_meta(
    record: AssessmentRecord,
    assessment: Assessment,
    canonical: list[CanonicalFinding],
    evidence: list[EvidenceRecord],
) -> None:
    assessment.meta = assessment.meta or {}
    assessment.meta["lifecycle"] = {
        "assessment_id": record.id,
        "project_id": record.project_id,
        "phase": record.phase.value,
        "engine_version": record.engine_version,
        "catalog_version": record.catalog_version,
    }
    assessment.meta["assessment_complete"] = record.phase.value == AssessmentPhase.COMPLETED.value
    assessment.meta["canonical_findings"] = [c.to_dict() for c in canonical]
    assessment.meta["evidence_records"] = [e.to_dict() for e in evidence]
    assessment.meta["lifecycle_record"] = record.to_dict()


def run_lifecycle(
    *,
    project_id: str,
    mode: str,
    target_metadata: dict[str, Any],
    scope: dict[str, Any] | None = None,
    execute: Callable[[AssessmentRecord], Assessment],
    persist: bool = False,
    db_path: str | None = None,
) -> tuple[AssessmentRecord, Assessment, list[CanonicalFinding], list[EvidenceRecord]]:
    """
    Drive CREATED → … → COMPLETED (or FAILED / PARTIALLY_COMPLETED).

    ``execute`` runs probes/static and returns a legacy Assessment.
    """
    record = AssessmentRecord.create(
        project_id=project_id,
        mode=mode,
        target_metadata=target_metadata,
        scope=scope or {},
    )
    try:
        record.transition(AssessmentPhase.VALIDATING, reason="scope_and_inputs")
        record.transition(AssessmentPhase.RUNNING, reason="execute_engines")
        assessment = execute(record)
        record.legacy_assessment_id = assessment.id

        record.transition(AssessmentPhase.EVIDENCE_COLLECTION, reason="structure_evidence")
        canonical = findings_to_canonical(assessment)
        evidence = collect_evidence_from_findings(
            record.id, assessment.findings, canonical
        )
        record.execution_summary["evidence_count"] = len(evidence)
        record.execution_summary["finding_count"] = len(canonical)

        record.transition(AssessmentPhase.EVALUATING, reason="coverage_and_policy")
        summary = (assessment.to_dict() or {}).get("summary") or {}
        errors = int(summary.get("error") or 0)
        record.result_summary = {
            "legacy_summary": summary,
            "secured": (assessment.meta or {}).get("secured"),
            "canonical_findings": len(canonical),
            "evidence": len(evidence),
        }

        partial = bool((assessment.meta or {}).get("partial")) or (
            errors > 0 and int(summary.get("total") or 0) > errors
        )
        if partial:
            record.transition(
                AssessmentPhase.PARTIALLY_COMPLETED, reason="partial_results"
            )
        else:
            record.transition(AssessmentPhase.COMPLETED, reason="ok")

        attach_lifecycle_meta(record, assessment, canonical, evidence)

        # Refresh Secured with completeness + evidence freshness
        from ..secured import refresh_assessment_meta

        refresh_assessment_meta(assessment)
        record.result_summary["secured"] = (assessment.meta or {}).get("secured")

        if persist:
            from ..storage.repository import Persistence

            with Persistence(path=db_path) as db:
                if not db.get_project(record.project_id):
                    db.create_project(name=record.project_id, project_id=record.project_id)
                db.save_assessment_record(record)
                db.save_findings(record.id, canonical)
                db.save_evidence_many(evidence)

        return record, assessment, canonical, evidence
    except Exception as exc:
        try:
            record.transition(AssessmentPhase.FAILED, reason=str(exc)[:200])
        except ValueError:
            record.phase = AssessmentPhase.FAILED
            record.execution_summary["fatal"] = str(exc)[:200]
        raise
