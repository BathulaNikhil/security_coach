"""Phase 1 — shared lifecycle engine wrapping legacy Assessment."""

from security_coach.core.engine import run_lifecycle
from security_coach.core.lifecycle import AssessmentPhase
from security_coach.models import Assessment, Finding, Severity, Status
from security_coach.secured import refresh_assessment_meta


def test_run_lifecycle_completes():
    def execute(record):
        a = Assessment.new(target_url="http://localhost:8088", authorized_by="t")
        a.findings.append(
            Finding(
                check_id="headers.csp",
                title="CSP",
                status=Status.FAIL,
                severity=Severity.MEDIUM,
                detail="missing CSP",
                evidence={"header": "absent"},
                checklist_ids=[12],
            )
        )
        a.meta["kind"] = "url"
        a.meta["engine"] = "dynamic"
        refresh_assessment_meta(a)
        return a

    record, assessment, canonical, evidence = run_lifecycle(
        project_id="p1",
        mode="url",
        target_metadata={"url": "http://localhost:8088"},
        execute=execute,
    )
    assert record.phase == AssessmentPhase.COMPLETED
    assert assessment.meta.get("assessment_complete") is True
    assert assessment.meta.get("lifecycle", {}).get("assessment_id") == record.id
    assert len(canonical) >= 1
    assert len(evidence) >= 1
    assert canonical[0].confidence  # mapping confidence attached
