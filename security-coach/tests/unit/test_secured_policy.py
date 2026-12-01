from security_coach.catalog_matrix import build_assessment_coverage
from security_coach.models import Finding, Severity, Status
from security_coach.result_policy import status_counts_as_pass_evidence, validate_finding_status
from security_coach.secured import compute_secured_badge


def test_blocked_never_pass():
    assert status_counts_as_pass_evidence(Status.BLOCKED) is False
    assert status_counts_as_pass_evidence(Status.MANUAL) is False


def test_pass_needs_evidence():
    f = Finding(
        check_id="x",
        title="t",
        status=Status.PASS,
        severity=Severity.INFO,
    )
    assert validate_finding_status(f)


def test_empty_coverage_not_secured():
    b = compute_secured_badge(build_assessment_coverage([]))
    assert b["secured"] is False
    assert b["total_206"] == 206
