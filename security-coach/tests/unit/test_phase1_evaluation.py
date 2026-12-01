"""Phase 1 — mapping confidence evaluation policy."""

from security_coach.core.evaluation import evaluate_control_status
from security_coach.models import Status


def test_direct_pass_with_evidence():
    result = evaluate_control_status(
        [{"check_id": "tls.https", "status": "Pass", "confidence": "DIRECT", "has_evidence": True}],
        {"confidence": "DIRECT"},
    )
    assert result["status"] == Status.PASS.value


def test_partial_cannot_independently_pass():
    result = evaluate_control_status(
        [{"check_id": "x", "status": "Pass", "confidence": "PARTIAL", "has_evidence": True}],
    )
    assert result["status"] == Status.MANUAL.value
    assert "PARTIAL" in result["reason"] or "sufficient" in result["reason"].lower()


def test_partial_with_sufficient_evidence_policy():
    result = evaluate_control_status(
        [{"check_id": "x", "status": "Pass", "confidence": "PARTIAL", "has_evidence": True}],
        {"sufficient_evidence": True},
    )
    assert result["status"] == Status.PASS.value


def test_indirect_never_independent_pass():
    result = evaluate_control_status(
        [{"check_id": "x", "status": "Pass", "confidence": "INDIRECT", "has_evidence": True}],
    )
    assert result["status"] == Status.MANUAL.value
    assert "INDIRECT" in result["reason"]


def test_unsupported_never_pass_or_fail():
    result = evaluate_control_status(
        [{"check_id": "x", "status": "Pass", "confidence": "UNSUPPORTED", "has_evidence": True}],
    )
    assert result["status"] == Status.MANUAL.value

    result_fail = evaluate_control_status(
        [{"check_id": "x", "status": "Fail", "confidence": "UNSUPPORTED", "has_evidence": True}],
    )
    assert result_fail["status"] == Status.MANUAL.value


def test_multi_probe_needs_independent_evidence():
    result = evaluate_control_status(
        [
            {
                "check_id": "a",
                "status": "Pass",
                "confidence": "DIRECT",
                "evidence_ids": ["e1"],
            },
            {
                "check_id": "b",
                "status": "Pass",
                "confidence": "DIRECT",
                "evidence_ids": ["e1"],
            },
        ],
        {"confidence": "DIRECT"},
    )
    assert result["status"] == Status.MANUAL.value


def test_direct_fail_surfaces():
    result = evaluate_control_status(
        [{"check_id": "x", "status": "Fail", "confidence": "DIRECT", "has_evidence": True}],
    )
    assert result["status"] == Status.FAIL.value
