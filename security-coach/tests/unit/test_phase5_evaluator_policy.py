"""Phase 5 — false PASS prevention (evaluate_control_status + evaluate_control)."""

from datetime import datetime, timezone

from security_coach.core.control_evaluator import evaluate_control, evidence_is_stale
from security_coach.core.evaluation import evaluate_control_status
from security_coach.models import Finding, Severity, Status


def test_indirect_mapping_meta_pass_probe_manual():
    out = evaluate_control_status(
        [{"probe_id": "p1", "status": "Pass", "has_evidence": True, "detail": "signal"}],
        {"confidence": "INDIRECT", "sufficient_evidence": False},
    )
    assert out["status"] == Status.MANUAL.value
    assert out["pass_eligible"] is False


def test_empty_probes_manual():
    out = evaluate_control_status([], {"confidence": "DIRECT"})
    assert out["status"] == Status.MANUAL.value


def test_partial_without_sufficient_evidence_manual():
    out = evaluate_control_status(
        [{"probe_id": "p1", "status": "Pass", "has_evidence": True, "detail": "part"}],
        {"confidence": "PARTIAL", "sufficient_evidence": False},
    )
    assert out["status"] == Status.MANUAL.value


def test_indirect_via_evaluate_control_never_pass():
    finding = Finding(
        check_id="auth.lockout_policy_safe",
        title="lockout",
        status=Status.PASS,
        severity=Severity.INFO,
        detail="policy present",
        evidence={"collected_at": datetime.now(timezone.utc).isoformat(), "note": "ok"},
    )
    out = evaluate_control("wstg.WSTG-ATHN-02", findings=[finding])
    assert out["ok"] is True
    assert out["control_result"] == Status.MANUAL.value


def test_evaluate_control_empty_findings_manual():
    out = evaluate_control("checklist.10", findings=[])
    assert out["control_result"] == Status.MANUAL.value


def test_evaluate_control_partial_without_sufficient_evidence():
    finding = Finding(
        check_id="api.rate_limit_hint",
        title="rate limit",
        status=Status.PASS,
        severity=Severity.INFO,
        detail="headers suggest limit",
        evidence={"collected_at": datetime.now(timezone.utc).isoformat()},
    )
    out = evaluate_control("wstg.WSTG-APIT-06", findings=[finding])
    assert out["control_result"] == Status.MANUAL.value


def test_stale_pass_not_current_via_evaluate_control():
    old = "2000-01-01T00:00:00+00:00"
    assert evidence_is_stale(old, now=datetime(2025, 1, 1, tzinfo=timezone.utc))
    finding = Finding(
        check_id="recon.sensitive_paths",
        title="paths",
        status=Status.PASS,
        severity=Severity.INFO,
        detail="clean",
        evidence={"collected_at": old},
    )
    out = evaluate_control("checklist.10", findings=[finding])
    assert out["control_result"] != Status.PASS.value


def test_direct_with_evidence_can_pass():
    finding = Finding(
        check_id="recon.sensitive_paths",
        title="paths",
        status=Status.PASS,
        severity=Severity.INFO,
        detail="no sensitive paths exposed",
        evidence={"collected_at": datetime.now(timezone.utc).isoformat(), "paths": []},
    )
    out = evaluate_control("checklist.10", findings=[finding])
    assert out["control_result"] == Status.PASS.value