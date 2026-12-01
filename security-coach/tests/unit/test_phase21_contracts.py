"""Phase 21 — attestation, CLI→service assess, unified compare, MCP defaults."""

from __future__ import annotations

import inspect

from security_coach.attestation import (
    LEGACY_SOFT_ATTESTATION_ENV,
    resolve_authorization_confirmed,
)
from security_coach.core.comparison import build_unified_comparison
from security_coach.mcp import server as mcp_server
from security_coach.models import Assessment, Finding, Severity, Status
from security_coach.services.assessment import AssessmentService
from security_coach.store import save_assessment


def test_mcp_omit_authorization_denied_by_default(monkeypatch):
    monkeypatch.delenv(LEGACY_SOFT_ATTESTATION_ENV, raising=False)
    confirmed, meta = resolve_authorization_confirmed(None, surface="mcp", operation="assess")
    assert confirmed is False
    assert meta["mode"] == "omitted_denied"
    out = AssessmentService().assess_url(
        "http://127.0.0.1/",
        authorization_confirmed=None,
        attestation_surface="mcp",
        mode="auto",
        profile="quick",
    )
    assert out["ok"] is False
    assert out["error"] == "authorization_required"
    assert out.get("attestation", {}).get("soft_attestation") is False


def test_legacy_soft_attestation_env(monkeypatch):
    monkeypatch.setenv(LEGACY_SOFT_ATTESTATION_ENV, "1")
    confirmed, meta = resolve_authorization_confirmed(None, surface="mcp", operation="assess")
    assert confirmed is True
    assert meta["mode"] == "legacy_soft_attestation"
    assert meta.get("deprecated") is True


def test_cli_omit_is_soft_attestation():
    confirmed, meta = resolve_authorization_confirmed(None, surface="cli", operation="assess")
    assert confirmed is True
    assert meta["mode"] == "cli_soft_attestation"
    assert meta["soft_attestation"] is True


def test_mcp_tool_defaults_authorization_none():
    for name in (
        "security_coach_assess_url",
        "security_coach_assess_project",
        "security_coach_verify_assessment",
        "security_coach_verify_finding",
    ):
        fn = getattr(mcp_server, name)
        params = inspect.signature(fn).parameters
        assert params["authorization_confirmed"].default is None, name


def test_unified_compare_includes_legacy_and_rich(tmp_path, monkeypatch):
    monkeypatch.setenv("SECURITY_COACH_DB", str(tmp_path / "p21.db"))
    a = Assessment.new(target_url="http://127.0.0.1/", authorized_by="qa")
    a.findings.append(
        Finding(
            check_id="headers.csp",
            title="csp",
            status=Status.FAIL,
            severity=Severity.HIGH,
            detail="missing",
        )
    )
    b = Assessment.new(target_url="http://127.0.0.1/", authorized_by="qa")
    b.findings.append(
        Finding(
            check_id="headers.csp",
            title="csp",
            status=Status.PASS,
            severity=Severity.HIGH,
            detail="ok",
        )
    )
    save_assessment(a)
    save_assessment(b)
    svc = AssessmentService().compare(a.id, b.id)
    assert svc["ok"] is True
    assert svc["changed_count"] >= 1
    assert any(r["check_id"] == "headers.csp" for r in svc["changed"])
    assert "comparison" in svc
    assert "summary" in svc
    assert "resolved" in svc["summary"]

    unified = build_unified_comparison(
        a.to_dict(),
        b.to_dict(),
        assessment_a=a.id,
        assessment_b=b.id,
        risk_a=a.risk_score,
        risk_b=b.risk_score,
    )
    assert unified["changed_count"] == svc["changed_count"]


def test_cli_assess_routes_authorization_gate():
    from security_coach.cli import main

    assert main(["assess", "http://127.0.0.1/", "--no-authorization-confirmed"]) == 2
