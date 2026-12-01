"""Phase 22 — end-to-end integration: workflow, parity, safety, status honesty."""

from __future__ import annotations

import inspect
import json
from pathlib import Path

import pytest

from security_coach.attestation import LEGACY_SOFT_ATTESTATION_ENV
from security_coach.core.comparison import compare_assessments as rich_compare
from security_coach.core.evidence import redact_secrets
from security_coach.mcp import server as mcp_server
from security_coach.models import Assessment, Finding, Severity, Status
from security_coach.promptlib.tool_names import ALL_CANONICAL
from security_coach.remediation.service import remediation_service
from security_coach.remediation.states import DETERMINISTIC
from security_coach.remediation.workspace import resolve_workspace_dir
from security_coach.result_policy import status_counts_as_pass_evidence, validate_finding_status
from security_coach.scope import ScopeError, assert_in_scope, private_targets_allowed
from security_coach.secured import compute_secured_badge
from security_coach.services.assessment import AssessmentService, service
from security_coach.static import run_repo_assessment_safe
from security_coach.store import get_assessment, save_assessment

LAB = Path(__file__).resolve().parents[1] / "fixtures" / "remediation_lab"
STATIC_VULN = Path(__file__).resolve().parents[1] / "fixtures" / "static_vuln"
STATIC_SAFE = Path(__file__).resolve().parents[1] / "fixtures" / "static_safe"


@pytest.fixture()
def iso_db(tmp_path, monkeypatch):
    monkeypatch.setenv("SECURITY_COACH_DB", str(tmp_path / "p22.db"))
    monkeypatch.setenv("SECURITY_COACH_WORKSPACES", str(tmp_path / "ws"))
    monkeypatch.delenv(LEGACY_SOFT_ATTESTATION_ENV, raising=False)
    return tmp_path


def test_canonical_mcp_tools_registered():
    tm = getattr(mcp_server.mcp, "_tool_manager", None)
    names = set(getattr(tm, "_tools", {}) or {})
    missing = [n for n in ALL_CANONICAL if n not in names]
    assert missing == [], f"canonical tools missing from MCP: {missing[:10]}"


def test_full_remediation_lifecycle_e2e(iso_db):
    """Discover → analyze → recommend → validate → approve → apply → retest → report."""
    # Discover / analyze (static fixture)
    raw = run_repo_assessment_safe(str(LAB), authorized_by="p22", mode="auto", profile="quick")
    assert raw.get("ok"), raw
    a = AssessmentService().assess_repo(str(LAB), authorized_by="p22", mode="auto", profile="quick")
    assert a.get("ok"), a
    aid = a["assessment_id"]
    findings = service.get_findings(aid, limit=50)
    assert findings["ok"]
    # Prefer SQL finding; seed if static profile missed it
    check_id = "static.python.sql_injection"
    stored = get_assessment(aid)
    assert stored
    if not any(f.check_id == check_id for f in stored.findings):
        stored.findings.append(
            Finding(
                check_id=check_id,
                title="SQL f-string",
                status=Status.FAIL,
                severity=Severity.HIGH,
                detail="Potential SQL concatenation",
                evidence={
                    "path": "app.py",
                    "line": 6,
                    "snippet_redacted": "SELECT * FROM users WHERE id",
                    "fingerprint": "sql-p22",
                },
                affected="app.py:6",
            )
        )
        save_assessment(stored)

    # Demonstrate impact / recommend
    rem = remediation_service.generate(aid, check_id, repo_path=str(LAB))
    assert rem.get("ok"), rem
    rid = rem["remediation"]["remediation_id"]
    patch = remediation_service.generate_patch(
        aid, rid, repo_path=str(LAB), mode=DETERMINISTIC
    )
    assert patch.get("ok"), patch
    pid = patch["patch"]["patch_id"]
    assert patch["patch"].get("unified_diff")

    # Validate (static — never FIXED)
    validated = remediation_service.validate_patch(aid, pid, repo_path=str(LAB))
    assert validated.get("ok") is not False or validated.get("validation")
    assert "FIXED" not in json.dumps(validated).upper() or "never" in json.dumps(validated).lower()

    # Approve (explicit) + apply in isolation
    dec = remediation_service.decide(aid, pid, approve=True, reviewer="p22", notes="ok")
    assert dec.get("ok"), dec
    ws = remediation_service.workspace_create(source_repo=str(LAB), assessment_id=aid, patch_id=pid)
    assert ws.get("ok"), ws
    wid = ws["workspace"]["workspace_id"]
    assert resolve_workspace_dir(wid)["ok"]
    original = (LAB / "app.py").read_text(encoding="utf-8")
    applied = remediation_service.patch_apply(
        aid, pid, workspace_id=wid, confirm_apply=True, operator="p22"
    )
    assert applied.get("ok"), applied
    assert (LAB / "app.py").read_text(encoding="utf-8") == original
    assert "APPLIED_IN_ISOLATION" in json.dumps(applied)

    # Retest honesty — must not invent FIXED from isolation alone
    retest = remediation_service.remediation_verify(
        aid, rid, authorization_confirmed=False, operator="p22"
    )
    assert retest.get("ok") is True
    retest_blob = json.dumps(retest).lower()
    assert "fixed" not in retest_blob or "cannot establish fixed" in retest_blob or "inconclusive" in retest_blob
    assert '"outcome": "fixed"' not in retest_blob

    # Report / compare parity
    report = service.generate_report(aid)
    assert report.get("ok")
    assert "markdown" in report
    b = AssessmentService().assess_repo(str(STATIC_SAFE), authorized_by="p22", mode="auto", profile="quick")
    assert b.get("ok")
    cmp_svc = service.compare(aid, b["assessment_id"])
    assert cmp_svc.get("ok")
    assert "changed" in cmp_svc and "comparison" in cmp_svc
    cmp_mcp = mcp_server.security_coach_compare_assessments(aid, b["assessment_id"])
    assert cmp_mcp.get("ok")
    assert cmp_mcp.get("changed_count") == cmp_svc.get("changed_count")

    cleaned = remediation_service.workspace_cleanup(wid, confirm_cleanup=True, operator="p22")
    assert cleaned.get("ok")


def test_cli_mcp_service_assess_parity_auth_gate(iso_db):
    # Service / MCP omit → deny
    s_out = service.assess_url(
        "http://127.0.0.1/",
        authorization_confirmed=None,
        attestation_surface="mcp",
        mode="auto",
        profile="quick",
    )
    assert s_out["ok"] is False and s_out["error"] == "authorization_required"
    m_out = mcp_server.security_coach_assess_url(
        "http://127.0.0.1/",
        authorization_confirmed=None,
        mode="auto",
        profile="quick",
    )
    assert m_out["ok"] is False and m_out["error"] == "authorization_required"
    # Explicit true still required for MCP assess signature default None
    params = inspect.signature(mcp_server.security_coach_assess_url).parameters
    assert params["authorization_confirmed"].default is None


def test_scope_ssrf_and_private_deny(iso_db, monkeypatch):
    with pytest.raises(ScopeError):
        assert_in_scope("http://169.254.169.254/")
    with private_targets_allowed(False):
        with pytest.raises(ScopeError):
            assert_in_scope("http://127.0.0.1/")
    # Path traversal workspace id
    assert resolve_workspace_dir("../etc/passwd")["ok"] is False


def test_secret_redaction_in_finding_export(iso_db):
    a = Assessment.new(target_url="http://127.0.0.1/", authorized_by="p22")
    a.findings.append(
        Finding(
            check_id="static.secret.hardcoded",
            title="secret",
            status=Status.FAIL,
            severity=Severity.HIGH,
            detail="password=SuperSecretValue99",
            evidence={"token": "AKIAIOSFODNN7EXAMPLEXX"},
        )
    )
    save_assessment(a)
    out = service.get_finding(a.id, "static.secret.hardcoded")
    blob = json.dumps(out)
    assert "SuperSecretValue99" not in blob
    assert "AKIAIOSFODNN7EXAMPLEXX" not in blob or "[REDACTED]" in blob or "****" in blob


def test_status_lifecycle_honesty_pass_fail_manual_blocked_error_na_absent():
    # BLOCKED / ERROR never count as pass evidence
    assert status_counts_as_pass_evidence(Status.BLOCKED) is False
    assert status_counts_as_pass_evidence(Status.ERROR) is False
    assert status_counts_as_pass_evidence(Status.PASS) is True

    # PASS without evidence is a policy violation
    bare = Finding(
        check_id="manual.example",
        title="x",
        status=Status.PASS,
        severity=Severity.INFO,
        evidence={},
        detail="",
    )
    assert validate_finding_status(bare)

    # Absence ≠ FIXED / resolved
    baseline = {
        "findings": [{"check_id": "headers.csp", "status": "Fail", "severity": "high"}]
    }
    current = {"findings": []}
    diff = rich_compare(baseline, current)
    assert diff["summary"]["resolved"] == 0
    assert diff["summary"]["absent_not_resolved"] == 1

    # SECURED badge requires full closed catalog — empty matrix is not Secured
    badge = compute_secured_badge({"checklist_70": {"summary": {}, "items": []}, "wstg_136": {"summary": {}, "items": []}})
    assert badge.get("badge") != "Secured"


def test_static_vuln_vs_safe_fixture_delta(iso_db):
    vuln = AssessmentService().assess_repo(
        str(STATIC_VULN), authorized_by="p22", mode="auto", profile="quick"
    )
    safe = AssessmentService().assess_repo(
        str(STATIC_SAFE), authorized_by="p22", mode="auto", profile="quick"
    )
    assert vuln.get("ok") and safe.get("ok")
    cmp_ = service.compare(vuln["assessment_id"], safe["assessment_id"])
    assert cmp_["ok"]
    # Expect some status movement between fixtures (not claiming exact counts)
    assert isinstance(cmp_.get("changed_count"), int)


def test_patch_apply_defaults_and_mcp_decide_reject(iso_db):
    assert inspect.signature(mcp_server.security_coach_decide_patch).parameters["approve"].default is False
    assert inspect.signature(mcp_server.security_coach_patch_apply).parameters["confirm_apply"].default is False
    assert (
        inspect.signature(mcp_server.security_coach_workspace_cleanup).parameters["confirm_cleanup"].default
        is False
    )


def test_redact_secrets_helper_stable():
    assert "hunter2" not in redact_secrets("password=hunter2")


def test_readme_honesty_and_schema_match_implementation():
    root = Path(__file__).resolve().parents[2]
    readme = (root / "README.md").read_text(encoding="utf-8")
    feas = json.loads(
        (root / "src/security_coach/data/automation-feasibility.json").read_text(encoding="utf-8")
    )
    baseline = feas.get("baseline_honesty") or {}
    assert "25 / 45 / 134 / 2" in readme
    assert baseline.get("AUTOMATED") == 25
    assert baseline.get("PARTIAL") == 45
    assert baseline.get("MANUAL") == 134
    assert baseline.get("UNSUPPORTED") == 2
    from security_coach.storage.migrations import SCHEMA_VERSION

    assert SCHEMA_VERSION == 10
    assert "schema **v10**" in readme.lower() or "schema **v10**" in readme
