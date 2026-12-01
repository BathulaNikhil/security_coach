"""Phase 23 — Beta feedback, support bundles, demo accuracy, lifecycle clarity."""

from __future__ import annotations

import json
from pathlib import Path

from security_coach.beta.feedback import classify_issue, record_feedback
from security_coach.beta.support_bundle import build_support_bundle
from security_coach.cli import main
from security_coach.models import Assessment, Finding, Severity, Status
from security_coach.remediation.service import remediation_service
from security_coach.remediation.states import DETERMINISTIC
from security_coach.services.assessment import AssessmentService
from security_coach.store import save_assessment

ROOT = Path(__file__).resolve().parents[2]
DEMO_VULN = ROOT / "examples" / "demo_apps" / "sql_lab_vuln"
DEMO_SECURE = ROOT / "examples" / "demo_apps" / "sql_lab_secure"
LAB = ROOT / "tests" / "fixtures" / "remediation_lab"


def test_classify_issue_heuristics():
    assert classify_issue("this is a false positive noise") == "false_positive"
    assert classify_issue("missed vuln false negative") == "false_negative"
    assert classify_issue("traceback crash") == "crash"
    assert classify_issue("ssrf bypass concern") == "security_concern"


def test_feedback_redacts_and_stays_local(tmp_path, monkeypatch):
    monkeypatch.setenv("SECURITY_COACH_FEEDBACK_DIR", str(tmp_path / "fb"))
    out = record_feedback(
        summary="fp on rule",
        details="password=SuperSecret99 token=abcd",
        issue_class="false_positive",
        operator="beta",
        contact="user@example.com",
    )
    assert out["ok"]
    raw = Path(out["path"]).read_text(encoding="utf-8")
    assert "SuperSecret99" not in raw
    assert out["feedback"]["privacy"]["transmitted"] is False
    assert out["feedback"]["privacy"]["local_only"] is True


def test_support_bundle_omits_secrets_and_full_findings(tmp_path, monkeypatch):
    monkeypatch.setenv("SECURITY_COACH_DB", str(tmp_path / "p23.db"))
    monkeypatch.setenv("SECURITY_COACH_SUPPORT_DIR", str(tmp_path / "sb"))
    a = Assessment.new(target_url="http://127.0.0.1/lab", authorized_by="beta")
    a.findings.append(
        Finding(
            check_id="static.secret.hardcoded",
            title="secret",
            status=Status.FAIL,
            severity=Severity.HIGH,
            detail="password=NestEggSecret",
            evidence={"api_key": "AKIAIOSFODNN7EXAMPLEXX"},
        )
    )
    save_assessment(a)
    out = build_support_bundle(assessment_id=a.id, note="password=shouldRedact")
    assert out["ok"]
    blob = json.dumps(out["bundle"])
    assert "NestEggSecret" not in blob
    assert "AKIAIOSFODNN7EXAMPLEXX" not in blob
    assert out["bundle"]["privacy"]["transmitted"] is False
    assert out["bundle"]["assessment"]["finding_count"] == 1
    assert "findings" not in out["bundle"]["assessment"]


def test_cli_beta_feedback_and_bundle(tmp_path, monkeypatch):
    monkeypatch.setenv("SECURITY_COACH_FEEDBACK_DIR", str(tmp_path / "fb"))
    monkeypatch.setenv("SECURITY_COACH_SUPPORT_DIR", str(tmp_path / "sb"))
    monkeypatch.setenv("SECURITY_COACH_DB", str(tmp_path / "cli.db"))
    assert main(["beta", "feedback", "--summary", "docs unclear", "--class", "docs"]) == 0
    assert main(["beta", "support-bundle", "--note", "pilot"]) == 0


def test_demo_sql_lab_vuln_vs_secure(tmp_path, monkeypatch):
    monkeypatch.setenv("SECURITY_COACH_DB", str(tmp_path / "demo.db"))
    svc = AssessmentService()
    vuln = svc.assess_repo(str(DEMO_VULN), authorized_by="beta", mode="auto", profile="standard")
    secure = svc.assess_repo(str(DEMO_SECURE), authorized_by="beta", mode="auto", profile="standard")
    assert vuln.get("ok") and secure.get("ok")
    from security_coach.store import get_assessment

    vf = get_assessment(vuln["assessment_id"])
    sf = get_assessment(secure["assessment_id"])
    assert vf and sf
    vuln_fail_ids = [f.check_id for f in vf.findings if f.status == Status.FAIL]
    secure_fail_ids = [f.check_id for f in sf.findings if f.status == Status.FAIL]
    assert "static.python.sql_injection" in vuln_fail_ids
    assert "static.python.sql_injection" not in secure_fail_ids


def test_remediation_report_lifecycle_states(tmp_path, monkeypatch):
    monkeypatch.setenv("SECURITY_COACH_DB", str(tmp_path / "life.db"))
    monkeypatch.setenv("SECURITY_COACH_WORKSPACES", str(tmp_path / "ws"))
    a = Assessment.new(target_url="http://127.0.0.1/", authorized_by="beta")
    a.stack = {"ok": True, "matched": [{"id": "python"}]}
    a.findings.append(
        Finding(
            check_id="static.python.sql_injection",
            title="SQL",
            status=Status.FAIL,
            severity=Severity.HIGH,
            detail="f-string",
            evidence={"path": "app.py", "line": 6, "fingerprint": "p23"},
            affected="app.py:6",
        )
    )
    save_assessment(a)
    rem = remediation_service.generate(a.id, "static.python.sql_injection", repo_path=str(LAB))
    assert rem.get("ok")
    rid = rem["remediation"]["remediation_id"]
    patch = remediation_service.generate_patch(
        a.id, rid, repo_path=str(LAB), mode=DETERMINISTIC
    )
    assert patch.get("ok")
    pid = patch["patch"]["patch_id"]
    remediation_service.decide(a.id, pid, approve=True, reviewer="beta")
    ws = remediation_service.workspace_create(source_repo=str(LAB), assessment_id=a.id, patch_id=pid)
    remediation_service.patch_apply(
        a.id, pid, workspace_id=ws["workspace"]["workspace_id"], confirm_apply=True, operator="beta"
    )
    report = remediation_service.remediation_report(a.id, rid)
    assert report.get("ok")
    d = report["distinctions"]
    assert d["detected"] is True
    assert d["proposed"] is True
    assert d["approved"] is True
    assert d["isolated_applied"] is True
    assert d["fixed"] is False
    assert d["live_verified"] is False
    assert "lifecycle_legend" in report
