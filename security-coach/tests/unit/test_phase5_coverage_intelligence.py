"""Phase 5 — control intelligence, coverage report, applicability, MCP, migrations."""

from __future__ import annotations

import sqlite3
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import pytest

from security_coach.core.applicability import control_applicability
from security_coach.core.control_evaluator import evaluate_control, evidence_is_stale
from security_coach.core.control_intelligence import (
    AUTOMATION_AUTOMATED,
    AUTOMATION_MANUAL,
    AUTOMATION_PARTIAL,
    AUTOMATION_UNSUPPORTED,
    all_controls,
    automation_breakdown,
    ensure_control_intelligence_file,
    load_mapping_audit_raw,
)
from security_coach.core.evidence import redact_secrets
from security_coach.core.evaluation import evaluate_control_status
from security_coach.manual_workflow import enrich_manual_procedure, submit_manual_workflow
from security_coach.mcp.server import list_phase4_tool_names, list_phase5_tool_names, mcp
from security_coach.models import Assessment, Finding, Severity, Status
from security_coach.result_policy import validate_finding_status
from security_coach.services.assessment import service
from security_coach.services.coverage_report import build_coverage_report
from security_coach.static.runner import run_project_assessment
from security_coach.storage.migrations import SCHEMA_VERSION, current_schema_version, migrate
from security_coach.store import save_assessment

FIXTURE_REPO = Path(__file__).resolve().parents[1] / "fixtures" / "static_safe"

_VALID_AUTOMATION = frozenset(
    {AUTOMATION_AUTOMATED, AUTOMATION_PARTIAL, AUTOMATION_MANUAL, AUTOMATION_UNSUPPORTED}
)
_VALID_CONF = frozenset({"DIRECT", "PARTIAL", "INDIRECT", "UNSUPPORTED"})
REPORT_AXES = (
    "A_catalog_completeness",
    "B_dynamic_automation",
    "C_static_automation",
    "D_manual_assessment_readiness",
    "E_combined_assessment_capability",
    "F_evidence_quality",
    "G_mapping_confidence",
    "H_remediation_completeness",
    "I_verification_readiness",
)


@pytest.fixture(scope="module")
def controls():
    return all_controls()


def test_all_206_controls_unique_provenance(controls):
    assert len(controls) == 206
    ids = [c["control_id"] for c in controls]
    assert len(ids) == len(set(ids))
    checklist = sum(1 for c in controls if c["source_catalog"] == "checklist-70")
    wstg = sum(1 for c in controls if c["source_catalog"] == "wstg-136")
    assert checklist == 70
    assert wstg == 136
    raw = ensure_control_intelligence_file()
    assert raw.get("total_controls") == 206


def test_every_control_automation_level_valid(controls):
    for c in controls:
        level = c["automation_level"]
        assert level in _VALID_AUTOMATION, (c["control_id"], level)
        conf = str(c.get("mapping_confidence") or "").upper()
        assert conf in _VALID_CONF, (c["control_id"], conf)


def test_automation_breakdown_sums_honest(controls):
    breakdown = automation_breakdown()
    assert sum(breakdown.values()) == 206
    assert breakdown.get(AUTOMATION_AUTOMATED, 0) != 206
    assert breakdown.get(AUTOMATION_AUTOMATED, 0) >= 1
    assert breakdown.get(AUTOMATION_MANUAL, 0) >= 1


def test_indirect_evidence_cannot_independently_pass(controls):
    indirect = next(
        c
        for c in controls
        if c["mapping_confidence"] == "INDIRECT" and c.get("dynamic_check_references")
    )
    probe = indirect["dynamic_check_references"][0]
    rolled = evaluate_control_status(
        [
            {
                "probe_id": probe,
                "status": Status.PASS.value,
                "confidence": "INDIRECT",
                "has_evidence": True,
                "evidence": {"x": 1},
            }
        ],
        {"confidence": "INDIRECT", "sufficient_evidence": False},
    )
    assert rolled["status"] == Status.MANUAL.value
    finding = Finding(
        check_id=probe,
        title="t",
        status=Status.PASS,
        severity=Severity.INFO,
        detail="ev",
        evidence={"collected_at": datetime.now(timezone.utc).isoformat()},
    )
    ev = evaluate_control(indirect["control_id"], findings=[finding])
    assert ev["control_result"] == Status.MANUAL.value


def test_missing_evidence_not_pass():
    out = evaluate_control("checklist.10", findings=[])
    assert out["control_result"] == Status.MANUAL.value
    assert out.get("evaluation_rationale") in (
        "absent_check_is_not_pass",
        "no automated evidence; manual procedure required",
    ) or out["control_result"] == Status.MANUAL.value


def test_stale_evidence_not_current_pass():
    old = "1999-06-01T12:00:00+00:00"
    assert evidence_is_stale(old, now=datetime(2025, 6, 1, tzinfo=timezone.utc))
    finding = Finding(
        check_id="recon.sensitive_paths",
        title="sensitive paths",
        status=Status.PASS,
        severity=Severity.INFO,
        detail="looks fine",
        evidence={"collected_at": old},
    )
    out = evaluate_control("checklist.10", findings=[finding])
    assert out["control_result"] != Status.PASS.value


def test_na_requires_justification_validate_and_workflow(tmp_path, monkeypatch):
    monkeypatch.setenv("SECURITY_COACH_DB", str(tmp_path / "wf.db"))
    a = Assessment.new(target_url="http://127.0.0.1/", authorized_by="test")
    check_id = "manual.checklist.1"
    a.findings.append(
        Finding(
            check_id=check_id,
            title="manual",
            status=Status.MANUAL,
            severity=Severity.INFO,
        )
    )
    save_assessment(a)
    f = Finding(check_id=check_id, title="t", status=Status.NA, severity=Severity.INFO)
    assert any("justification" in e for e in validate_finding_status(f))
    with pytest.raises(ValueError, match="justification|N/A"):
        submit_manual_workflow(a.id, check_id, "na", evidence="", notes="")


def test_enrich_manual_procedure_manual_and_partial():
    man = enrich_manual_procedure("checklist.1")
    assert man["ok"] is True
    assert man["automation_level"] == AUTOMATION_MANUAL
    assert man.get("steps")
    part = enrich_manual_procedure("wstg.WSTG-APIT-06")
    assert part["ok"] is True
    assert part["automation_level"] == AUTOMATION_PARTIAL
    assert part.get("pass_criteria")


def test_coverage_report_axes_and_ok():
    report = build_coverage_report()
    assert report["ok"] is True
    assert report["total_controls"] == 206
    for key in REPORT_AXES:
        assert key in report, key
    assert report["F_evidence_quality"]["indirect_cannot_pass"] is True
    assert report["E_combined_assessment_capability"]["automated"] != 206


def test_coverage_breakdown_by_category_and_engine():
    by_cat = build_coverage_report(by="category")
    assert by_cat["ok"]
    assert by_cat.get("grouped_by_category")
    assert sum(sum(v.values()) for v in by_cat["grouped_by_category"].values()) == 206
    by_eng = build_coverage_report(by="engine")
    assert by_eng.get("grouped_by_engine")
    eng = by_eng["grouped_by_engine"]
    assert "dynamic" in eng and "static" in eng and "manual" in eng


def test_applicability_unknown_without_repo():
    out = control_applicability("checklist.46")
    assert out["ok"] is True
    assert out["decision"] == "unknown"
    assert out["decision"] != "not_applicable"
    assert "N/A" in out.get("justification", "") or "unknown" in out.get("justification", "").lower()


def test_migration_v2_idempotent():
    assert SCHEMA_VERSION >= 2
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "phase5.db"
        conn = sqlite3.connect(str(db))
        conn.row_factory = sqlite3.Row
        v1 = migrate(conn)
        assert v1 >= 2
        assert current_schema_version(conn) >= 2
        tables = {
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        assert "control_results" in tables
        assert "manual_workflow_events" in tables
        v2 = migrate(conn)
        assert v2 == v1
        assert len(conn.execute("SELECT version FROM schema_migrations").fetchall()) >= 2
        conn.close()


def test_mcp_phase4_and_phase5_tools():
    assert len(list_phase4_tool_names()) == 21
    p5 = list_phase5_tool_names()
    assert len(p5) == 5
    tm = getattr(mcp, "_tool_manager", None)
    if tm is not None and hasattr(tm, "_tools"):
        registered = set(tm._tools.keys())
    else:
        registered = set(getattr(mcp, "_tools", {}).keys())
    for name in p5:
        assert name in registered


def test_cli_mcp_coverage_parity():
    direct = build_coverage_report()
    via_service = service.get_control_coverage()
    assert via_service["ok"] and direct["ok"]
    assert via_service["total_controls"] == direct["total_controls"]
    assert via_service["automation_classification"] == direct["automation_classification"]
    for key in REPORT_AXES:
        assert key in via_service


def test_combined_project_assessment_repo_only_static():
    if not FIXTURE_REPO.is_dir():
        pytest.skip("static_safe fixture missing")
    assessment = run_project_assessment(
        repo_path=str(FIXTURE_REPO),
        mode="auto",
        profile="quick",
    )
    meta = assessment.meta or {}
    assert "static" in meta.get("engines", [])
    skipped = {e.get("engine"): e for e in meta.get("engines_skipped") or []}
    assert skipped.get("dynamic", {}).get("reason") == "not_requested"
    assert "static" in (meta.get("engine_results") or {})
    assert "dynamic" not in (meta.get("engine_results") or {})


def test_secret_redaction_still_works():
    raw = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abcdef.ghijklmnop"
    red = redact_secrets(raw)
    assert "eyJ" not in red
    assert "[REDACTED]" in red


def test_mapping_audit_optional(controls):
    audit = load_mapping_audit_raw()
    if audit.get("audits"):
        assert isinstance(audit["audits"], dict)
    else:
        pytest.skip("mapping-audit stub absent — audit summary optional")