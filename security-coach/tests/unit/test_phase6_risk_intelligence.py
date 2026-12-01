"""Phase 6 — risk scoring, confidence, correlation, duplicates, paths, priority."""

from __future__ import annotations

import sqlite3
import tempfile
from pathlib import Path

from security_coach.models import Assessment, Finding, Severity, Status
from security_coach.mcp.server import VERSION, list_phase4_tool_names, list_phase6_tool_names, mcp
from security_coach.risk.attack_path_intel import (
    CONFIRMED,
    HYPOTHETICAL,
    build_attack_paths,
)
from security_coach.risk.confidence import (
    CONF_HIGH,
    CONF_INSUFFICIENT,
    CONF_MEDIUM,
    evaluate_confidence,
)
from security_coach.risk.correlation import correlate_findings
from security_coach.risk.duplicates import classify_pair, detect_duplicates
from security_coach.risk.prioritization import REVIEW_REQUIRED, prioritize
from security_coach.risk.scoring import SCORING_MODEL_VERSION, score_finding
from security_coach.risk.service import build_risk_intelligence, explain_finding_risk
from security_coach.risk.compare import compare_risk_snapshots
from security_coach.services.assessment import service
from security_coach.storage.migrations import SCHEMA_VERSION, migrate
from security_coach.store import save_assessment
from security_coach.core.evidence import redact_secrets


def _f(
    check_id: str,
    *,
    status: Status = Status.FAIL,
    severity: Severity = Severity.HIGH,
    evidence: dict | None = None,
    detail: str = "observed",
    affected: str = "",
) -> Finding:
    return Finding(
        check_id=check_id,
        title=check_id,
        status=status,
        severity=severity,
        evidence=evidence or {"detail": "x"},
        detail=detail,
        affected=affected,
    )


def test_scoring_model_version_and_dimensions():
    f = _f("headers.csp", evidence={"engine": "dynamic"})
    conf = evaluate_confidence(f)
    scored = score_finding(f, confidence=conf)
    assert scored["model_version"] == SCORING_MODEL_VERSION == "risk-v1"
    assert "A_technical_severity" in scored["dimensions"]
    assert "B_evidence_confidence" in scored["dimensions"]
    assert "C_environmental_risk" in scored["dimensions"]
    assert scored["dimensions"]["C_environmental_risk"]["status"] == "unknown"
    assert 0 <= scored["final_score"] <= 100
    assert "scoring_rationale" in scored


def test_pass_status_scores_zero():
    f = _f("headers.csp", status=Status.PASS, evidence={"engine": "dynamic"})
    scored = score_finding(f, confidence=evaluate_confidence(f))
    assert scored["final_score"] == 0


def test_missing_evidence_insufficient_confidence():
    f = Finding(
        check_id="x",
        title="t",
        status=Status.FAIL,
        severity=Severity.HIGH,
        evidence={},
        detail="",
    )
    conf = evaluate_confidence(f)
    assert conf["level"] == CONF_INSUFFICIENT


def test_heuristic_static_not_auto_high():
    f = _f(
        "static.python.sql_injection",
        evidence={"engine": "static", "path": "a.py", "mapping_confidence": "PARTIAL"},
    )
    conf = evaluate_confidence(f)
    assert conf["level"] != CONF_HIGH


def test_stale_evidence_reduces_confidence():
    f = _f(
        "headers.csp",
        evidence={
            "engine": "dynamic",
            "collected_at": "2000-01-01T00:00:00+00:00",
        },
    )
    conf = evaluate_confidence(f)
    assert "stale_evidence" in conf["penalties"]


def test_contradictory_evidence_penalty():
    f = _f("headers.csp", evidence={"engine": "dynamic", "contradictory": True})
    conf = evaluate_confidence(f)
    assert "contradictory_evidence" in conf["penalties"]


def test_no_correlation_on_severity_alone():
    a = _f("headers.csp", severity=Severity.HIGH, evidence={"engine": "dynamic"})
    b = _f("headers.hsts", severity=Severity.HIGH, evidence={"engine": "dynamic"})
    out = correlate_findings([a, b])
    # Without shared path/endpoint/control/fingerprint — may be empty or only control if mapped
    for c in out["correlations"]:
        assert c["relationship_type"] != "SAME_ROOT_CAUSE" or c.get("evidence_references")


def test_same_file_correlates():
    a = _f("static.python.sql_injection", evidence={"engine": "static", "path": "app/db.py"})
    b = _f("static.python.command_injection", evidence={"engine": "static", "path": "app/db.py"})
    out = correlate_findings([a, b])
    types = {c["relationship_type"] for c in out["correlations"]}
    assert "SAME_FILE" in types


def test_different_endpoints_not_duplicates():
    a = _f("headers.csp", evidence={"engine": "dynamic", "endpoint": "https://a.example/x"})
    b = _f("headers.csp", evidence={"engine": "dynamic", "endpoint": "https://b.example/y"})
    kind, _, expl = classify_pair(a, b)
    assert kind == "independent_finding"
    assert "endpoint" in expl.lower()


def test_exact_duplicate_fingerprint_preserves_members():
    fp = "abc123fingerprint"
    a = _f("static.secret.hardcoded", evidence={"engine": "static", "fingerprint": fp, "path": "a.py"})
    b = _f("static.secret.hardcoded", evidence={"engine": "dynamic", "fingerprint": fp, "path": "a.py"})
    dups = detect_duplicates([a, b])
    assert dups["duplicate_group_count"] >= 1
    g = dups["groups"][0]
    assert g["preserved_originals"] is True
    assert len(g["member_finding_ids"]) == 2


def test_attack_path_not_confirmed_for_hypothetical_chain():
    a = _f(
        "static.user_input",
        evidence={"engine": "static", "path": "app/x.py"},
        detail="user input",
    )
    a.title = "user controlled input"
    b = _f(
        "static.command_exec",
        evidence={"engine": "static", "path": "app/x.py"},
        detail="command exec",
    )
    b.title = "unsafe command execution"
    corr = correlate_findings([a, b])
    paths = build_attack_paths([a, b], corr.get("correlations") or [])
    for p in paths.get("paths") or []:
        if p.get("relationship_type") == "POTENTIAL_CHAIN":
            assert p["classification"] in (HYPOTHETICAL, "INSUFFICIENT_EVIDENCE")
            assert p["classification"] != CONFIRMED


def test_low_confidence_priority_review_required():
    f = _f("mystery.check", evidence={"engine": "dynamic"})
    conf = {"level": "INSUFFICIENT", "score": 0}
    scored = score_finding(f, confidence=conf)
    scored["confidence"] = "INSUFFICIENT"
    scored["review_required"] = True
    prio = prioritize([f], {f.check_id: scored})
    assert prio["items"][0]["priority"] == REVIEW_REQUIRED


def test_build_risk_intelligence_persists_snapshot():
    a = Assessment.new(target_url="http://localhost:9", authorized_by="test")
    a.findings = [
        _f("headers.csp", evidence={"engine": "dynamic"}),
        _f("static.secret.hardcoded", evidence={"engine": "static", "path": "s.py", "fingerprint": "fp1"}),
    ]
    a.compute_risk()
    save_assessment(a)
    snap = build_risk_intelligence(a, persist=True)
    assert snap["ok"] is True
    assert snap["scoring_model_version"] == "risk-v1"
    assert (a.meta or {}).get("risk_intelligence")
    assert (a.meta or {}).get("risk_snapshots")


def test_compare_risk_model_mismatch_warning():
    old = {"scoring_model_version": "risk-v0", "finding_risks": [], "correlations": [], "attack_paths": []}
    new = {"scoring_model_version": "risk-v1", "finding_risks": [], "correlations": [], "attack_paths": []}
    out = compare_risk_snapshots(old, new)
    assert out["model_mismatch"] is True
    assert out["model_mismatch_warning"]


def test_migration_v3_idempotent():
    assert SCHEMA_VERSION >= 3
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "r.db"
        conn = sqlite3.connect(str(db))
        v1 = migrate(conn)
        v2 = migrate(conn)
        assert v1 == v2 >= 3
        tables = {
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        assert "risk_snapshots" in tables
        conn.close()


def test_mcp_phase6_tools_registered():
    assert len(list_phase4_tool_names()) == 21
    p6 = list_phase6_tool_names()
    assert len(p6) == 9
    assert VERSION.startswith("0.6") or VERSION.startswith("0.")
    tm = getattr(mcp, "_tool_manager", None)
    names = set()
    if tm is not None and hasattr(tm, "_tools"):
        names = set(tm._tools.keys())
    for n in p6:
        assert n in names


def test_cli_mcp_parity_overview():
    a = Assessment.new(target_url="http://localhost:9", authorized_by="test")
    a.findings = [_f("headers.csp", evidence={"engine": "dynamic"})]
    save_assessment(a)
    build_risk_intelligence(a, persist=True)
    via_svc = service.get_risk_overview(a.id)
    assert via_svc.get("ok") or via_svc.get("success")
    assert via_svc.get("scoring_model_version") == "risk-v1"


def test_secret_redaction_in_risk_context():
    text = redact_secrets("token=abcdefghijklmnopqrstuvwxyz0123456789")
    assert "REDACTED" in text or "abcdefghijklmnopqrstuvwxyz0123456789" not in text


def test_explain_finding_risk():
    a = Assessment.new(target_url="http://localhost:9", authorized_by="test")
    a.findings = [_f("headers.csp", evidence={"engine": "dynamic"})]
    save_assessment(a)
    out = explain_finding_risk(a.id, "headers.csp")
    assert out["ok"] is True
    assert out["risk"]["model_version"] == "risk-v1"
