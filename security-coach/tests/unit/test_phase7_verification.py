"""Phase 7 — verification lifecycle, plans, evidence compare, regressions."""

from __future__ import annotations

import sqlite3
import tempfile
from pathlib import Path
from unittest.mock import patch

from security_coach.models import Assessment, Finding, Severity, Status
from security_coach.mcp.server import VERSION, list_phase4_tool_names, list_phase7_tool_names, mcp
from security_coach.store import save_assessment
from security_coach.storage.migrations import SCHEMA_VERSION, migrate
from security_coach.verification.evidence_compare import (
    FIXED,
    NOT_REASSESSED,
    STILL_PRESENT,
    compare_evidence,
    match_fresh_finding,
)
from security_coach.verification.lifecycle import (
    ACCEPTED_RISK,
    OPEN,
    VERIFICATION_PASSED,
    can_transition,
    transition,
)
from security_coach.verification.plans import build_verification_plan
from security_coach.verification.regress import detect_regressions
from security_coach.verification.scheduler import create_job, get_job, run_job
from security_coach.verification.service import verification_service
from security_coach.services.assessment import service
from security_coach.core.evidence import redact_secrets


def _finding(
    check_id: str,
    *,
    status: Status = Status.FAIL,
    severity: Severity = Severity.HIGH,
    evidence: dict | None = None,
) -> Finding:
    return Finding(
        check_id=check_id,
        title=check_id,
        status=status,
        severity=severity,
        evidence=evidence or {"engine": "dynamic"},
        detail="observed",
    )


def test_lifecycle_valid_and_invalid_transitions():
    assert can_transition(OPEN, "READY_FOR_VERIFICATION")
    assert not can_transition(OPEN, VERIFICATION_PASSED)
    bad = transition(OPEN, VERIFICATION_PASSED)
    assert bad["ok"] is False
    ok = transition(OPEN, "VERIFICATION_PENDING")
    assert ok["ok"] is True


def test_accepted_risk_requires_justification_and_reviewer():
    r = transition(OPEN, ACCEPTED_RISK, justification="", reviewer="a")
    assert r["ok"] is False
    r2 = transition(OPEN, ACCEPTED_RISK, justification="accepted", reviewer="")
    assert r2["ok"] is False
    r3 = transition(OPEN, ACCEPTED_RISK, justification="accepted", reviewer="alice")
    assert r3["ok"] is True


def test_plan_generation():
    f = _finding("headers.csp")
    plan = build_verification_plan(f, assessment_id="a1", target_url="http://localhost:9")
    assert plan["ok"] is True
    assert plan["required_engine"] == "dynamic"
    assert plan["finding_id"] == "headers.csp"
    assert "authorization" in " ".join(plan["preconditions"]).lower()


def test_missing_check_not_fixed():
    original = _finding("headers.csp")
    decision = compare_evidence(original, fresh=None, check_ran=False)
    assert decision["decision"] == NOT_REASSESSED


def test_check_ran_no_match_is_fixed():
    original = _finding("headers.csp")
    decision = compare_evidence(original, fresh=None, check_ran=True)
    assert decision["decision"] == FIXED


def test_still_present_on_fresh_fail():
    original = _finding("headers.csp")
    fresh = _finding("headers.csp", evidence={"engine": "dynamic", "fingerprint": "x"})
    decision = compare_evidence(original, fresh=fresh, check_ran=True)
    assert decision["decision"] == STILL_PRESENT


def test_fingerprint_match_across_line_move():
    original = _finding(
        "static.secret.hardcoded",
        evidence={"engine": "static", "fingerprint": "abc", "path": "a.py"},
    )
    moved = _finding(
        "static.secret.hardcoded",
        evidence={"engine": "static", "fingerprint": "abc", "path": "b.py"},
    )
    other = _finding(
        "static.other",
        evidence={"engine": "static", "fingerprint": "zzz", "path": "c.py"},
    )
    matched = match_fresh_finding(original, [other, moved])
    assert matched is moved


def test_different_endpoints_independent_match():
    original = _finding("headers.csp", evidence={"engine": "dynamic", "endpoint": "https://a/x"})
    fresh = _finding("headers.csp", evidence={"engine": "dynamic", "endpoint": "https://b/y"})
    # match_fresh_finding may still return by check_id alone if only one same check
    m = match_fresh_finding(original, [fresh])
    assert m is fresh  # single same check_id candidate
    # classify independence is in duplicates; evidence compare still sees Fail
    d = compare_evidence(original, fresh=fresh, check_ran=True)
    assert d["decision"] == STILL_PRESENT


def test_regression_pass_to_fail():
    base = Assessment.new("http://localhost:9", "t")
    base.findings = [_finding("headers.csp", status=Status.PASS)]
    cur = Assessment.new("http://localhost:9", "t")
    cur.findings = [_finding("headers.csp", status=Status.FAIL)]
    out = detect_regressions(base, cur)
    assert out["ok"] is True
    kinds = {r["kind"] for r in out["regressions"]}
    assert "pass_to_fail" in kinds


def test_verify_assessment_authorization_gate():
    a = Assessment.new("http://localhost:9", "t")
    a.findings = [_finding("headers.csp")]
    save_assessment(a)
    result = verification_service.verify_assessment(
        a.id, authorization_confirmed=False, authorized_by="t"
    )
    assert result["ok"] is False
    assert result["error"] == "authorization_required"


def test_verify_assessment_with_mocked_engine():
    a = Assessment.new("http://localhost:9", "t")
    a.findings = [_finding("headers.csp", evidence={"engine": "dynamic"})]
    a.meta["profile"] = "quick"
    save_assessment(a)

    fresh = Assessment.new("http://localhost:9", "t")
    fresh.findings = [
        _finding("headers.csp", status=Status.PASS, evidence={"engine": "dynamic"})
    ]

    with patch(
        "security_coach.verification.service.run_assessment", return_value=fresh
    ):
        result = verification_service.verify_assessment(
            a.id, authorization_confirmed=True, authorized_by="t"
        )
    assert result["ok"] is True
    assert result["verification_id"]
    assert result["summary"]["fixed"] >= 1
    hist = verification_service.get_history(a.id, "headers.csp")
    assert hist["count"] >= 1


def test_scheduler_idempotent_and_no_auth_retry():
    job = create_job(kind="verify", assessment_id="a", trigger="manual")

    def runner(_j):
        return {"ok": True, "verification_id": "v1"}

    r1 = run_job(job["job_id"], runner)
    assert r1["ok"] is True
    r2 = run_job(job["job_id"], runner)
    assert r2.get("idempotent_replay") is True

    job2 = create_job(kind="verify", assessment_id="a2", trigger="manual")

    def auth_fail(_j):
        raise PermissionError("authorization_required")

    r3 = run_job(job2["job_id"], auth_fail, max_attempts=3)
    assert r3["ok"] is False
    assert get_job(job2["job_id"])["attempts"] == 1  # no retry on auth


def test_migration_v4():
    assert SCHEMA_VERSION >= 4
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "v.db"
        conn = sqlite3.connect(str(db))
        assert migrate(conn) >= 4
        assert migrate(conn) >= 4
        tables = {
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        assert "verification_runs" in tables
        assert "finding_verification_state" in tables
        conn.close()


def test_mcp_phase7_tools():
    assert len(list_phase4_tool_names()) == 21
    names = list_phase7_tool_names()
    assert len(names) == 7
    assert VERSION.startswith("0.7") or VERSION.startswith("0.")
    tm = getattr(mcp, "_tool_manager", None)
    registered = set(tm._tools.keys()) if tm and hasattr(tm, "_tools") else set()
    for n in names:
        assert n in registered


def test_cli_mcp_parity_plan():
    a = Assessment.new("http://localhost:9", "t")
    a.findings = [_finding("headers.csp")]
    save_assessment(a)
    via_svc = service.get_verification_plan(a.id, "headers.csp")
    via_core = verification_service.get_plan(a.id, "headers.csp")
    assert via_svc.get("finding_id") == via_core.get("finding_id") == "headers.csp"


def test_secret_redaction():
    assert "secret" not in redact_secrets("password=supersecretvalue999").lower() or "REDACTED" in redact_secrets(
        "password=supersecretvalue999"
    )
