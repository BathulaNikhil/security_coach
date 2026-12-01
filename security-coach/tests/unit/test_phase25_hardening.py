"""Phase 25 — coverage axes, SQL detection, isolation honesty, profile limits, lab harness gate."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from security_coach.models import Status
from security_coach.remediation.workspace import create_workspace
from security_coach.services.coverage_report import build_coverage_report
from security_coach.static import run_repo_assessment
from security_coach.static.analyzers.python_security import analyze_python_security
from security_coach.static.profiles import profile_limitations

ROOT = Path(__file__).resolve().parents[2]
VULN = ROOT / "tests" / "fixtures" / "static_vuln"
SAFE = ROOT / "tests" / "fixtures" / "static_safe"
HARNESS = ROOT / "scripts" / "live_lab_harness.py"


def test_coverage_metric_axes_distinct():
    report = build_coverage_report()
    assert report["ok"] is True
    axes = report["metric_axes"]
    for key in (
        "theoretical_feasibility",
        "implemented_probes",
        "automation_classification",
        "validated_assessment_coverage",
    ):
        assert key in axes, key
        assert axes[key]["axis"] == key
    assert axes["validated_assessment_coverage"]["measured"] is False
    assert axes["automation_classification"]["AUTOMATED"] == report["automation_classification"]["AUTOMATED"]
    assert any("theoretical_feasibility" in lim for lim in report["limitations"])


def test_sql_sink_and_assignment_detection_fp_fn():
    """Vulnerable fixtures must detect; secure parameterized must not (false-positive check)."""
    vuln_text = (VULN / "sql_injection.py").read_text(encoding="utf-8")
    safe_text = (SAFE / "sql_injection.py").read_text(encoding="utf-8")
    vuln = analyze_python_security(
        [{"rel_path": "sql_injection.py", "text": vuln_text}],
        rule_ids={"static.python.sql_injection"},
    )
    safe = analyze_python_security(
        [{"rel_path": "sql_injection.py", "text": safe_text}],
        rule_ids={"static.python.sql_injection"},
    )
    assert len(vuln) >= 5, f"expected multiple SQL findings, got {len(vuln)}"
    confs = {(f.evidence or {}).get("confidence") for f in vuln}
    assert "HIGH" in confs
    assert "LOW" in confs  # assignment-only
    assert safe == [], f"false positives on safe SQL: {safe}"

    # Repo-level regression
    a_v = run_repo_assessment(str(VULN), mode="auto", profile="standard")
    a_s = run_repo_assessment(str(SAFE), mode="auto", profile="standard")
    assert any(f.check_id == "static.python.sql_injection" for f in a_v.findings)
    assert not any(
        f.check_id == "static.python.sql_injection" and f.status == Status.FAIL for f in a_s.findings
    )


def test_bound_parameter_execute_not_flagged():
    text = 'cursor.execute("SELECT * FROM t WHERE id = ?", (x,))\n'
    findings = analyze_python_security(
        [{"rel_path": "ok.py", "text": text}],
        rule_ids={"static.python.sql_injection"},
    )
    assert findings == []


def test_profile_limitations_quick_excludes_sql():
    lim = profile_limitations("quick")
    assert lim["absence_is_not_pass"] is True
    assert lim["rules_excluded_count"] > 0
    assert "static.python.sql_injection" in lim["rules_excluded_sample"] or lim["rules_excluded_count"] >= 1
    a = run_repo_assessment(str(VULN), mode="auto", profile="quick")
    assert "profile_limitations" in (a.meta or {})
    assert a.meta["profile_limitations"]["profile"] == "quick"
    ids = {f.check_id for f in a.findings}
    assert "static.python.sql_injection" not in ids


def test_workspace_isolation_claims_and_source_untouched(tmp_path, monkeypatch):
    monkeypatch.setenv("SECURITY_COACH_WORKSPACES", str(tmp_path / "ws"))
    src = tmp_path / "src"
    src.mkdir()
    (src / "app.py").write_text("print(1)\n", encoding="utf-8")
    before = (src / "app.py").read_text(encoding="utf-8")
    out = create_workspace(source_repo=src, operator="phase25")
    assert out["ok"] is True
    ws = out["workspace"]
    assert ws["isolation_mechanism"] == "directory_copy"
    assert ws["isolation_claims"]["os_sandbox"] is False
    assert ws["isolation_claims"]["uuid_path_jail"] is True
    assert ws["source_integrity"]["fingerprint_unchanged_after_copy"] is True
    assert (src / "app.py").read_text(encoding="utf-8") == before
    assert "Directory copy" in (out.get("limitation") or "")


def test_live_lab_harness_refuses_without_authorization():
    env = {**os.environ}
    env.pop("SECURITY_COACH_LAB_AUTHORIZED", None)
    env.pop("SECURITY_COACH_LAB_URL", None)
    proc = subprocess.run(
        [sys.executable, str(HARNESS)],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(ROOT),
        check=False,
    )
    assert proc.returncode == 2
    data = json.loads(proc.stdout)
    assert data["status"] == "REFUSED"
    assert data["gate"]["authorized"] is False
