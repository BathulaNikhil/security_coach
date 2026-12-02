"""Product audit follow-up tests — attestation on MCP probes, honesty header, Java fixture."""

from __future__ import annotations

from pathlib import Path

from security_coach.core.control_intelligence import all_controls, automation_breakdown
from security_coach.mcp import server as mcp_server
from security_coach.static import run_repo_assessment

VULN = Path(__file__).resolve().parents[1] / "fixtures" / "static_vuln"


def test_automation_breakdown_matches_control_rows():
    rows = {"AUTOMATED": 0, "PARTIAL": 0, "MANUAL": 0, "UNSUPPORTED": 0}
    for c in all_controls():
        lvl = str(c.get("automation_level") or "")
        if lvl in rows:
            rows[lvl] += 1
    br = automation_breakdown()
    assert br["AUTOMATED"] == rows["AUTOMATED"] == 25
    assert br["PARTIAL"] == rows["PARTIAL"] == 45
    assert br["MANUAL"] == rows["MANUAL"] == 134
    assert br["UNSUPPORTED"] == rows["UNSUPPORTED"] == 2


def test_mcp_probe_url_requires_authorization():
    out = mcp_server.probe_url_tool("http://127.0.0.1:9/", "/")
    assert out.get("ok") is False
    assert out.get("error") == "authorization_required"
    att = out.get("attestation") or {}
    assert att.get("surface") == "mcp"
    assert att.get("mode") in {"omitted_denied", "explicit_false", "denied"}


def test_mcp_score_http_basics_requires_authorization():
    out = mcp_server.score_http_basics_tool("http://127.0.0.1:9/")
    assert out.get("ok") is False
    assert out.get("error") == "authorization_required"


def test_mcp_browser_inspect_requires_authorization():
    out = mcp_server.security_coach_browser_inspect("http://127.0.0.1:9/")
    assert out.get("ok") is False
    assert out.get("error") == "authorization_required"


def test_java_sql_fixture_detected_under_comprehensive():
    a = run_repo_assessment(str(VULN), mode="auto", profile="comprehensive")
    ids = {f.check_id for f in a.findings}
    assert "static.java.sql_injection" in ids
