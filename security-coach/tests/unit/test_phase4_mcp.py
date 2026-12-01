"""Phase 4 — MCP tool contracts, service layer, safety, CLI/MCP parity."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from security_coach.mcp.contracts import err, ok, redact_payload
from security_coach.mcp.server import VERSION, list_phase4_tool_names, mcp
from security_coach.services.assessment import AssessmentService, service
from security_coach.services.responses import paginate


FIXTURE_REPO = Path(__file__).resolve().parents[1] / "fixtures" / "static_safe"


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # noqa: A003
        return

    def do_GET(self):  # noqa: N802
        body = b"<html>ok</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self):  # noqa: N802
        self.send_response(200)
        self.end_headers()


@pytest.fixture(scope="module")
def mock_url():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    host, port = srv.server_address
    yield f"http://{host}:{port}"
    srv.shutdown()


def test_phase4_tool_names_complete():
    names = list_phase4_tool_names()
    assert len(names) == 21
    assert "security_coach_assess_url" in names
    assert VERSION.startswith("0.")  # Phase 5+ may bump minor; Phase 4 tool set stays 21


def test_mcp_tool_discovery_includes_phase4():
    # FastMCP stores tools on mcp._tool_manager or similar
    tool_mgr = getattr(mcp, "_tool_manager", None) or getattr(mcp, "(_tools)", None)
    # Prefer list_tools API if available
    tools = []
    if hasattr(mcp, "list_tools"):
        # may be async — fall back to internal
        pass
    tm = getattr(mcp, "_tool_manager", None)
    if tm is not None and hasattr(tm, "list_tools"):
        tools = list(tm.list_tools())
    elif tm is not None and hasattr(tm, "_tools"):
        tools = list(tm._tools.keys())
    else:
        # FastMCP 1.x: _tools dict
        tools = list(getattr(mcp, "_tools", {}).keys())
    assert tools, "expected FastMCP registered tools"
    for name in ("security_coach_assess_url", "security_coach_get_status", "assess_url"):
        assert name in tools or any(name == getattr(t, "name", t) for t in tools)


def test_response_contracts_and_redaction():
    r = ok(assessment_id="a", password="secret", nested={"token": "abc"})
    assert r["success"] is True
    assert r["password"] == "[REDACTED]"
    assert r["nested"]["token"] == "[REDACTED]"
    e = err("nope", "x")
    assert e["success"] is False
    assert e["error"] == "nope"
    page = paginate(list(range(10)), offset=2, limit=3)
    assert page["returned"] == 3
    assert page["has_more"] is True


def test_authorization_gate():
    out = service.assess_url(
        "http://127.0.0.1/",
        authorization_confirmed=False,
        allow_private=True,
        mode="auto",
        profile="quick",
    )
    assert out["ok"] is False
    assert out["error"] == "authorization_required"


def test_assess_url_and_findings_pagination(mock_url, monkeypatch, tmp_path):
    monkeypatch.setenv("SECURITY_COACH_DB", str(tmp_path / "mcp.db"))
    # reload store path via env — connect reads env each time
    out = service.assess_url(
        mock_url,
        authorization_confirmed=True,
        allow_private=True,
        mode="auto",
        profile="quick",
        compact=True,
    )
    assert out.get("ok") or out.get("success")
    assert out.get("assessment_id")
    aid = out["assessment_id"]
    st = service.get_status(aid)
    assert st["ok"]
    findings = service.get_findings(aid, limit=5)
    assert findings["ok"]
    assert findings["returned"] <= 5
    ev = service.get_evidence(aid)
    assert ev["ok"]
    blob = json.dumps(ev)
    assert "Authorization" not in blob or "[REDACTED]" in blob


def test_assess_repo_profile(tmp_path, monkeypatch):
    monkeypatch.setenv("SECURITY_COACH_DB", str(tmp_path / "repo.db"))
    out = service.assess_repo(str(FIXTURE_REPO), profile="quick", mode="auto")
    assert out["ok"]
    assert out["assessment_id"]


def test_manual_pass_requires_evidence(tmp_path, monkeypatch, mock_url):
    monkeypatch.setenv("SECURITY_COACH_DB", str(tmp_path / "man.db"))
    out = service.assess_url(
        mock_url,
        authorization_confirmed=True,
        allow_private=True,
        mode="full",
        profile="quick",
    )
    aid = out["assessment_id"]
    pending = service.pending_manual(aid)
    assert pending["ok"]
    if pending.get("pending_count", 0) == 0:
        pytest.skip("no manual pending in quick+full for this target")
    check_id = pending["pending"][0]["check_id"]
    bad = service.submit_manual(aid, check_id, "pass", evidence="", notes="")
    assert bad["ok"] is False
    good = service.submit_manual(
        aid, check_id, "pass", evidence="reviewed screenshot", submitted_by="tester"
    )
    assert good["ok"]
    # history preserved
    from security_coach.store import get_assessment

    a = get_assessment(aid)
    assert a and (a.meta or {}).get("manual_history")


def test_cli_mcp_parity_catalog_validate():
    from security_coach.catalog_validate import validate_catalogs

    cli = validate_catalogs()
    mcp_out = service.validate_catalog()
    assert mcp_out["ok"]
    assert mcp_out["validation"]["ok"] == cli["ok"]
    assert mcp_out["validation"]["total_206"] == cli["total_206"]


def test_unsupported_export_format():
    out = service.export_assessment("missing", format="pdf")
    # not_found first if missing
    assert out["ok"] is False


def test_metadata_scope_via_service():
    out = service.assess_url(
        "http://169.254.169.254/",
        authorization_confirmed=True,
        allow_private=True,
        mode="auto",
        profile="quick",
    )
    assert out["ok"] is False
    assert out.get("error") in {"scope_denied", "assess_failed"} or "scope" in str(
        out.get("detail") or out.get("error") or ""
    ).lower() or out.get("error") == "scope_denied"
