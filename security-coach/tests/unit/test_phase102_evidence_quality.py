"""Phase 10.2 — evidence quality / SPA authz / static honesty regressions."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from security_coach.checks.eval_policy import classify_access_response
from security_coach.models import Status
from security_coach.result_policy import summarize_policy, validate_finding_status
from security_coach.runner import run_assessment
from security_coach.static import run_repo_assessment
from security_coach.static.analyzers.dependency_manifest import analyze_dependency_manifests
from security_coach.static.analyzers.dependency_sca import NOT_AFFECTED, analyze_dependency_advisories
from security_coach.static.snippet_redact import redact_snippet

SPA_SHELL = (
    b"<!DOCTYPE html><html><head><title>Demo SPA</title></head>"
    b"<body><div id='app'>shell</div></body></html>"
)
API_JSON = b'{"id":1,"role":"admin","email":"a@example.com"}'


def _serve(handler: type[BaseHTTPRequestHandler]) -> tuple[ThreadingHTTPServer, str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    return server, f"http://{host}:{port}"


@pytest.fixture
def mock_server():
    servers: list[ThreadingHTTPServer] = []

    def _start(handler: type[BaseHTTPRequestHandler]) -> str:
        server, url = _serve(handler)
        servers.append(server)
        return url

    yield _start
    for server in servers:
        server.shutdown()
        server.server_close()


def _finding(assessment, check_id: str):
    for f in assessment.findings:
        if f.check_id == check_id:
            return f
    raise AssertionError(f"missing finding for {check_id}")


class _SpaEverywhereHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return

    def do_GET(self) -> None:
        body = SPA_SHELL
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(SPA_SHELL)))
        self.end_headers()


class _HardenedMetaHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/robots.txt":
            self.send_response(404)
            self.end_headers()
            return
        if path == "/.env":
            self.send_response(404)
            self.end_headers()
            return
        body = SPA_SHELL
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self) -> None:
        self.do_GET()


class _AuthzSpaHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path.startswith("/api/object/"):
            body = API_JSON
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = SPA_SHELL
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def test_classify_access_404_not_denied():
    c = classify_access_response(404)
    assert c["class"] == "inconclusive"


def test_classify_access_spa_soft_404():
    shell = SPA_SHELL.decode()
    from security_coach.checks.eval_policy import _body_fp

    fp = _body_fp(shell)
    c = classify_access_response(200, body_snip=shell, content_type="text/html", baseline_fps={fp})
    assert c["class"] == "spa_soft_404"


def test_classify_access_json_granted():
    c = classify_access_response(
        200, body_snip=API_JSON.decode(), content_type="application/json"
    )
    assert c["class"] == "granted"


def test_metafiles_404_is_na_not_pass(mock_server):
    url = mock_server(_HardenedMetaHandler)
    a = run_assessment(
        url,
        authorized_by="qa-p102",
        allow_private=True,
        mode="auto",
        profile="quick",
        check_ids=["recon.metafiles"],
    )
    f = _finding(a, "recon.metafiles")
    assert f.status == Status.NA
    assert (f.evidence or {}).get("na_justification")


def test_authz_spa_admin_is_manual_not_pass(mock_server):
    url = mock_server(_AuthzSpaHandler)
    a = run_assessment(
        url,
        authorized_by="qa-p102",
        allow_private=True,
        mode="auto",
        profile="comprehensive",
        check_ids=["authz.vertical_admin"],
        allow_authenticated=True,
        auth_config={
            "admin_url": "/admin",
            "authorized_test_accounts": True,
        },
        roles={"a": {"token": "low-token"}},
    )
    f = _finding(a, "authz.vertical_admin")
    assert f.status == Status.MANUAL
    assert (f.evidence or {}).get("access_class") in ("spa_soft_404", "html_unconfirmed")


def test_authz_json_object_still_fails(mock_server):
    url = mock_server(_AuthzSpaHandler)
    a = run_assessment(
        url,
        authorized_by="qa-p102",
        allow_private=True,
        mode="auto",
        profile="comprehensive",
        check_ids=["authz.horizontal_idor"],
        allow_authenticated=True,
        auth_config={
            "object_url_template": "/api/object/{id}",
            "object_id_b": "99",
            "authorized_test_accounts": True,
        },
        roles={"a": {"token": "role-a"}, "b": {"object_id": "99"}},
    )
    f = _finding(a, "authz.horizontal_idor")
    assert f.status == Status.FAIL
    assert (f.evidence or {}).get("access_class") == "granted"


def test_api_auth_spa_shell_manual(mock_server):
    url = mock_server(_SpaEverywhereHandler)
    a = run_assessment(
        url,
        authorized_by="qa-p102",
        allow_private=True,
        mode="auto",
        profile="standard",
        check_ids=["api.auth_required"],
        allow_api_probes=True,
        api_base=url,
        auth_config={"api_protected_path": "/api/me"},
    )
    f = _finding(a, "api.auth_required")
    assert f.status == Status.MANUAL


def test_snippet_redacts_secret_shapes():
    raw = 'api_key = "sk_live_this_is_a_fake_test_key_12"; AKIAIOSFODNN7EXAMPLE'
    out = redact_snippet(raw)
    assert "sk_live_this_is_a_fake_test_key_12" not in out
    assert "AKIAIOSFODNN7EXAMPLE" not in out
    assert "***" in out or "AKIA***" in out or "sk_live_***" in out


def test_sca_clean_scan_emits_not_affected_outcome():
    safe = Path(__file__).resolve().parents[1] / "fixtures" / "static_safe"
    files = [
        {
            "rel_path": "requirements.txt",
            "text": (safe / "requirements.txt").read_text(encoding="utf-8"),
        }
    ]
    findings = analyze_dependency_advisories(files)
    assert findings
    assert all(f.status != Status.PASS for f in findings)
    assert any((f.evidence or {}).get("outcome") == NOT_AFFECTED for f in findings)


def test_deps_none_na_satisfies_policy():
    findings = analyze_dependency_manifests([{"rel_path": "readme.md", "text": "hi"}])
    assert findings
    assert findings[0].status == Status.NA
    assert validate_finding_status(findings[0]) == []
    assert summarize_policy(findings)["ok"] is True


def test_taint_severity_not_high_for_heuristic():
    a = run_repo_assessment(
        str(Path(__file__).resolve().parents[1] / "fixtures" / "static_vuln"),
        mode="auto",
        profile="comprehensive",
    )
    taint = [f for f in a.findings if f.check_id == "static.taint.http_to_sink"]
    assert taint
    assert taint[0].severity.value != "critical"
    assert taint[0].severity.value in ("medium", "low", "info")
    assert taint[0].evidence.get("confidence") == "LOW"


def test_static_rules_use_valid_injt_wstg_ids():
    from security_coach.static.rules import list_rules

    for rule in list_rules():
        for cid in rule.control_ids:
            assert "INPV" not in str(cid), rule.rule_id
    # Injection rules must reference catalog WSTG-INJT-* ids
    by_id = {r.rule_id: r for r in list_rules()}
    # Phase 16 mapping correction: SQL→INJT-04, command→INJT-11, SSRF→INJT-18
    assert "wstg.WSTG-INJT-04" in by_id["static.python.sql_injection"].control_ids
    assert "wstg.WSTG-INJT-11" in by_id["static.python.command_injection"].control_ids
    assert "wstg.WSTG-INJT-18" in by_id["static.python.ssrf_urlopen"].control_ids
    assert "wstg.WSTG-INJT-17" in by_id["static.python.ssti"].control_ids


def test_check_map_no_overclaim_cryp03_on_cookies():
    from security_coach.catalog import load_check_map

    cookies = load_check_map()["checks"]["cookies.flags"]
    assert "WSTG-CRYP-03" not in (cookies.get("wstg_ids") or [])
    sens = load_check_map()["checks"]["recon.sensitive_paths"]
    assert "WSTG-CONF-04" not in (sens.get("wstg_ids") or [])
    assert "WSTG-INFO-05" not in (sens.get("wstg_ids") or [])
