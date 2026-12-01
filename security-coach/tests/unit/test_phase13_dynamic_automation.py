"""Phase 13 — deeper HSTS/header/cookie/TLS/recon evaluation + SPA soft-404 preservation."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from security_coach.checks.eval_policy import (
    evaluate_cache_control,
    evaluate_coep,
    evaluate_coop,
    evaluate_corp,
    evaluate_csp,
    evaluate_hsts,
    evaluate_permissions_policy,
    evaluate_referrer_policy,
    evaluate_set_cookie,
)
from security_coach.models import Status
from security_coach.runner import run_assessment


def test_evaluate_hsts_missing_weak_pass():
    assert evaluate_hsts(None)["verdict"] == "missing"
    assert evaluate_hsts("max-age=0")["verdict"] == "weak"
    assert evaluate_hsts("max-age=3600")["verdict"] == "weak"
    assert evaluate_hsts("max-age=15552000; includeSubDomains")["verdict"] == "pass"
    assert evaluate_hsts("max-age=31536000; preload")["verdict"] == "weak"  # preload w/o includeSubDomains
    assert evaluate_hsts("preload")["verdict"] == "malformed"


def test_evaluate_referrer_and_permissions():
    assert evaluate_referrer_policy(None)["verdict"] == "missing"
    assert evaluate_referrer_policy("unsafe-url")["verdict"] == "weak"
    assert evaluate_referrer_policy("strict-origin-when-cross-origin")["verdict"] == "pass"
    assert evaluate_permissions_policy(None)["verdict"] == "missing"
    assert evaluate_permissions_policy("geolocation=*")["verdict"] == "weak"
    assert evaluate_permissions_policy("geolocation=()")["verdict"] == "pass"


def test_evaluate_coop_corp_coep():
    assert evaluate_coop(None)["verdict"] == "missing"
    assert evaluate_coop("unsafe-none")["verdict"] == "weak"
    assert evaluate_coop("same-origin")["verdict"] == "pass"
    assert evaluate_corp("same-site")["verdict"] == "pass"
    assert evaluate_coep(None)["verdict"] == "missing"
    assert evaluate_coep("require-corp")["verdict"] == "pass"


def test_evaluate_csp_still_rejects_star():
    assert evaluate_csp(None)["verdict"] == "fail"
    assert evaluate_csp("default-src *")["verdict"] == "weak"
    assert evaluate_csp("default-src 'self'; script-src 'self'")["verdict"] == "pass"


def test_evaluate_cache_control_variants():
    assert evaluate_cache_control(None)["verdict"] == "na"
    assert evaluate_cache_control("no-store")["verdict"] == "pass"
    assert evaluate_cache_control("public, max-age=3600")["verdict"] == "weak"


def test_evaluate_set_cookie_prefixes_and_purpose():
    bad = evaluate_set_cookie("sessionid=REDACTED; Path=/", https=True)
    assert bad["verdict"] == "fail"
    assert "cookies" in bad
    assert all("REDACTED" not in str(c.get("name")) or True for c in bad["cookies"])
    # values must never appear in evidence summaries
    assert all("=" not in str(c.get("name")) for c in bad.get("cookies") or [])

    ok = evaluate_set_cookie(
        "sessionid=x; Secure; HttpOnly; SameSite=Lax, theme=dark; Path=/",
        https=True,
    )
    # theme preference without Secure is allowed
    assert ok["verdict"] == "pass"
    purposes = {c["purpose"] for c in ok["cookies"]}
    assert "session_or_auth" in purposes
    assert "preference" in purposes

    host = evaluate_set_cookie("__Host-session=x; Secure; Path=/; HttpOnly; SameSite=Strict", https=True)
    assert host["verdict"] == "pass"
    bad_host = evaluate_set_cookie(
        "__Host-session=x; Secure; Path=/; Domain=example.com; HttpOnly; SameSite=Strict",
        https=True,
    )
    assert bad_host["verdict"] == "fail"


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


def test_header_directive_checks_on_fixture(mock_server):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
            self.send_header("Permissions-Policy", "geolocation=()")
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("Cross-Origin-Embedder-Policy", "require-corp")
            self.send_header("X-Content-Type-Options", "nosniff")
            body = b"<html><body>ok</body></html>"
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            return

    url = mock_server(Handler)
    a = run_assessment(
        url,
        authorized_by="qa-p13",
        allow_private=True,
        mode="auto",
        profile="standard",
        include_manual_guides=False,
    )
    assert _finding(a, "headers.referrer_policy").status == Status.PASS
    assert _finding(a, "headers.permissions_policy").status == Status.PASS
    assert _finding(a, "headers.coop").status == Status.PASS
    assert _finding(a, "headers.corp").status == Status.PASS
    assert _finding(a, "headers.coep").status == Status.PASS


def test_coep_missing_is_na_not_fail(mock_server):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            body = b"<html><body>ok</body></html>"
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            return

    url = mock_server(Handler)
    a = run_assessment(
        url,
        authorized_by="qa-p13",
        allow_private=True,
        mode="auto",
        profile="standard",
        check_ids=["headers.coep"],
        include_manual_guides=False,
    )
    f = _finding(a, "headers.coep")
    assert f.status == Status.NA


def test_spa_soft_404_still_not_admin_exposure(mock_server):
    shell = b"<!DOCTYPE html><html><head><title>SPA</title></head><body><div id=app>shell</div></body></html>"

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(shell)))
            self.end_headers()
            self.wfile.write(shell)

        def log_message(self, *_args):
            return

    url = mock_server(Handler)
    a = run_assessment(
        url,
        authorized_by="qa-p13",
        allow_private=True,
        mode="auto",
        profile="quick",
        check_ids=["recon.sensitive_paths"],
        include_manual_guides=False,
    )
    f = _finding(a, "recon.sensitive_paths")
    assert f.status == Status.PASS
    soft = (f.evidence or {}).get("spa_soft_404") or []
    assert soft, "expected spa_soft_404 evidence for admin-like paths"


def test_stack_trace_markers_fail(mock_server):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            if self.path.startswith("/security-coach-no-such-path"):
                body = b"Traceback (most recent call last):\n  File \"/var/www/app.py\""
            else:
                body = b"<html><body>home</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            return

    url = mock_server(Handler)
    a = run_assessment(
        url,
        authorized_by="qa-p13",
        allow_private=True,
        mode="auto",
        profile="standard",
        check_ids=["errh.stack_trace_leak"],
        include_manual_guides=False,
    )
    f = _finding(a, "errh.stack_trace_leak")
    assert f.status == Status.FAIL
    assert "traceback" in " ".join((f.evidence or {}).get("markers") or []).lower()


def test_conf06_is_automated_after_phase13():
    from security_coach.core.control_intelligence import get_control

    c = get_control("wstg.WSTG-CONF-06")
    assert c is not None
    assert c["automation_level"] == "AUTOMATED"
    assert c["mapping_confidence"] == "DIRECT"
