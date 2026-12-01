"""Regression: SPA soft-404 must not be reported as exposed admin panels."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from security_coach.models import Status
from security_coach.runner import run_assessment

SPA_SHELL = (
    b"<!DOCTYPE html><html><head><title>Demo SPA</title></head>"
    b"<body><div id='app'>shell</div></body></html>"
)
WP_ADMIN = (
    b"<!DOCTYPE html><html><head><title>WordPress</title></head>"
    b"<body><form action='/wp-login.php'>wp-login WordPress admin</form></body></html>"
)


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


class _SpaSoft404Handler(BaseHTTPRequestHandler):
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


class _RealWpAdminHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path.rstrip("/").endswith("wp-admin") or path.startswith("/wp-admin"):
            body = WP_ADMIN
        else:
            body = SPA_SHELL
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self) -> None:
        self.do_GET()


def test_spa_soft_404_admin_paths_are_pass(mock_server):
    url = mock_server(_SpaSoft404Handler)
    a = run_assessment(
        url,
        authorized_by="qa-spa",
        allow_private=True,
        mode="auto",
        profile="quick",
        check_ids=["recon.sensitive_paths"],
        include_manual_guides=False,
    )
    f = _finding(a, "recon.sensitive_paths")
    assert f.status == Status.PASS
    evidence = f.evidence or {}
    soft = evidence.get("spa_soft_404") or []
    assert soft, "expected spa_soft_404 evidence"
    assert all(h.get("reason") == "spa_soft_404" for h in soft)
    assert "SPA" in (f.detail or "") or "soft-404" in (f.detail or "")


def test_distinct_wp_admin_html_still_fails(mock_server):
    url = mock_server(_RealWpAdminHandler)
    a = run_assessment(
        url,
        authorized_by="qa-wp",
        allow_private=True,
        mode="auto",
        profile="quick",
        check_ids=["recon.sensitive_paths"],
        include_manual_guides=False,
    )
    f = _finding(a, "recon.sensitive_paths")
    assert f.status == Status.FAIL
    hits = (f.evidence or {}).get("hits") or []
    assert any(h.get("reason") == "admin_surface" for h in hits)
