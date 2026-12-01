"""Phase 17 — browser/HTTP-DOM client-side probes."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

from security_coach.browser import (
    browser_backend_name,
    discover_client_surface,
    html_context_for_marker,
    run_browser_passive_assessment,
    validate_browser_navigation,
)
from security_coach.browser.engine import INERT_MARKER
from security_coach.models import Status
from security_coach.runner import run_assessment
from security_coach.scope import ScopeError

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "browser_lab" / "index.html"


def _serve(handler: type[BaseHTTPRequestHandler]) -> tuple[ThreadingHTTPServer, str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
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
    for s in servers:
        s.shutdown()
        s.server_close()


def _finding(a, check_id: str):
    for f in a.findings:
        if f.check_id == check_id:
            return f
    raise AssertionError(check_id)


class _BrowserLab(BaseHTTPRequestHandler):
    def log_message(self, *_a):
        return

    def do_GET(self):  # noqa: N802
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        q = (qs.get("q") or [""])[0]
        if parsed.path in ("/", "/index.html"):
            body = FIXTURE.read_bytes()
        elif parsed.path == "/reflect":
            # Intentionally unsafe reflection for FAIL fixture
            html = f"<html><body><div>{q}</div></body></html>".encode()
            body = html
        elif parsed.path == "/safe":
            from html import escape

            html = f"<html><body><div>{escape(q)}</div></body></html>".encode()
            body = html
        else:
            body = b"missing"
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def test_backend_default_http_dom():
    assert browser_backend_name() == "http_dom"


def test_validate_blocks_javascript_scheme():
    with pytest.raises(ScopeError):
        validate_browser_navigation("javascript:alert(1)")


def test_html_context_safe_vs_unsafe():
    safe = html_context_for_marker(f"<div>{INERT_MARKER}</div>", INERT_MARKER)
    assert safe["present"] is True
    assert safe["unsafe_html_interpretation"] is False
    unsafe = html_context_for_marker(f"<div><{INERT_MARKER}></div>", INERT_MARKER)
    assert unsafe["unsafe_html_interpretation"] is True


def test_discover_surface_from_fixture_html():
    html = FIXTURE.read_text(encoding="utf-8")
    surface = discover_client_surface(page_url="http://127.0.0.1/lab", html=html)
    assert surface["ok"] is True
    assert surface["inline_script_count"] >= 1
    analysis = surface["script_analysis"]
    assert analysis["postmessage"]["listeners"] >= 1
    assert "auth_token" in analysis["storage_keys"]
    assert analysis["sourcemaps"]
    assert analysis["flows"]


def test_browser_probes_on_unsafe_reflect(mock_server):
    url = mock_server(_BrowserLab)
    a = run_assessment(
        f"{url}/reflect",
        authorized_by="qa-p17",
        allow_private=True,
        mode="auto",
        allow_browser=True,
        check_ids=[
            "browser.discovery",
            "browser.dom_xss_marker",
            "browser.html_injection",
            "browser.postmessage",
            "browser.storage_keys",
            "browser.sourcemap_exposure",
            "browser.csp_effective",
            "browser.open_redirect",
        ],
    )
    assert _finding(a, "browser.discovery").status == Status.PASS
    assert _finding(a, "browser.html_injection").status == Status.FAIL
    assert _finding(a, "browser.dom_xss_marker").status == Status.FAIL


def test_browser_probes_on_safe_reflect(mock_server):
    url = mock_server(_BrowserLab)
    a = run_assessment(
        f"{url}/safe",
        authorized_by="qa-p17",
        allow_private=True,
        mode="auto",
        allow_browser=True,
        check_ids=["browser.html_injection", "browser.dom_xss_marker"],
    )
    assert _finding(a, "browser.html_injection").status == Status.PASS
    assert _finding(a, "browser.dom_xss_marker").status == Status.PASS


def test_browser_blocked_without_gate(mock_server):
    url = mock_server(_BrowserLab)
    a = run_assessment(
        url,
        authorized_by="qa-p17",
        allow_private=True,
        mode="auto",
        check_ids=["browser.discovery"],
    )
    assert _finding(a, "browser.discovery").status == Status.BLOCKED


def test_passive_assessment_fingerprint(mock_server):
    url = mock_server(_BrowserLab)
    assessment = run_browser_passive_assessment(url)
    assert assessment.backend == "http_dom"
    assert assessment.fingerprint
    assert assessment.surface.get("ok") is True
