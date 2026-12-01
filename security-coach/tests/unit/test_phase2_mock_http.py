"""Phase 2 — deterministic mock HTTP probes (no public websites)."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable

import pytest

from security_coach.models import Status
from security_coach.runner import run_assessment


def _serve(handler: type[BaseHTTPRequestHandler]) -> tuple[ThreadingHTTPServer, str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    return server, f"http://{host}:{port}"


@pytest.fixture
def mock_server():
    """Factory: start a ThreadingHTTPServer with a handler class; yield url; shutdown."""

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


def _assess(url: str, *, check_ids: list[str] | None = None, profile: str = "quick"):
    return run_assessment(
        url,
        authorized_by="qa-phase2",
        allow_private=True,
        mode="auto",
        profile=profile,
        check_ids=check_ids,
        include_manual_guides=False,
    )


class _BareHandler(BaseHTTPRequestHandler):
    """Minimal 200 OK — no security headers, no cookies, no CORS."""

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return

    def _send(self, code: int = 200, body: bytes = b"ok", headers: dict[str, str] | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path.startswith("/robots.txt"):
            self._send(404, b"missing")
            return
        if self.path.startswith("/.env"):
            self._send(404, b"missing")
            return
        self._send(200, b"hello")

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_OPTIONS(self) -> None:
        self._send(204, b"")


class _HardenedHandler(BaseHTTPRequestHandler):
    """Security headers + cookie flags present; private paths closed."""

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return

    def _root_headers(self) -> dict[str, str]:
        return {
            "Content-Security-Policy": "default-src 'self'",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Set-Cookie": "session=lab; HttpOnly; SameSite=Lax",
        }

    def _send(
        self,
        code: int = 200,
        body: bytes = b"ok",
        headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path.startswith("/robots.txt"):
            self._send(404, b"missing")
            return
        if self.path.startswith("/.env"):
            self._send(404, b"missing")
            return
        self._send(200, b"secure", self._root_headers())

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_OPTIONS(self) -> None:
        self._send(204, b"")


class _InsecureCookieHandler(_BareHandler):
    def do_GET(self) -> None:
        if self.path.startswith("/robots.txt") or self.path.startswith("/.env"):
            self._send(404, b"missing")
            return
        self._send(
            200,
            b"cookie",
            {"Set-Cookie": "session=plaintext"},
        )

    def do_HEAD(self) -> None:
        self.do_GET()


class _CorsWildcardHandler(_BareHandler):
    def do_GET(self) -> None:
        if self.path.startswith("/robots.txt") or self.path.startswith("/.env"):
            self._send(404, b"missing")
            return
        self._send(
            200,
            b"cors",
            {"Access-Control-Allow-Origin": "*"},
        )

    def do_HEAD(self) -> None:
        self.do_GET()


class _PreflightReflectHandler(_BareHandler):
    def do_OPTIONS(self) -> None:
        origin = self.headers.get("Origin") or "*"
        self._send(
            204,
            b"",
            {
                "Access-Control-Allow-Origin": origin,
                "Access-Control-Allow-Methods": "GET, OPTIONS",
            },
        )


class _ExposureOpenHandler(_BareHandler):
    def do_GET(self) -> None:
        if self.path.startswith("/robots.txt"):
            body = b"User-agent: *\nDisallow: /admin\nDisallow: /.env\n"
            self._send(200, body, {"Content-Type": "text/plain"})
            return
        if self.path.startswith("/.env"):
            body = b"DATABASE_URL=postgres://lab\nAPI_KEY=fake-lab-key\nSECRET_KEY=not-real\n"
            self._send(200, body, {"Content-Type": "text/plain"})
            return
        self._send(200, b"home")

    def do_HEAD(self) -> None:
        # EnvLeakCheck prefers HEAD; return 200 so GET body classification runs.
        if self.path.startswith("/.env"):
            self._send(200, b"")
            return
        if self.path.startswith("/robots.txt"):
            self._send(200, b"")
            return
        self._send(200, b"")


def test_missing_security_headers(mock_server: Callable[..., str]):
    url = mock_server(_BareHandler)
    a = _assess(
        url,
        check_ids=["headers.csp", "headers.xfo", "headers.nosniff"],
    )
    assert _finding(a, "headers.csp").status == Status.FAIL
    assert _finding(a, "headers.xfo").status == Status.FAIL
    assert _finding(a, "headers.nosniff").status == Status.FAIL


def test_present_security_headers(mock_server: Callable[..., str]):
    url = mock_server(_HardenedHandler)
    a = _assess(
        url,
        check_ids=["headers.csp", "headers.xfo", "headers.nosniff"],
    )
    assert _finding(a, "headers.csp").status == Status.PASS
    assert _finding(a, "headers.xfo").status == Status.PASS
    assert _finding(a, "headers.nosniff").status == Status.PASS


def test_cookie_flags_missing(mock_server: Callable[..., str]):
    url = mock_server(_InsecureCookieHandler)
    a = _assess(url, check_ids=["cookies.flags"])
    assert _finding(a, "cookies.flags").status == Status.FAIL


def test_cookie_flags_present(mock_server: Callable[..., str]):
    url = mock_server(_HardenedHandler)
    a = _assess(url, check_ids=["cookies.flags"])
    assert _finding(a, "cookies.flags").status == Status.PASS


def test_cors_wildcard_acao(mock_server: Callable[..., str]):
    url = mock_server(_CorsWildcardHandler)
    a = _assess(url, check_ids=["headers.cors_wildcard"])
    assert _finding(a, "headers.cors_wildcard").status == Status.FAIL
    assert (_finding(a, "headers.cors_wildcard").evidence or {}).get("acao") == "*"


def test_options_preflight_reflects_origin(mock_server: Callable[..., str]):
    url = mock_server(_PreflightReflectHandler)
    a = _assess(url, check_ids=["config.cors_preflight"])
    assert _finding(a, "config.cors_preflight").status == Status.FAIL


def test_robots_and_env_exposed(mock_server: Callable[..., str]):
    url = mock_server(_ExposureOpenHandler)
    a = _assess(url, check_ids=["recon.metafiles", "exposure.env"])
    assert _finding(a, "recon.metafiles").status == Status.FAIL
    assert _finding(a, "exposure.env").status == Status.FAIL


def test_robots_and_env_closed(mock_server: Callable[..., str]):
    url = mock_server(_HardenedHandler)
    a = _assess(url, check_ids=["recon.metafiles", "exposure.env"])
    assert _finding(a, "exposure.env").status == Status.PASS
    # 404 robots → not conclusive / N/A or PASS without sensitive tokens
    assert _finding(a, "recon.metafiles").status in (Status.PASS, Status.NA)


def test_quick_profile_against_mock(mock_server: Callable[..., str]):
    url = mock_server(_HardenedHandler)
    a = _assess(url, profile="quick")
    assert a.meta.get("profile") == "quick"
    ids = {f.check_id for f in a.findings if not str(f.check_id).startswith("manual.")}
    assert "headers.csp" in ids
    assert "cookies.flags" in ids
