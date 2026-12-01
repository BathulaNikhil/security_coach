"""Phase 2 — one failing probe must not abort the assessment."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from security_coach.checks.base import all_checks
from security_coach.models import Status
from security_coach.runner import run_assessment


class _OkHandler(BaseHTTPRequestHandler):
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
        if self.path.startswith("/.env") or self.path.startswith("/robots.txt"):
            self._send(404, b"missing")
            return
        self._send(
            200,
            b"ok",
            {
                "Content-Security-Policy": "default-src 'self'",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
            },
        )

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_OPTIONS(self) -> None:
        self._send(204, b"")


def test_probe_exception_isolated(monkeypatch):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _OkHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    url = f"http://{host}:{port}"

    boom_id = "headers.csp"
    target = next(
        c
        for c in all_checks()
        if (getattr(getattr(c, "spec", None), "check_id", None) or getattr(c, "check_id", ""))
        == boom_id
    )

    def _raise(_ctx):
        raise RuntimeError("intentional probe fault")

    monkeypatch.setattr(target, "run", _raise)

    try:
        a = run_assessment(
            url,
            authorized_by="qa-phase2",
            allow_private=True,
            mode="auto",
            check_ids=["headers.csp", "headers.xfo", "headers.nosniff"],
            include_manual_guides=False,
        )
        by_id = {f.check_id: f for f in a.findings if f.check_id in {boom_id, "headers.xfo", "headers.nosniff"}}
        assert by_id[boom_id].status == Status.ERROR
        assert "probe_exception" in (by_id[boom_id].detail or "")
        assert by_id["headers.xfo"].status == Status.PASS
        assert by_id["headers.nosniff"].status == Status.PASS
        assert a.meta.get("probe_errors", 0) >= 1
    finally:
        server.shutdown()
        server.server_close()
