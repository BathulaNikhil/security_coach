"""Phase 2 — API probe gate with local mock HTTP (no public sites)."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from security_coach.models import Status
from security_coach.runner import run_assessment

_API_IDS = [
    "api.https_only",
    "api.cors_credentialed",
    "api.auth_required",
    "api.rate_limit_hint",
    "api.content_type_enforce",
    "api.mass_assignment_safe",
]


class _OkHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return

    def _send(self, code: int = 200, body: bytes = b"ok") -> None:
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self) -> None:
        self._send(200, b'{"ok":true}')

    def do_HEAD(self) -> None:
        self._send(200, b"")

    def do_OPTIONS(self) -> None:
        self._send(204, b"")

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        self._send(200, b'{"ok":true}')


def _start() -> tuple[ThreadingHTTPServer, str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _OkHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    return server, f"http://{host}:{port}"


def test_api_checks_blocked_without_allow_api_probes():
    server, url = _start()
    try:
        a = run_assessment(
            url,
            authorized_by="qa-phase2",
            allow_private=True,
            mode="auto",
            check_ids=_API_IDS,
            allow_api_probes=False,
            include_manual_guides=False,
        )
        api_findings = [f for f in a.findings if f.check_id.startswith("api.")]
        assert len(api_findings) == len(_API_IDS)
        for f in api_findings:
            assert f.status == Status.BLOCKED
            assert (f.evidence or {}).get("gate") == "allow_api_probes"
    finally:
        server.shutdown()
        server.server_close()


def test_api_checks_not_gate_blocked_with_allow_api_probes():
    server, url = _start()
    try:
        a = run_assessment(
            url,
            authorized_by="qa-phase2",
            allow_private=True,
            mode="auto",
            check_ids=_API_IDS,
            allow_api_probes=True,
            include_manual_guides=False,
        )
        api_findings = [f for f in a.findings if f.check_id.startswith("api.")]
        assert len(api_findings) == len(_API_IDS)
        gate_blocked = [
            f
            for f in api_findings
            if f.status == Status.BLOCKED and (f.evidence or {}).get("gate") == "allow_api_probes"
        ]
        assert gate_blocked == []
        # At least one probe must have left the gate (Pass/Fail/Error/N/A/Blocked-other).
        assert any(f.status != Status.BLOCKED or (f.evidence or {}).get("gate") != "allow_api_probes" for f in api_findings)
    finally:
        server.shutdown()
        server.server_close()
