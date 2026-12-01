"""Phase-2 safety/scope: metadata SSRF blocks, private deny, method gates, redirect revalidation."""

from __future__ import annotations

import inspect
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from security_coach.models import Status
from security_coach.probes.http import probe_url, scoped_request
from security_coach.result_policy import status_counts_as_pass_evidence
from security_coach.scope import ScopeError, assert_in_scope, private_targets_allowed


def test_metadata_ip_blocked():
    with pytest.raises(ScopeError):
        assert_in_scope("http://169.254.169.254/")


def test_metadata_google_internal_blocked():
    with pytest.raises(ScopeError):
        assert_in_scope("http://metadata.google.internal/")


def test_deny_private_blocks_loopback_unless_override(monkeypatch):
    monkeypatch.setenv("SECURITY_COACH_DENY_PRIVATE", "1")
    with pytest.raises(ScopeError):
        assert_in_scope("http://127.0.0.1/")

    with private_targets_allowed(True):
        decision = assert_in_scope("http://127.0.0.1/")
        assert decision.ok


def test_allow_private_false_denies_loopback_without_env(monkeypatch):
    """allow_private=False must force-deny; must not no-op to default-allow."""
    monkeypatch.delenv("SECURITY_COACH_DENY_PRIVATE", raising=False)
    monkeypatch.delenv("SECURITY_COACH_ALLOW_PRIVATE", raising=False)
    # Ambient default allows private
    assert assert_in_scope("http://127.0.0.1/").ok
    with private_targets_allowed(False):
        with pytest.raises(ScopeError):
            assert_in_scope("http://127.0.0.1/")
    # Policy restores after context
    assert assert_in_scope("http://127.0.0.1/").ok


def test_probe_url_rejects_post():
    out = probe_url("http://127.0.0.1/", method="POST")
    assert out.get("ok") is False
    assert out.get("error") == "method_not_allowed"


def test_scoped_request_rejects_delete():
    out = scoped_request("http://127.0.0.1/", method="DELETE")
    assert out.get("ok") is False
    assert out.get("error") == "method_not_allowed"


def test_methods_check_uses_scoped_request():
    from security_coach.checks import methods

    source = inspect.getsource(methods)
    assert "scoped_request" in source
    assert "urlopen" not in source
    assert "urllib.request" not in source


def test_redirect_to_metadata_denied():
    class _RedirectHandler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/")
            self.end_headers()

        def log_message(self, format, *args):  # noqa: A003
            return

    server = HTTPServer(("127.0.0.1", 0), _RedirectHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with private_targets_allowed(True):
            out = probe_url(f"http://127.0.0.1:{port}/", "/")
        assert out.get("ok") is False
        assert out.get("error") == "scope_redirect_denied"
    finally:
        server.shutdown()
        server.server_close()


def test_blocked_and_error_never_count_as_pass_evidence():
    assert status_counts_as_pass_evidence(Status.BLOCKED) is False
    assert status_counts_as_pass_evidence(Status.ERROR) is False
    assert status_counts_as_pass_evidence("Blocked") is False
    assert status_counts_as_pass_evidence("Error") is False
    assert status_counts_as_pass_evidence(Status.PASS) is True
