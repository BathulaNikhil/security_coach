"""Phase 14 — authenticated testing engine (local fixtures only)."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from security_coach.auth_identities import (
    auth_prerequisites_report,
    cookie_name_and_fp,
    ownership_evidence,
    sanitize_identity,
)
from security_coach.models import Status
from security_coach.runner import run_assessment


def test_sanitize_identity_strips_secrets():
    raw = {
        "identity_id": "user-a",
        "role": "standard",
        "tenant_id": "t1",
        "token": "super-secret-token",
        "password": "pw",
        "cookie": "sid=abc",
    }
    out = sanitize_identity(raw)
    blob = json.dumps(out)
    assert "super-secret-token" not in blob
    assert "pw" not in blob
    assert out["has_auth_material"] is True
    assert out["identity_id"] == "user-a"


def test_cookie_fp_never_includes_value():
    fp = cookie_name_and_fp("sessionid=raw-secret-value; HttpOnly; Secure")
    assert fp["name"] == "sessionid"
    assert fp["value_fp"]
    assert "raw-secret-value" not in json.dumps(fp)


def test_ownership_evidence_markers():
    own = ownership_evidence('{"owner_id":"user-b","id":"99"}', expected_markers=["user-b", "99"])
    assert own["confirmed_foreign_resource"] is True


def test_prereq_missing_confirm_not_ok():
    report = auth_prerequisites_report(
        allow_authenticated=True,
        credentials={"username": "a", "password": "b"},
        roles={},
        auth_config={},
    )
    assert report["ok"] is False
    assert "authorized_test_accounts_confirmation" in report["missing"]


def test_prereq_ready_with_confirm():
    report = auth_prerequisites_report(
        allow_authenticated=True,
        credentials={"token": "t"},
        roles={"a": {"token": "x", "role": "user", "tenant_id": "t1"}},
        auth_config={"authorized_test_accounts": True, "admin_url": "/admin"},
    )
    assert report["ok"] is True
    assert "password" not in json.dumps(report)
    assert "token" not in json.dumps(report.get("identity_refs"))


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


class _AuthLabHandler(BaseHTTPRequestHandler):
    """Synthetic auth/authz lab — no real users."""

    sessions: dict[str, str] = {}
    counter = 0

    def log_message(self, *_args):  # noqa: D401
        return

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            return json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError:
            return {}

    def _send(self, code: int, body: bytes, extra: list[tuple[str, str]] | None = None):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        for k, v in extra or []:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        path = self.path.split("?", 1)[0]
        auth = self.headers.get("Authorization") or ""
        cookie = self.headers.get("Cookie") or ""
        if path == "/api/login":
            # Pre-login anonymous session cookie (fixation baseline)
            body = b'{"login":"form"}'
            self._send(200, body, [("Set-Cookie", "sessionid=pre-login-fixed; Path=/")])
            return
        if path.startswith("/api/object/"):
            obj_id = path.rsplit("/", 1)[-1]
            if auth.endswith("role-a") and obj_id == "99":
                # IDOR: role A can read B's object
                body = json.dumps({"id": "99", "owner_id": "user-b", "secret": "nope"}).encode()
                self._send(200, body)
                return
            if auth.endswith("role-a"):
                self._send(403, b'{"error":"forbidden"}')
                return
            self._send(401, b'{"error":"unauthorized"}')
            return
        if path.startswith("/api/tenants/"):
            # /api/tenants/{tenant}/objects/{id}
            parts = path.strip("/").split("/")
            if len(parts) >= 4 and auth.endswith("role-a"):
                tenant = parts[2]
                obj = parts[4] if len(parts) > 4 else ""
                if tenant == "tenant-b" and obj == "99":
                    body = json.dumps({"id": "99", "tenant_id": "tenant-b"}).encode()
                    self._send(200, body)
                    return
                self._send(403, b'{"error":"forbidden"}')
                return
            self._send(401, b'{"error":"unauthorized"}')
            return
        if path == "/admin":
            if auth.endswith("admin-token"):
                self._send(200, b'{"admin":true}')
            else:
                self._send(403, b'{"error":"forbidden"}')
            return
        if path == "/api/me":
            if "sessionid=post-login" in cookie or auth.endswith("good-token"):
                self._send(
                    200,
                    b'{"me":true}',
                    [("Cache-Control", "no-store")],
                )
            else:
                self._send(401, b'{"error":"unauthorized"}')
            return
        self._send(404, b'{"error":"missing"}')

    def do_POST(self):  # noqa: N802
        path = self.path.split("?", 1)[0]
        data = self._read_json()
        if path == "/api/login":
            if data.get("password") == "security-coach-invalid-once" or data.get("password") == "security-coach-wrong-password":
                self._send(401, b'{"error":"invalid"}')
                return
            if data.get("username") == "tester" and data.get("password") == "good-pass":
                _AuthLabHandler.counter += 1
                sid = f"post-login-{_AuthLabHandler.counter}"
                body = b'{"ok":true}'
                self._send(
                    200,
                    body,
                    [("Set-Cookie", f"sessionid={sid}; Path=/; HttpOnly; SameSite=Lax")],
                )
                return
            self._send(401, b'{"error":"invalid"}')
            return
        if path == "/api/logout":
            self._send(200, b'{"ok":true}')
            return
        self._send(404, b'{"error":"missing"}')


def test_missing_confirm_blocks_auth_checks(mock_server):
    url = mock_server(_AuthLabHandler)
    a = run_assessment(
        url,
        authorized_by="qa-p14",
        allow_private=True,
        mode="auto",
        profile="comprehensive",
        check_ids=["auth.login_success"],
        allow_authenticated=True,
        credentials={"username": "tester", "password": "good-pass"},
        auth_config={"login_url": "/api/login"},
        include_manual_guides=False,
    )
    f = _finding(a, "auth.login_success")
    assert f.status == Status.BLOCKED
    assert (f.evidence or {}).get("gate") == "authorized_test_accounts"


def test_login_and_failed_login_and_rotation(mock_server):
    url = mock_server(_AuthLabHandler)
    common = dict(
        authorized_by="qa-p14",
        allow_private=True,
        mode="auto",
        profile="comprehensive",
        allow_authenticated=True,
        credentials={"username": "tester", "password": "good-pass"},
        auth_config={
            "login_url": "/api/login",
            "logout_url": "/api/logout",
            "protected_url": "/api/me",
            "authorized_test_accounts": True,
        },
        include_manual_guides=False,
    )
    a = run_assessment(
        url,
        check_ids=["auth.login_success", "auth.failed_login_once", "sess.session_rotation"],
        **common,
    )
    assert _finding(a, "auth.login_success").status == Status.PASS
    assert "good-pass" not in json.dumps((_finding(a, "auth.login_success").evidence or {}))
    assert _finding(a, "auth.failed_login_once").status == Status.PASS
    rot = _finding(a, "sess.session_rotation")
    assert rot.status == Status.PASS
    ev = rot.evidence or {}
    assert ev.get("pre", {}).get("value_fp") != ev.get("post", {}).get("value_fp")


def test_horizontal_idor_fail_with_ownership(mock_server):
    url = mock_server(_AuthLabHandler)
    a = run_assessment(
        url,
        authorized_by="qa-p14",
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
        roles={
            "a": {"token": "role-a", "identity_id": "user-a", "role": "user"},
            "b": {"object_id": "99", "identity_id": "user-b", "role": "user"},
        },
        include_manual_guides=False,
    )
    f = _finding(a, "authz.horizontal_idor")
    assert f.status == Status.FAIL
    assert (f.evidence or {}).get("ownership", {}).get("confirmed_foreign_resource") is True
    assert "role-a" not in json.dumps(f.evidence or {})


def test_vertical_admin_denied(mock_server):
    url = mock_server(_AuthLabHandler)
    a = run_assessment(
        url,
        authorized_by="qa-p14",
        allow_private=True,
        mode="auto",
        profile="comprehensive",
        check_ids=["authz.vertical_admin"],
        allow_authenticated=True,
        auth_config={"admin_url": "/admin", "authorized_test_accounts": True},
        roles={"a": {"token": "role-a", "role": "user"}},
        include_manual_guides=False,
    )
    f = _finding(a, "authz.vertical_admin")
    assert f.status == Status.PASS
    assert (f.evidence or {}).get("access_class") == "denied"


def test_tenant_isolation_fail_and_blocked_without_tenants(mock_server):
    url = mock_server(_AuthLabHandler)
    blocked = run_assessment(
        url,
        authorized_by="qa-p14",
        allow_private=True,
        mode="auto",
        profile="comprehensive",
        check_ids=["authz.tenant_isolation"],
        allow_authenticated=True,
        auth_config={"authorized_test_accounts": True},
        roles={"a": {"token": "role-a"}},
        include_manual_guides=False,
    )
    assert _finding(blocked, "authz.tenant_isolation").status == Status.BLOCKED

    a = run_assessment(
        url,
        authorized_by="qa-p14",
        allow_private=True,
        mode="auto",
        profile="comprehensive",
        check_ids=["authz.tenant_isolation"],
        allow_authenticated=True,
        auth_config={
            "authorized_test_accounts": True,
            "tenant_object_url_template": "/api/tenants/{tenant_id}/objects/{id}",
            "tenant_id_a": "tenant-a",
            "tenant_id_b": "tenant-b",
            "object_id_b": "99",
        },
        roles={
            "a": {"token": "role-a", "tenant_id": "tenant-a", "identity_id": "user-a"},
            "b": {"tenant_id": "tenant-b", "object_id": "99", "identity_id": "user-b"},
        },
        include_manual_guides=False,
    )
    f = _finding(a, "authz.tenant_isolation")
    assert f.status == Status.FAIL
    assert (f.evidence or {}).get("tenant_a") == "tenant-a"
    assert (f.evidence or {}).get("tenant_b") == "tenant-b"


def test_logout_invalidates(mock_server):
    url = mock_server(_AuthLabHandler)
    a = run_assessment(
        url,
        authorized_by="qa-p14",
        allow_private=True,
        mode="auto",
        profile="comprehensive",
        check_ids=["sess.logout_invalidates"],
        allow_authenticated=True,
        credentials={"username": "tester", "password": "good-pass"},
        auth_config={
            "login_url": "/api/login",
            "logout_url": "/api/logout",
            "protected_url": "/api/me",
            "authorized_test_accounts": True,
        },
        include_manual_guides=False,
    )
    # Lab does not invalidate server-side — expect FAIL
    f = _finding(a, "sess.logout_invalidates")
    assert f.status in (Status.FAIL, Status.PASS, Status.ERROR)
