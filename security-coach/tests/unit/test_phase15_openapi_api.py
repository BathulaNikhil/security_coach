"""Phase 15 — OpenAPI parser + schema-driven API security fixtures."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from security_coach.models import Status
from security_coach.openapi import OpenAPIParseError, build_operation_inventory, load_openapi_document
from security_coach.runner import run_assessment

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "openapi_lab.json"


def test_load_openapi_json_inventory():
    doc = load_openapi_document(FIXTURE)
    inv = build_operation_inventory(doc)
    assert inv["operation_count"] >= 5
    assert inv["fingerprint"]
    assert inv["counts"]["auth_declared"] >= 1
    assert any(o["path"] == "/api/objects/{id}" for o in inv["operations"])


def test_external_ref_rejected():
    bad = {
        "openapi": "3.0.3",
        "info": {"title": "x", "version": "1"},
        "paths": {
            "/x": {
                "get": {
                    "responses": {
                        "200": {"$ref": "https://evil.example/schemas.json#/components/schemas/X"}
                    }
                }
            }
        },
    }
    with pytest.raises(OpenAPIParseError, match="external_ref"):
        load_openapi_document(bad)


def test_circular_ref_detected():
    doc = {
        "openapi": "3.0.3",
        "info": {"title": "c", "version": "1"},
        "paths": {},
        "components": {
            "schemas": {
                "A": {"$ref": "#/components/schemas/B"},
                "B": {"$ref": "#/components/schemas/A"},
            }
        },
    }
    # parse ok (scan only rejects non-local); inventory deref may hit circular via body — ensure resolve raises
    from security_coach.openapi.parser import resolve_local_ref

    loaded = load_openapi_document(doc)
    with pytest.raises(OpenAPIParseError, match="circular"):
        resolve_local_ref(loaded, "#/components/schemas/A")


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
    for s in servers:
        s.shutdown()
        s.server_close()


def _finding(a, check_id: str):
    for f in a.findings:
        if f.check_id == check_id:
            return f
    raise AssertionError(check_id)


class _ApiLab(BaseHTTPRequestHandler):
    def log_message(self, *_a):
        return

    def _json(self, code: int, obj: dict):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        path = self.path.split("?", 1)[0]
        auth = self.headers.get("Authorization") or ""
        if path == "/api/me":
            if auth.endswith("owner-token"):
                return self._json(200, {"id": "1", "email": "a@example.com", "password_hash": "x"})
            return self._json(401, {"error": "unauthorized"})
        if path.startswith("/api/objects/"):
            oid = path.rsplit("/", 1)[-1]
            if auth.endswith("role-a") and oid == "99":
                return self._json(200, {"id": "99", "owner_id": "user-b"})
            if auth.endswith("role-a"):
                return self._json(403, {"error": "forbidden"})
            return self._json(401, {"error": "unauthorized"})
        if path == "/admin/stats":
            if auth.endswith("admin-token"):
                return self._json(200, {"ok": True})
            return self._json(403, {"error": "forbidden"})
        return self._json(404, {"error": "missing"})

    def do_POST(self):  # noqa: N802
        path = self.path.split("?", 1)[0]
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(raw.decode())
        except json.JSONDecodeError:
            data = {}
        auth = self.headers.get("Authorization") or ""
        if path == "/api/echo":
            if "name" not in data:
                return self._json(422, {"error": "name required"})
            return self._json(200, {"name": data.get("name")})
        if path == "/api/items":
            if not auth.endswith("owner-token"):
                return self._json(403, {"error": "forbidden"})
            return self._json(201, {"id": "tmp", "title": data.get("title")})
        if path == "/api/items/cleanup":
            return self._json(200, {"ok": True})
        return self._json(404, {"error": "missing"})


def test_openapi_inventory_and_auth_enforcement(mock_server):
    url = mock_server(_ApiLab)
    a = run_assessment(
        url,
        authorized_by="qa-p15",
        allow_private=True,
        mode="auto",
        profile="comprehensive",
        allow_api_probes=True,
        api_base=url,
        openapi_path=str(FIXTURE),
        auth_config={"api_protected_path": "/api/me", "openapi_path": str(FIXTURE)},
        check_ids=["api.openapi_inventory", "api.openapi_auth_enforcement"],
        include_manual_guides=False,
    )
    inv = _finding(a, "api.openapi_inventory")
    assert inv.status == Status.PASS
    assert (inv.evidence or {}).get("fingerprint")
    auth = _finding(a, "api.openapi_auth_enforcement")
    assert auth.status == Status.PASS


def test_openapi_bola_and_bfla(mock_server):
    url = mock_server(_ApiLab)
    a = run_assessment(
        url,
        authorized_by="qa-p15",
        allow_private=True,
        mode="auto",
        profile="comprehensive",
        allow_api_probes=True,
        allow_authenticated=True,
        api_base=url,
        openapi_path=str(FIXTURE),
        auth_config={
            "authorized_test_accounts": True,
            "openapi_path": str(FIXTURE),
            "object_url_template": "/api/objects/{id}",
            "object_id_b": "99",
            "admin_url": "/admin/stats",
        },
        roles={
            "a": {"token": "role-a", "identity_id": "user-a", "role": "user"},
            "b": {"object_id": "99", "identity_id": "user-b"},
        },
        check_ids=["api.openapi_bola", "api.openapi_bfla"],
        include_manual_guides=False,
    )
    bola = _finding(a, "api.openapi_bola")
    assert bola.status == Status.FAIL
    assert (bola.evidence or {}).get("ownership", {}).get("confirmed_foreign_resource")
    assert _finding(a, "api.openapi_bfla").status == Status.PASS


def test_schema_input_and_excess_and_safe_write(mock_server):
    url = mock_server(_ApiLab)
    a = run_assessment(
        url,
        authorized_by="qa-p15",
        allow_private=True,
        mode="auto",
        profile="comprehensive",
        allow_api_probes=True,
        allow_authenticated=True,
        allow_api_write_tests=True,
        api_base=url,
        openapi_path=str(FIXTURE),
        credentials={"token": "owner-token"},
        auth_config={
            "authorized_test_accounts": True,
            "openapi_path": str(FIXTURE),
            "api_protected_path": "/api/me",
            "api_post_path": "/api/echo",
            "test_environment": True,
            "safe_write_path": "/api/items",
            "safe_write_cleanup_path": "/api/items/cleanup",
            "safe_write_body": {"title": "tmp"},
            "safe_write_cleanup_body": {"op": "cleanup"},
        },
        roles={
            "a": {"token": "role-a", "role": "user"},
            "owner": {"token": "owner-token", "role": "owner"},
        },
        check_ids=[
            "api.openapi_schema_input",
            "api.openapi_excess_exposure",
            "api.openapi_safe_write",
        ],
        include_manual_guides=False,
    )
    assert _finding(a, "api.openapi_schema_input").status == Status.PASS
    excess = _finding(a, "api.openapi_excess_exposure")
    assert excess.status == Status.FAIL  # password_hash sensitive name
    assert "password_hash" in ((excess.evidence or {}).get("sensitive_named_fields") or [])
    write = _finding(a, "api.openapi_safe_write")
    assert write.status == Status.PASS
    blob = json.dumps(write.evidence or {})
    assert "owner-token" not in blob


def test_write_blocked_without_gate(mock_server):
    url = mock_server(_ApiLab)
    a = run_assessment(
        url,
        authorized_by="qa-p15",
        allow_private=True,
        mode="auto",
        allow_api_probes=True,
        allow_authenticated=True,
        api_base=url,
        auth_config={"authorized_test_accounts": True, "test_environment": True},
        roles={"a": {"token": "role-a"}},
        check_ids=["api.openapi_safe_write"],
        include_manual_guides=False,
    )
    assert _finding(a, "api.openapi_safe_write").status == Status.BLOCKED
