"""Phase 16 — safe injection indicators + business-logic policy engine."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from security_coach.business_logic import (
    evaluate_replay,
    evaluate_transaction_integrity,
    evaluate_workflow_transition,
    load_business_policy,
)
from security_coach.injection import build_injection_scenarios, discover_inputs_from_inventory
from security_coach.injection.scenarios import sql_error_signatures
from security_coach.models import Status
from security_coach.openapi import build_operation_inventory, load_openapi_document
from security_coach.runner import run_assessment
from security_coach.static.analyzers.python_security import analyze_python_security

OPENAPI = Path(__file__).resolve().parents[1] / "fixtures" / "openapi_lab.json"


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


def test_input_discovery_from_openapi():
    inv = build_operation_inventory(load_openapi_document(OPENAPI))
    rows = discover_inputs_from_inventory(inv)
    assert rows
    assert any(r["location"] in {"path", "query", "body"} for r in rows)
    scenarios = build_injection_scenarios(rows, limit=8)
    assert scenarios
    assert all(s.get("fingerprint") for s in scenarios)


def test_sql_false_positive_http_500_without_signature():
    assert sql_error_signatures("internal error") == []
    assert sql_error_signatures("You have an error in your SQL syntax") 


class _InjLab(BaseHTTPRequestHandler):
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
        path, _, qs = self.path.partition("?")
        if path == "/search":
            if "q=%27" in qs or "q='" in qs or "%27" in qs:
                return self._json(
                    500,
                    {"error": "You have an error in your SQL syntax near '''"},
                )
            return self._json(200, {"ok": True})
        if path == "/files":
            if "file=sc_safe.txt" in qs:
                return self._json(200, {"content": "SECURITY_COACH_FIXTURE"})
            return self._json(404, {"error": "denied"})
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
            if "$gt" in data:
                return self._json(422, {"error": "unexpected property"})
            return self._json(200, data)
        if path == "/workflow/transition":
            # denied draft->paid
            if data.get("state") == "paid" and data.get("from") == "draft":
                return self._json(403, {"error": "denied", "state": "draft"})
            return self._json(200, {"state": data.get("state")})
        if path == "/cart/quote":
            if isinstance(data.get("quantity"), (int, float)) and data["quantity"] < 0:
                return self._json(422, {"error": "negative quantity"})
            return self._json(200, {"quantity": data.get("quantity"), "price": 9.99, "total": 9.99})
        if path == "/api/items":
            if not auth:
                return self._json(401, {"error": "auth"})
            key = self.headers.get("Idempotency-Key")
            if not hasattr(self.server, "_idem"):
                self.server._idem = {}  # type: ignore[attr-defined]
            store = self.server._idem  # type: ignore[attr-defined]
            if key and key in store:
                return self._json(200, store[key])
            obj = {"id": "item-1", "title": data.get("title")}
            if key:
                store[key] = obj
            return self._json(201, obj)
        if path.startswith("/api/items/") and path.endswith("/update"):
            if auth.endswith("role-b"):
                return self._json(403, {"error": "forbidden"})
            return self._json(200, {"ok": True})
        if path.endswith("/cleanup"):
            return self._json(200, {"ok": True})
        return self._json(404, {"error": "missing"})


def test_sql_indicator_fail_on_disclosure(mock_server):
    url = mock_server(_InjLab)
    a = run_assessment(
        url,
        authorized_by="qa-p16",
        allow_private=True,
        mode="auto",
        profile="comprehensive",
        allow_api_probes=True,
        api_base=url,
        openapi_path=str(OPENAPI),
        auth_config={
            "authorized_test_accounts": True,
            "sql_probe": {"path": "/search", "location": "query", "name": "q"},
        },
        check_ids=["inj.sql_indicator"],
    )
    f = _finding(a, "inj.sql_indicator")
    assert f.status == Status.FAIL
    assert f.evidence.get("sql_signatures")


def test_sql_indicator_blocked_without_scenario(mock_server):
    url = mock_server(_InjLab)
    a = run_assessment(
        url,
        authorized_by="qa-p16",
        allow_private=True,
        mode="auto",
        allow_api_probes=True,
        api_base=url,
        auth_config={"authorized_test_accounts": True},
        check_ids=["inj.sql_indicator"],
    )
    f = _finding(a, "inj.sql_indicator")
    assert f.status == Status.BLOCKED


def test_nosql_and_path_and_discovery(mock_server):
    url = mock_server(_InjLab)
    a = run_assessment(
        url,
        authorized_by="qa-p16",
        allow_private=True,
        mode="auto",
        allow_api_probes=True,
        api_base=url,
        openapi_path=str(OPENAPI),
        auth_config={
            "authorized_test_accounts": True,
            "api_post_path": "/api/echo",
            "path_traversal_fixture": {
                "path": "/files",
                "param": "file",
                "allowed_name": "sc_safe.txt",
                "deny_name": "../etc/passwd",
                "allowed_marker": "SECURITY_COACH_FIXTURE",
            },
        },
        check_ids=["inj.input_discovery", "inj.nosql_indicator", "inj.path_traversal_safe"],
    )
    assert _finding(a, "inj.input_discovery").status == Status.PASS
    assert _finding(a, "inj.nosql_indicator").status == Status.PASS
    assert _finding(a, "inj.path_traversal_safe").status == Status.PASS


def test_workflow_engine_unit():
    policy = {
        "workflow": {
            "denied_transitions": ["draft->paid"],
            "allowed_transitions": ["draft->submitted"],
        }
    }
    denied = evaluate_workflow_transition(
        policy=policy,
        initial_state="draft",
        attempted_transition="paid",
        resulting_state="draft",
        actor_role="a",
        http_status=403,
    )
    assert denied["status"] == "PASS"
    bad = evaluate_workflow_transition(
        policy=policy,
        initial_state="draft",
        attempted_transition="paid",
        resulting_state="paid",
        actor_role="a",
        http_status=200,
    )
    assert bad["status"] == "FAIL"
    missing = evaluate_workflow_transition(
        policy={},
        initial_state="draft",
        attempted_transition="paid",
        resulting_state=None,
        actor_role="a",
        http_status=200,
    )
    assert missing["status"] == "MANUAL"


def test_transaction_and_replay_unit():
    policy = {
        "transaction": {"reject_negative_quantity": True},
        "replay": {"expected": "idempotent_same_resource"},
    }
    assert (
        evaluate_transaction_integrity(
            policy=policy,
            submitted={"quantity": -1},
            accepted=None,
            http_status=422,
        )["status"]
        == "PASS"
    )
    assert (
        evaluate_transaction_integrity(
            policy=policy,
            submitted={"quantity": -1},
            accepted={"quantity": -1},
            http_status=200,
        )["status"]
        == "FAIL"
    )
    assert (
        evaluate_replay(
            policy=policy,
            first_status=201,
            second_status=200,
            first_resource_id="1",
            second_resource_id="1",
            idempotency_key_used=True,
        )["status"]
        == "PASS"
    )
    assert (
        evaluate_replay(
            policy=policy,
            first_status=201,
            second_status=201,
            first_resource_id="1",
            second_resource_id="2",
            idempotency_key_used=True,
        )["status"]
        == "FAIL"
    )


def test_busl_probes_live(mock_server):
    url = mock_server(_InjLab)
    auth = {
        "authorized_test_accounts": True,
        "test_environment": True,
        "allow_api_write_tests": True,
        "business_logic": {
            "allow_writes": True,
            "test_environment": True,
            "workflow": {
                "path": "/workflow/transition",
                "method": "POST",
                "actor_role": "a",
                "initial_state": "draft",
                "attempted": "paid",
                "body": {"from": "draft", "state": "paid"},
                "denied_transitions": ["draft->paid"],
            },
            "transaction": {
                "path": "/cart/quote",
                "actor_role": "owner",
                "submit": {"quantity": -1, "price": 1},
                "reject_negative_quantity": True,
            },
            "replay": {
                "path": "/api/items",
                "actor_role": "owner",
                "idempotency_key": "sc-idem-1",
                "body": {"title": "x"},
                "expected": "idempotent_same_resource",
            },
            "ownership": {
                "create_path": "/api/items",
                "modify_path": "/api/items/{id}/update",
                "cleanup_path": "/api/items/cleanup",
                "creator_role": "owner",
                "modifier_role": "b",
                "deny_cross_owner_modify": True,
                "create_body": {"title": "own"},
            },
        },
    }
    roles = {
        "a": {"token": "role-a", "owner_id": "user-a"},
        "owner": {"token": "owner-token", "owner_id": "user-a"},
        "b": {"token": "role-b", "owner_id": "user-b"},
    }
    a = run_assessment(
        url,
        authorized_by="qa-p16",
        allow_private=True,
        mode="auto",
        allow_api_probes=True,
        allow_api_write_tests=True,
        allow_authenticated=True,
        api_base=url,
        auth_config=auth,
        roles=roles,
        credentials={"token": "owner-token"},
        check_ids=[
            "busl.workflow_transition",
            "busl.transaction_integrity",
            "busl.replay_idempotency",
            "busl.multistep_ownership",
        ],
    )
    assert _finding(a, "busl.workflow_transition").status == Status.PASS
    assert _finding(a, "busl.transaction_integrity").status == Status.PASS
    assert _finding(a, "busl.replay_idempotency").status == Status.PASS
    assert _finding(a, "busl.multistep_ownership").status == Status.PASS


def test_busl_write_blocked_without_gate(mock_server):
    url = mock_server(_InjLab)
    a = run_assessment(
        url,
        authorized_by="qa-p16",
        allow_private=True,
        mode="auto",
        allow_api_probes=True,
        api_base=url,
        auth_config={
            "authorized_test_accounts": True,
            "business_logic": {
                "workflow": {
                    "path": "/workflow/transition",
                    "denied_transitions": ["draft->paid"],
                    "body": {"from": "draft", "state": "paid"},
                    "initial_state": "draft",
                    "attempted": "paid",
                }
            },
        },
        check_ids=["busl.workflow_transition"],
    )
    assert _finding(a, "busl.workflow_transition").status == Status.BLOCKED


def test_static_ssti_and_sql_mapping():
    files = [
        {
            "rel_path": "app.py",
            "text": "from jinja2 import Template\n\ndef f(user):\n    return Template(user).render()\n",
        }
    ]
    findings = analyze_python_security(files, rule_ids={"static.python.ssti"})
    assert any(f.check_id == "static.python.ssti" for f in findings)
    assert "WSTG-INJT-17" in findings[0].wstg_ids


def test_policy_load():
    p = load_business_policy({"business_logic": {"workflow": {"allowed_transitions": ["a->b"]}}})
    assert p["configured"] is True
    assert p["fingerprint"]
