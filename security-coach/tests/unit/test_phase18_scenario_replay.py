"""Phase 18 — scenario replay, evidence comparison, client artifact probes."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

import pytest

from security_coach.browser.discovery import discover_client_surface
from security_coach.mcp import server as mcp_server
from security_coach.models import Assessment, Finding, Severity, Status
from security_coach.runner import run_assessment
from security_coach.store import save_assessment
from security_coach.verification.scenario_compare import (
    CHANGED,
    FIXED,
    INCONCLUSIVE,
    NOT_COMPARABLE,
    REGRESSED,
    UNCHANGED,
    compare_scenario_evidence,
    normalize_evidence_slice,
)
from security_coach.verification.scenario_replay import (
    classify_eligibility,
    extract_scenarios,
    list_scenarios,
    replay_scenario,
)
from security_coach.verification.service import verification_service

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


class _Lab(BaseHTTPRequestHandler):
    def log_message(self, *_a):
        return

    def do_GET(self):  # noqa: N802
        path = urlparse(self.path).path
        if path.endswith(".wasm"):
            body = b"\x00asm\x01\x00\x00\x00" + b"\x00" * 8
            self.send_response(200)
            self.send_header("Content-Type", "application/wasm")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if path in ("/", "/index.html"):
            body = FIXTURE.read_bytes()
        else:
            body = FIXTURE.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def test_normalize_drops_secrets_and_volatility():
    slice_ = normalize_evidence_slice(
        {
            "fingerprint": "abc",
            "password": "secret",
            "token": "x",
            "timestamp": "now",
            "flows": [{"a": 1}],
            "raw_body": "<html>",
        }
    )
    assert "password" not in slice_
    assert "token" not in slice_
    assert "timestamp" not in slice_
    assert "raw_body" not in slice_
    assert slice_["fingerprint"] == "abc"
    assert slice_["flows"]


def test_compare_fixed_requires_pass_not_na():
    fixed = compare_scenario_evidence(
        original_status="fail",
        original_evidence={"fingerprint": "1"},
        replay_status="pass",
        replay_evidence={"fingerprint": "2"},
        check_ran=True,
        eligibility="REPLAYABLE",
    )
    assert fixed["outcome"] == FIXED

    na = compare_scenario_evidence(
        original_status="fail",
        original_evidence={"fingerprint": "1"},
        replay_status="n/a",
        replay_evidence={"fingerprint": "2"},
        check_ran=True,
        eligibility="REPLAYABLE",
    )
    assert na["outcome"] == INCONCLUSIVE


def test_compare_absent_finding_never_fixed():
    r = compare_scenario_evidence(
        original_status="fail",
        original_evidence={"fingerprint": "1"},
        replay_status=None,
        replay_evidence=None,
        check_ran=False,
        eligibility="REPLAYABLE",
    )
    assert r["outcome"] == INCONCLUSIVE


def test_compare_regressed_and_unchanged():
    reg = compare_scenario_evidence(
        original_status="pass",
        original_evidence={"fingerprint": "a"},
        replay_status="fail",
        replay_evidence={"fingerprint": "b"},
        check_ran=True,
        eligibility="REPLAYABLE",
    )
    assert reg["outcome"] == REGRESSED

    same = compare_scenario_evidence(
        original_status="fail",
        original_evidence={"fingerprint": "x"},
        replay_status="fail",
        replay_evidence={"fingerprint": "x"},
        check_ran=True,
        eligibility="REPLAYABLE",
    )
    assert same["outcome"] == UNCHANGED


def test_compare_blocked_and_identity_mismatch():
    blocked = compare_scenario_evidence(
        original_status="fail",
        original_evidence={},
        replay_status=None,
        replay_evidence=None,
        check_ran=False,
        eligibility="BLOCKED",
    )
    assert blocked["outcome"] == INCONCLUSIVE

    nc = compare_scenario_evidence(
        original_status="fail",
        original_evidence={},
        replay_status="pass",
        replay_evidence={},
        check_ran=True,
        eligibility="REPLAYABLE",
        identity_mismatch=True,
    )
    assert nc["outcome"] == NOT_COMPARABLE


def test_fingerprint_drift_same_fail_is_unchanged_not_regressed():
    r = compare_scenario_evidence(
        original_status="fail",
        original_evidence={"fingerprint": "old"},
        replay_status="fail",
        replay_evidence={"fingerprint": "new"},
        check_ran=True,
        eligibility="REPLAYABLE",
    )
    assert r["outcome"] == UNCHANGED
    assert r["outcome"] != REGRESSED


def test_status_change_without_security_meaning_is_changed_or_inconclusive():
    r = compare_scenario_evidence(
        original_status="pass",
        original_evidence={"fingerprint": "a"},
        replay_status="manual",
        replay_evidence={"fingerprint": "b"},
        check_ran=True,
        eligibility="REPLAYABLE",
    )
    assert r["outcome"] in {INCONCLUSIVE, CHANGED}


def test_discovery_finds_ws_sw_wasm():
    html = FIXTURE.read_text(encoding="utf-8")
    surface = discover_client_surface(page_url="http://127.0.0.1/lab", html=html)
    analysis = surface["script_analysis"]
    assert analysis["websocket"]["constructor_calls"] >= 1
    assert analysis["service_workers"]
    assert analysis["wasm_modules"] or analysis["wasm"]["api_calls"] >= 1


def test_phase18_browser_artifact_probes(mock_server):
    url = mock_server(_Lab)
    a = run_assessment(
        url,
        authorized_by="qa-p18",
        allow_private=True,
        mode="auto",
        allow_browser=True,
        check_ids=["browser.websocket", "browser.service_worker", "browser.wasm_recon"],
    )
    ws = next(f for f in a.findings if f.check_id == "browser.websocket")
    sw = next(f for f in a.findings if f.check_id == "browser.service_worker")
    wasm = next(f for f in a.findings if f.check_id == "browser.wasm_recon")
    assert ws.status in {Status.MANUAL, Status.FAIL, Status.NA}
    assert sw.status in {Status.MANUAL, Status.NA}
    assert wasm.status in {Status.MANUAL, Status.NA}
    assert (ws.evidence or {}).get("limitation")
    assert "password" not in str(ws.evidence).lower() or "redact" in str(ws.evidence).lower()


def test_extract_and_list_scenarios(mock_server):
    url = mock_server(_Lab)
    a = run_assessment(
        url,
        authorized_by="qa-p18",
        allow_private=True,
        mode="auto",
        allow_browser=True,
        check_ids=["browser.discovery", "browser.websocket"],
    )
    save_assessment(a)
    scenarios = extract_scenarios(a)
    assert scenarios
    listed = list_scenarios(a.id)
    assert listed["ok"] is True
    assert listed["count"] == len(scenarios)
    elig = classify_eligibility(scenarios[0], auth_cfg={"allow_browser": True}, assessment_meta=a.meta)
    assert elig["status"] in {
        "REPLAYABLE",
        "REPLAYABLE_WITH_CONFIGURATION",
        "BLOCKED",
        "MANUAL_ONLY",
    }


def test_replay_records_history_without_duplicating_scenarios(mock_server):
    url = mock_server(_Lab)
    a = run_assessment(
        url,
        authorized_by="qa-p18",
        allow_private=True,
        mode="auto",
        allow_browser=True,
        check_ids=["browser.discovery"],
    )
    save_assessment(a)
    scenarios = extract_scenarios(a)
    assert scenarios
    sid = scenarios[0]["scenario_id"]
    r1 = replay_scenario(
        a.id,
        sid,
        authorized_by="qa-p18",
        authorization_confirmed=True,
        override_allow_browser=True,
    )
    assert "comparison" in r1
    r2 = replay_scenario(
        a.id,
        sid,
        authorized_by="qa-p18",
        authorization_confirmed=True,
        override_allow_browser=True,
    )
    hist = verification_service.scenario_replay_history(a.id)
    assert hist["ok"] is True
    assert hist["count"] >= 2
    # Scenarios list still unique by finding — not duplicated by replays
    listed = list_scenarios(a.id)
    assert listed["count"] == len(scenarios)
    assert r1.get("comparison", {}).get("outcome")
    assert r2.get("comparison", {}).get("outcome")


def test_replay_blocked_without_authorization(mock_server):
    url = mock_server(_Lab)
    a = run_assessment(
        url,
        authorized_by="qa-p18",
        allow_private=True,
        mode="auto",
        allow_browser=True,
        check_ids=["browser.discovery"],
    )
    save_assessment(a)
    sid = extract_scenarios(a)[0]["scenario_id"]
    r = replay_scenario(a.id, sid, authorization_confirmed=False)
    assert r.get("ok") is False
    assert r["comparison"]["outcome"] in {INCONCLUSIVE, NOT_COMPARABLE}


def test_busl_missing_policy_blocked():
    a = Assessment.new(target_url="http://127.0.0.1/", authorized_by="qa")
    a.meta = {"api_probes_enabled": True, "auth_config": {"allow_api_probes": True}}
    a.findings.append(
        Finding(
            check_id="busl.workflow_transition",
            title="wf",
            status=Status.FAIL,
            severity=Severity.MEDIUM,
            detail="x",
            evidence={"fingerprint": "fp1", "family": "workflow"},
            affected=a.target_url,
        )
    )
    scenarios = extract_scenarios(a)
    elig = classify_eligibility(
        scenarios[0],
        auth_cfg={"allow_api_probes": True},
        assessment_meta=a.meta,
    )
    assert elig["status"] == "BLOCKED"


def test_mcp_phase18_tools_registered():
    names = mcp_server.list_phase18_tool_names()
    assert len(names) == 5
    assert "security_coach_replay_scenario" in names


def test_verification_service_wrappers(mock_server):
    url = mock_server(_Lab)
    a = run_assessment(
        url,
        authorized_by="qa-p18",
        allow_private=True,
        mode="auto",
        allow_browser=True,
        check_ids=["browser.csp_effective"],
    )
    save_assessment(a)
    listed = verification_service.list_scenarios(a.id)
    assert listed["ok"]
    if listed["scenarios"]:
        sid = listed["scenarios"][0]["scenario_id"]
        insp = verification_service.inspect_scenario(a.id, sid)
        assert insp["ok"]
        cmp_ = verification_service.compare_scenario(a.id, sid)
        assert cmp_["ok"]
