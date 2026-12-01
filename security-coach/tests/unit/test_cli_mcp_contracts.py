"""CLI / MCP / service confirmation-flag contract regression tests."""

from __future__ import annotations

import inspect

import pytest

from security_coach.cli import main
from security_coach.mcp import server as mcp_server


def test_cli_assess_no_authorization_confirmed_refuses_without_network():
    rc = main(["assess", "http://127.0.0.1/", "--no-authorization-confirmed"])
    assert rc == 2


def test_cli_verify_help_allows_disabling_authorization(capsys):
    with pytest.raises(SystemExit) as ei:
        main(["verify", "--help"])
    assert ei.value.code == 0
    out = capsys.readouterr().out
    assert "--authorization-confirmed" in out
    assert "--no-authorization-confirmed" in out


def test_cli_verify_replay_help_allows_disabling_authorization(capsys):
    with pytest.raises(SystemExit) as ei:
        main(["verify", "replay", "--help"])
    assert ei.value.code == 0
    out = capsys.readouterr().out
    assert "--no-authorization-confirmed" in out


def test_cli_verify_manual_accept_reject_are_mutex(capsys):
    with pytest.raises(SystemExit) as ei:
        main(
            [
                "verify",
                "manual",
                "finding.x",
                "--assessment",
                "a",
                "--accept",
                "--reject",
            ]
        )
    assert ei.value.code == 2
    err = capsys.readouterr().err
    assert "not allowed with" in err.lower() or "mutually exclusive" in err.lower()


def test_cli_browser_discovery_allow_private_is_optional_bool(capsys):
    with pytest.raises(SystemExit) as ei:
        main(["browser", "discover", "--help"])
    assert ei.value.code == 0
    out = capsys.readouterr().out
    assert "--no-allow-private" in out


def test_mcp_decide_patch_defaults_reject():
    params = inspect.signature(mcp_server.security_coach_decide_patch).parameters
    assert params["approve"].default is False


def test_mcp_replay_requires_explicit_authorization():
    params = inspect.signature(mcp_server.security_coach_replay_scenario).parameters
    assert params["authorization_confirmed"].default is False


def test_mcp_remediation_verify_requires_explicit_authorization():
    params = inspect.signature(mcp_server.security_coach_remediation_verify).parameters
    assert params["authorization_confirmed"].default is False


def test_mcp_confirm_apply_and_cleanup_default_false():
    apply_p = inspect.signature(mcp_server.security_coach_patch_apply).parameters
    clean_p = inspect.signature(mcp_server.security_coach_workspace_cleanup).parameters
    assert apply_p["confirm_apply"].default is False
    assert clean_p["confirm_cleanup"].default is False
