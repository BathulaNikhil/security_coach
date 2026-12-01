"""Prompt library — render, validate, tool/CLI truthfulness, legacy compat."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from security_coach import prompts as legacy_prompts
from security_coach.mcp import server as mcp_server
from security_coach.promptlib import (
    PROMPT_LIBRARY_VERSION,
    PromptValidationError,
    harden_finding,
    list_prompt_ids,
    next_gap,
    registry_manifest,
    render_prompt,
    server_instructions,
    validate_prompt_args,
)
from security_coach.promptlib.tool_names import ALL_CANONICAL, VERIFICATION_STATES
from security_coach.promptlib.validation import assert_no_secret_keys
from security_coach.verification.lifecycle import ALL_STATES


def test_registry_renders_every_prompt():
    ids = list_prompt_ids()
    assert len(ids) >= 13
    samples = {
        "harden_finding": {"finding_id": "headers.csp", "stack": "node"},
        "next_gap": {"target_url": "http://localhost:8088", "stack": "node"},
        "run_206_assessment": {"target_url": "http://localhost:8088"},
        "finding_coach": {"assessment_id": "a1", "finding_id": "headers.csp", "stack": "node"},
        "next_gap_coach": {"assessment_id": "a1", "target_url": "http://localhost:8088"},
        "remediation_coach": {"assessment_id": "a1", "finding_id": "x", "stack": "python"},
        "assessment_coach": {"assessment_id": "a1"},
        "verification_coach": {"assessment_id": "a1", "finding_id": "x"},
        "risk_coach": {"assessment_id": "a1"},
        "coverage_coach": {},
        "report_coach": {"assessment_id": "a1", "report_style": "executive"},
        "secured_journey": {"assessment_id": "a1"},
        "cli_coach": {},
    }
    for pid in ids:
        text = render_prompt(pid, **samples.get(pid, {}))
        assert "Evidence integrity" in text
        assert "Never invent" in text or "never invent" in text.lower()
        assert PROMPT_LIBRARY_VERSION in text or pid in ("")  # version in compose
        assert_no_secret_keys(text)


def test_required_vars_enforced():
    assert validate_prompt_args("harden_finding", {}) == ["finding_id", "stack"]
    with pytest.raises(PromptValidationError):
        render_prompt("harden_finding", finding_id="x")
    with pytest.raises(PromptValidationError):
        render_prompt("next_gap", target_url="http://x")


def test_optional_missing_context_does_not_claim_pass():
    text = render_prompt("finding_coach")
    assert "Unknown" in text
    assert re.search(r"\bPass\b", text)  # instructional "never invent Pass"
    assert "invent" in text.lower()
    # Must not assert a fabricated conclusion for a specific finding
    assert "finding is remediations" not in text.lower()


def test_verification_states_match_lifecycle():
    assert set(VERIFICATION_STATES) == set(ALL_STATES)


def test_canonical_tools_match_mcp_phase_lists():
    live = set(
        mcp_server.list_phase4_tool_names()
        + mcp_server.list_phase5_tool_names()
        + mcp_server.list_phase6_tool_names()
        + mcp_server.list_phase7_tool_names()
        + mcp_server.list_phase18_tool_names()
        + mcp_server.list_phase19_tool_names()
        + mcp_server.list_phase20_tool_names()
    )
    assert set(ALL_CANONICAL) == live


def test_prompts_prefer_canonical_tool_names():
    text = harden_finding("headers.csp", "node+nginx")
    assert "security_coach_get_finding" in text or "security_coach_get_remediation" in text
    # Must not *prefer* only-legacy guidance without canonical names
    assert "security_coach_" in text
    ng = next_gap("http://localhost:8088", "vue")
    assert "security_coach_get_fix_queue" in ng or "security_coach_get_remediation_priorities" in ng
    assert "Never fabricate Pass" in ng or "never fabricate" in ng.lower() or "Never invent" in ng


def test_legacy_shim_compatible():
    a = legacy_prompts.harden_finding("x", "y")
    b = harden_finding("x", "y")
    assert a == b
    assert "run_206_assessment" in legacy_prompts.__all__
    r = legacy_prompts.run_206_assessment("http://localhost:8088")
    assert "security_coach_assess_url" in r
    assert "verify_assessment_tool" not in r  # upgraded away from preferred legacy-only


def test_cli_commands_referenced_exist_in_cli_source():
    cli_src = Path(__file__).resolve().parents[2] / "src" / "security_coach" / "cli.py"
    src = cli_src.read_text(encoding="utf-8")
    # Spot-check commands used in CLI_TREE
    for cmd in (
        "assess-repo",
        "assess-project",
        "fix-queue",
        "verify",
        "coverage",
        "export",
        "doctor",
        "db",
    ):
        assert f'"{cmd}"' in src or f"'{cmd}'" in src


def test_server_instructions_canonical():
    instr = server_instructions()
    assert "security_coach_assess_repo" in instr
    assert "assess_repo" in instr  # clarifies no bare assess_repo tool
    assert "Never invent Pass" in instr or "never invent Pass" in instr.lower()


def test_secured_journey_does_not_award_badge():
    text = render_prompt("secured_journey", assessment_id="aid")
    assert "Never award" in text or "never award" in text.lower()
    assert "source of truth" in text.lower()


def test_manifest():
    m = registry_manifest()
    assert m["count"] == len(list_prompt_ids())
    assert m["prompt_library_version"] == PROMPT_LIBRARY_VERSION


def test_no_fabricated_cve_instruction():
    text = render_prompt("assessment_coach", assessment_id="a")
    assert "CVE" in text  # told not to invent CVEs


def test_mcp_server_still_imports():
    # Ensure FastMCP app constructs after promptlib wiring
    assert mcp_server.VERSION == "0.8.1"
    assert callable(mcp_server.harden_finding)
    assert "security_coach_" in mcp_server.harden_finding("f1", "node")
