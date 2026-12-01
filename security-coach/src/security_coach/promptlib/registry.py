"""Versioned prompt registry — single index of coaching workflows."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from security_coach.promptlib.assessment_coach import build_assessment_coach, build_run_206_assessment
from security_coach.promptlib.cli_coach import build_cli_coach
from security_coach.promptlib.coverage_coach import build_coverage_coach
from security_coach.promptlib.finding_coach import build_finding_coach, harden_finding
from security_coach.promptlib.next_gap_coach import build_next_gap_coach, next_gap
from security_coach.promptlib.remediation_coach import build_remediation_coach
from security_coach.promptlib.report_coach import build_report_coach
from security_coach.promptlib.risk_coach import build_risk_coach
from security_coach.promptlib.secured_journey import build_secured_journey_coach
from security_coach.promptlib.verification_coach import build_verification_coach
from security_coach.promptlib.version import PROMPT_LIBRARY_VERSION

PromptBuilder = Callable[..., str]

PROMPT_REGISTRY: dict[str, PromptBuilder] = {
    "harden_finding": harden_finding,
    "next_gap": next_gap,
    "run_206_assessment": build_run_206_assessment,
    "finding_coach": build_finding_coach,
    "next_gap_coach": build_next_gap_coach,
    "remediation_coach": build_remediation_coach,
    "assessment_coach": build_assessment_coach,
    "verification_coach": build_verification_coach,
    "risk_coach": build_risk_coach,
    "coverage_coach": build_coverage_coach,
    "report_coach": build_report_coach,
    "secured_journey": build_secured_journey_coach,
    "cli_coach": build_cli_coach,
}


def list_prompt_ids() -> list[str]:
    return sorted(PROMPT_REGISTRY.keys())


def get_prompt_builder(prompt_id: str) -> PromptBuilder:
    try:
        return PROMPT_REGISTRY[prompt_id]
    except KeyError as exc:
        raise KeyError(f"Unknown prompt_id: {prompt_id}") from exc


def registry_manifest() -> dict[str, Any]:
    return {
        "prompt_library_version": PROMPT_LIBRARY_VERSION,
        "prompts": list_prompt_ids(),
        "count": len(PROMPT_REGISTRY),
    }
