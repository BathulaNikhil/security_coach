"""Security Coach Prompt Library — evidence-driven coaching templates."""

from __future__ import annotations

from security_coach.promptlib.assessment_coach import build_assessment_coach, build_run_206_assessment
from security_coach.promptlib.cli_coach import build_cli_coach
from security_coach.promptlib.coverage_coach import build_coverage_coach
from security_coach.promptlib.finding_coach import build_finding_coach, harden_finding
from security_coach.promptlib.mcp_coach import server_instructions
from security_coach.promptlib.next_gap_coach import build_next_gap_coach, next_gap
from security_coach.promptlib.registry import list_prompt_ids, registry_manifest
from security_coach.promptlib.remediation_coach import build_remediation_coach
from security_coach.promptlib.report_coach import build_report_coach
from security_coach.promptlib.risk_coach import build_risk_coach
from security_coach.promptlib.secured_journey import build_secured_journey_coach
from security_coach.promptlib.validation import PromptValidationError, render_prompt, validate_prompt_args
from security_coach.promptlib.verification_coach import build_verification_coach
from security_coach.promptlib.version import PROMPT_LIBRARY_ID, PROMPT_LIBRARY_VERSION

__all__ = [
    "PROMPT_LIBRARY_ID",
    "PROMPT_LIBRARY_VERSION",
    "PromptValidationError",
    "build_assessment_coach",
    "build_cli_coach",
    "build_coverage_coach",
    "build_finding_coach",
    "build_next_gap_coach",
    "build_remediation_coach",
    "build_report_coach",
    "build_risk_coach",
    "build_run_206_assessment",
    "build_secured_journey_coach",
    "build_verification_coach",
    "harden_finding",
    "list_prompt_ids",
    "next_gap",
    "registry_manifest",
    "render_prompt",
    "server_instructions",
    "validate_prompt_args",
]
