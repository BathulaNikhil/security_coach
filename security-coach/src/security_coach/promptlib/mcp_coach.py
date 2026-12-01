"""MCP host instructions and prompt registration helpers."""

from __future__ import annotations

from security_coach.promptlib.security_principles import shared_system_instructions
from security_coach.promptlib.version import PROMPT_LIBRARY_VERSION


def server_instructions() -> str:
    """FastMCP instructions= string (stdio host)."""
    return (
        "Security Coach MCP — defensive hardening coach (not an attack toolkit). "
        f"Prompt library {PROMPT_LIBRARY_VERSION}. "
        "Prefer canonical security_coach_* tools "
        "(security_coach_assess_url / security_coach_assess_repo / security_coach_assess_project). "
        "There is no tool named assess_repo — use security_coach_assess_repo or legacy assess_repository. "
        "Never execute repository code. Never produce exploit payloads. Never invent Pass, CVEs, or Secured. "
        "authorization_confirmed must be true for authorized URL assessments. "
        "Use MCP prompts (finding_coach / next_gap / …) for structured coaching workflows.\n\n"
        + shared_system_instructions()
    )
