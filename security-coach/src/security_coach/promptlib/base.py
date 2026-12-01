"""Prompt rendering helpers and context normalization."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from security_coach.promptlib.security_principles import shared_system_instructions
from security_coach.promptlib.version import PROMPT_LIBRARY_VERSION


@dataclass
class PromptContext:
    """Optional assessment context. Missing fields become explicit Unknowns."""

    finding_id: str | None = None
    check_id: str | None = None
    assessment_id: str | None = None
    verification_id: str | None = None
    target_url: str | None = None
    repo_path: str | None = None
    stack: str | None = None
    report_style: str | None = None  # executive|technical|developer|remediation|risk|verification|coverage
    extra: dict[str, Any] = field(default_factory=dict)

    def label(self, key: str, value: str | None, *, missing: str = "Unknown — retrieve via tools") -> str:
        v = (value or "").strip()
        return f"{key}: {v if v else missing}"


def optional(value: str | None, default: str = "Unknown — retrieve via tools") -> str:
    v = (value or "").strip()
    return v if v else default


def compose_prompt(
    *,
    prompt_id: str,
    workflow_title: str,
    body: str,
    tool_block: str = "",
    cli_block: str = "",
    output_contract: str = "",
) -> str:
    parts = [
        f"# {workflow_title}",
        f"(prompt_id={prompt_id} · promptlib={PROMPT_LIBRARY_VERSION})",
        "",
        shared_system_instructions(),
        "",
        body.strip(),
    ]
    if tool_block.strip():
        parts.extend(["", tool_block.strip()])
    if cli_block.strip():
        parts.extend(["", cli_block.strip()])
    if output_contract.strip():
        parts.extend(["", output_contract.strip()])
    parts.append(
        "\nRemember: never invent Pass/Secured; refresh status only through Security Coach services."
    )
    return "\n".join(parts).strip() + "\n"
