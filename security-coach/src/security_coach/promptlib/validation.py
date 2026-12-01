"""Prompt variable validation and safe missing-context handling."""

from __future__ import annotations

from typing import Any

from security_coach.promptlib.registry import PROMPT_REGISTRY, get_prompt_builder


class PromptValidationError(ValueError):
    pass


# Required keys per prompt (others optional)
REQUIRED_VARS: dict[str, tuple[str, ...]] = {
    "harden_finding": ("finding_id", "stack"),
    "next_gap": ("target_url", "stack"),
    "run_206_assessment": ("target_url",),
    "finding_coach": (),  # optional — may start without ids
    "next_gap_coach": (),
    "remediation_coach": (),
    "assessment_coach": (),
    "verification_coach": (),
    "risk_coach": (),
    "coverage_coach": (),
    "report_coach": (),
    "secured_journey": (),
    "cli_coach": (),
}


def validate_prompt_args(prompt_id: str, args: dict[str, Any]) -> list[str]:
    """Return list of missing required variable names (empty = ok)."""
    if prompt_id not in PROMPT_REGISTRY:
        raise PromptValidationError(f"Unknown prompt_id: {prompt_id}")
    required = REQUIRED_VARS.get(prompt_id, ())
    missing = [k for k in required if not str(args.get(k) or "").strip()]
    return missing


def render_prompt(prompt_id: str, **kwargs: Any) -> str:
    missing = validate_prompt_args(prompt_id, kwargs)
    if missing:
        raise PromptValidationError(f"{prompt_id} missing required: {missing}")
    builder = get_prompt_builder(prompt_id)
    return builder(**kwargs)


def assert_no_secret_keys(text: str) -> None:
    """Soft check used in tests — prompts should not embed credential placeholders as values."""
    banned = ("password=", "api_key=", "secret_key=", "BEGIN RSA PRIVATE KEY")
    low = text.lower()
    for b in banned:
        if b.lower() in low and "do not" not in low:
            # allow instructional mentions of redaction
            if "redact" in low or "never" in low or "do not expose" in low:
                continue
            raise PromptValidationError(f"Possible secret material in prompt: {b}")
